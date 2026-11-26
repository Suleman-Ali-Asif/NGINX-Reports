#!/usr/bin/env python3
"""
Daily NGINX access-log report for commoditypriceapi.com.

Reads the nginx access logs, keeps only the lines from one day (yesterday by
default) and writes one CSV named after that day, e.g. /home/cpa-api/report/nginx/2026-10-24.csv.

The CSV is a stack of small tables separated by blank lines:

  REPORT DATE            2026-10-24
  SUMMARY                ...
  PUBLIC API ENDPOINT    Hits      <- every documented API endpoint, even with 0 hits
  API KEY                Requests
  SYMBOL                 Requests
  ENDPOINT (ALL)         Hits      <- everything that was hit, website pages included
  IP                     Requests, API Requests, API Keys   <- IPs using the most keys first
  IP, API KEY, ENDPOINT  Hits      <- API traffic only: who used which key on which endpoint

Only the Python 3 standard library is used, so nothing needs to be installed.

Examples:
  python3 nginx_report.py                                  # yesterday, /var/log/nginx -> /home/cpa-api/report/nginx
  python3 nginx_report.py --date 2026-10-24                # a specific day
  python3 nginx_report.py --log-file sample/access.log --date 2026-10-24
"""

import argparse
import csv
import glob
import gzip
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from urllib.parse import parse_qs, unquote, urlsplit

# ---------------------------------------------------------------------------
# Settings you may want to tweak
# ---------------------------------------------------------------------------

# Where the daily CSVs are written: <DEFAULT_OUT_DIR>/<YYYY-MM-DD>.csv
DEFAULT_OUT_DIR = "/home/cpa-api/report/nginx"

# Public API endpoints as documented on https://commoditypriceapi.com/docs.
# v2 and v3 are the same, except /rates/intraday which only exists in v3.
_COMMON = [
    "/rates/latest",
    "/rates/latest/{symbol}",
    "/rates/historical",
    "/rates/time-series",
    "/rates/fluctuation",
    "/symbols",
    "/usage",
]
PUBLIC_ENDPOINTS = (
    ["/v2" + p for p in _COMMON]
    + ["/v3" + p for p in _COMMON]
    + ["/v3/rates/intraday"]
)

# Query-string parameter names that carry an API key (compared case-insensitively).
API_KEY_PARAMS = {"apikey", "api_key", "api-key", "access_key"}

# Query-string parameter names that carry commodity symbols (comma-separated allowed).
SYMBOL_PARAMS = {"symbols", "symbol"}

# Requests for these are static files, not endpoints. Skipped unless --include-static.
STATIC_PREFIXES = ("/_next/static/", "/static/", "/assets/")
STATIC_EXTENSIONS = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".avif", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".txt", ".xml",
)

# ---------------------------------------------------------------------------

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

# 1.2.3.4 - user [24/Oct/2026:00:01:38 +0000] "GET /path HTTP/1.1" 200 123 "ref" "host" "ua" ...
LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\S+)(?P<rest>.*)$'
)
QUOTED_RE = re.compile(r'"([^"]*)"')

# /v2/rates/latest/XAU -> endpoint "/v2/rates/latest/{symbol}", symbol "XAU"
# Shown in the API KEY column for API requests that carried no key.
NO_KEY = "(no key)"

LATEST_SYMBOL_RE = re.compile(r"^(/v\d+/rates/latest)/([^/]+)$", re.IGNORECASE)


def parse_args():
    p = argparse.ArgumentParser(description="Build a daily CSV report from nginx access logs.")
    p.add_argument("--date", help="Day to report on, YYYY-MM-DD (default: yesterday, server local time).")
    p.add_argument("--log-dir", default="/var/log/nginx", help="Folder with the nginx logs (default: /var/log/nginx).")
    p.add_argument("--log-glob", default="access.log*", help="Which files in --log-dir to read (default: access.log*).")
    p.add_argument("--log-file", action="append",
                   help="Read this exact file instead of --log-dir (can be given several times).")
    p.add_argument("--out-dir", default=DEFAULT_OUT_DIR,
                   help="Where to write the CSV (default: %s)." % DEFAULT_OUT_DIR)
    p.add_argument("--api-key-field", type=int,
                   help="If your nginx log_format logs the x-api-key header, its position among the quoted "
                        "fields after the status code (1 = referer, 2 = host, 3 = user agent, 4, 5, ...).")
    p.add_argument("--ip-field", type=int,
                   help="If nginx sits behind a proxy / Cloudflare, the first field of every line is the proxy, "
                        "not the visitor. Give the position of the quoted field that holds the real client IP "
                        "(e.g. \"$http_x_forwarded_for\"), counted the same way as --api-key-field.")
    p.add_argument("--include-static", action="store_true",
                   help="Also count static files (.js, .css, images, fonts...) as endpoints.")
    p.add_argument("--with-host", action="store_true",
                   help="Prefix the ALL endpoints list with the Host header (e.g. api.commoditypriceapi.com/...).")
    return p.parse_args()


def find_log_files(args, day):
    if args.log_file:
        return args.log_file
    files = sorted(glob.glob(os.path.join(args.log_dir, args.log_glob)))
    # A file last modified before the day started cannot contain lines from that day.
    day_start = datetime(day.year, day.month, day.day).timestamp()
    return [f for f in files if os.path.isfile(f) and os.path.getmtime(f) >= day_start]


def open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def is_static(path):
    lower = path.lower()
    return lower.startswith(STATIC_PREFIXES) or lower.endswith(STATIC_EXTENSIONS)


def extract_api_key(query, extra_fields, api_key_field):
    for name, values in query.items():
        if name.lower() in API_KEY_PARAMS:
            for v in values:
                if v.strip():
                    return v.strip()
    if api_key_field and len(extra_fields) >= api_key_field:
        v = extra_fields[api_key_field - 1].strip()
        if v and v != "-":
            return v
    return None


def extract_ip(remote_addr, extra_fields, ip_field):
    if ip_field and len(extra_fields) >= ip_field:
        # X-Forwarded-For can be "client, proxy1, proxy2" -> the client is the first one.
        v = extra_fields[ip_field - 1].split(",")[0].strip()
        if v and v != "-":
            return v
    return remote_addr


def extract_symbols(query):
    symbols = []
    for name, values in query.items():
        if name.lower() in SYMBOL_PARAMS:
            for v in values:
                symbols.extend(s.strip().upper() for s in v.split(",") if s.strip())
    return symbols


def build_report(files, day, args):
    # Every line from the target day contains e.g. "[24/Oct/2026:" -> cheap pre-filter.
    day_token = "[%02d/%s/%04d:" % (day.day, MONTHS[day.month - 1], day.year)
    public_lookup = {p.lower(): p for p in PUBLIC_ENDPOINTS}

    endpoints = Counter()
    public_endpoints = Counter({p: 0 for p in PUBLIC_ENDPOINTS})  # show unused ones too
    api_keys = Counter()
    symbols = Counter()
    stats = Counter()
    ip_requests = Counter()       # ip -> all requests
    ip_api_requests = Counter()   # ip -> requests to public API endpoints
    ip_keys = defaultdict(set)    # ip -> API keys it used
    ip_detail = Counter()         # (ip, api key, endpoint) -> hits, API traffic only

    for path in files:
        try:
            fh = open_log(path)
        except OSError as e:
            print("WARNING: cannot read %s: %s" % (path, e), file=sys.stderr)
            continue
        with fh:
            for line in fh:
                if day_token not in line:
                    continue
                stats["lines_for_day"] += 1

                m = LINE_RE.match(line)
                if not m:
                    stats["unparsable_lines"] += 1
                    continue
                parts = m.group("request").split()
                if len(parts) < 2:  # junk like "-" or binary scanner garbage
                    stats["unparsable_lines"] += 1
                    continue

                url = urlsplit(parts[1])
                url_path = url.path or "/"
                if is_static(url_path) and not args.include_static:
                    stats["static_skipped"] += 1
                    continue

                # Normalise: drop trailing slash, turn /rates/latest/XAU into /rates/latest/{symbol}
                if len(url_path) > 1:
                    url_path = url_path.rstrip("/")
                path_symbols = []
                lm = LATEST_SYMBOL_RE.match(url_path)
                if lm:
                    url_path = lm.group(1) + "/{symbol}"
                    path_symbols.append(unquote(lm.group(2)).strip().upper())

                extra = QUOTED_RE.findall(m.group("rest"))  # referer, host, user agent, ...
                query = parse_qs(url.query)

                endpoint = url_path
                if args.with_host:
                    host = extra[1] if len(extra) > 1 and extra[1] != "-" else ""
                    endpoint = host + url_path

                stats["requests"] += 1
                endpoints[endpoint] += 1

                public = public_lookup.get(url_path.lower())
                if public:
                    stats["api_requests"] += 1
                    public_endpoints[public] += 1

                key = extract_api_key(query, extra, args.api_key_field)
                if key:
                    stats["with_key"] += 1
                    api_keys[key] += 1

                for sym in path_symbols + extract_symbols(query):
                    symbols[sym] += 1

                ip = extract_ip(m.group("ip"), extra, args.ip_field)
                ip_requests[ip] += 1
                if public:
                    ip_api_requests[ip] += 1
                if key:
                    ip_keys[ip].add(key)
                if key or public:  # website page views would only bury the API traffic
                    ip_detail[(ip, key or NO_KEY, endpoint)] += 1

    # IPs using the most API keys first (the free-trial abuse signal), then the busiest.
    ip_order = sorted(ip_requests, key=lambda ip: (-len(ip_keys[ip]), -ip_requests[ip], ip))
    ip_rank = {ip: i for i, ip in enumerate(ip_order)}
    ips = {
        "summary": [(ip, ip_requests[ip], ip_api_requests[ip], len(ip_keys[ip])) for ip in ip_order],
        "detail": [(ip, key, endpoint, hits) for (ip, key, endpoint), hits in sorted(
            ip_detail.items(), key=lambda kv: (ip_rank[kv[0][0]], kv[0][1], -kv[1], kv[0][2]))],
        "multi_key": sum(1 for keys in ip_keys.values() if len(keys) > 1),
    }
    return stats, endpoints, public_endpoints, api_keys, symbols, ips


def ranked(counter):
    """Most hits first, ties sorted alphabetically."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))


def write_csv(out_path, day, stats, endpoints, public_endpoints, api_keys, symbols, ips):
    sections = [
        (["SUMMARY"], [
            ("Total requests", stats["requests"]),
            ("Public API requests", stats["api_requests"]),
            ("Requests with an API key", stats["with_key"]),
            ("Public API endpoints used", sum(1 for c in public_endpoints.values() if c)),
            ("Unique API keys", len(api_keys)),
            ("Unique symbols", len(symbols)),
            ("Unique endpoints (all)", len(endpoints)),
            ("Unique IPs", len(ips["summary"])),
            ("IPs using more than one API key", ips["multi_key"]),
        ]),
        (["PUBLIC API ENDPOINT", "Hits"], ranked(public_endpoints)),
        (["API KEY", "Requests"], ranked(api_keys)),
        (["SYMBOL", "Requests"], ranked(symbols)),
        (["ENDPOINT (ALL)", "Hits"], ranked(endpoints)),
        (["IP", "Requests", "API Requests", "API Keys"], ips["summary"]),
        (["IP", "API KEY", "ENDPOINT", "Hits"], ips["detail"]),
    ]

    tmp_path = out_path + ".tmp"
    with open(tmp_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["REPORT DATE", day.isoformat()])
        for header, rows in sections:
            w.writerow([])
            w.writerow(header)
            if not rows:
                w.writerow(["(none)"] + [0] * (len(header) - 1))
            w.writerows(rows)
    os.replace(tmp_path, out_path)  # never leave a half-written CSV behind


def main():
    args = parse_args()
    if args.date:
        try:
            day = datetime.strptime(args.date, "%Y-%m-%d").date()
        except ValueError:
            sys.exit("ERROR: --date must look like 2026-10-24")
    else:
        day = date.today() - timedelta(days=1)

    files = find_log_files(args, day)
    if not files:
        sys.exit("ERROR: no log files found (looked in %s/%s)" % (args.log_dir, args.log_glob))

    unreadable = [f for f in files if not os.access(f, os.R_OK)]
    if unreadable:
        print("WARNING: no permission to read: %s" % ", ".join(unreadable), file=sys.stderr)
        files = [f for f in files if f not in unreadable]
        if not files:
            sys.exit("ERROR: none of the log files are readable by user '%s'. "
                     "Run the script with sudo / from root's crontab." % os.environ.get("USER", "?"))

    # Check the output folder BEFORE spending time parsing logs.
    try:
        os.makedirs(args.out_dir, exist_ok=True)
    except OSError as e:
        sys.exit("ERROR: cannot create output folder %s (%s). Use --out-dir or fix its owner." % (
            args.out_dir, e.strerror))
    if not os.access(args.out_dir, os.W_OK):
        sys.exit("ERROR: no permission to write to %s. Use --out-dir or fix its owner." % args.out_dir)

    stats, endpoints, public_endpoints, api_keys, symbols, ips = build_report(files, day, args)

    out_path = os.path.join(args.out_dir, day.isoformat() + ".csv")
    write_csv(out_path, day, stats, endpoints, public_endpoints, api_keys, symbols, ips)

    # Diagnostics go to the cron log, not the CSV.
    print("[%s] %s: %d files, %d lines, %d requests (%d API), %d static skipped, %d unparsable -> %s" % (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"), day.isoformat(), len(files),
        stats["lines_for_day"], stats["requests"], stats["api_requests"],
        stats["static_skipped"], stats["unparsable_lines"], out_path))
    if stats["lines_for_day"] == 0:
        print("WARNING: no log lines found for %s - check --log-dir / --date." % day.isoformat(),
              file=sys.stderr)


if __name__ == "__main__":
    main()
