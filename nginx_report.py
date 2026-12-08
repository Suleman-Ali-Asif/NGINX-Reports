#!/usr/bin/env python3
"""
Daily NGINX access-log report for commoditypriceapi.com.

Reads the nginx access logs, keeps only the lines from one day (yesterday by
default) and writes two files named after that day, with the same content:

  /home/cpa-api/report/nginx/2026-10-24.csv    <- for Excel / Google Sheets
  /home/cpa-api/report/nginx/2026-10-24.html   <- for the browser (sortable, filterable)

Both are a stack of numbered tables:

  1. SUMMARY               totals, error mix, probe counts
  2. NEEDS ATTENTION       everything that looks like abuse or a fault, worst first
  3. TRAFFIC BY HOUR       spikes
  4. PUBLIC API ENDPOINTS  hits per status code, every documented endpoint even with 0 hits
  5. API KEYS              requests, IPs, failures and status codes per key
  6. IP ADDRESSES          busiest IPs + every flagged IP: errors, probes, user agent
  7. IP / KEY / ENDPOINT   API traffic only: who used which key on which endpoint
  8. SYMBOLS
  9. ENDPOINTS (ALL)       everything that was hit, website pages included
 10. PROBES                scanner / exploit paths (dotfiles, wp-login, ../ ...)

Long tables are cut to the top rows (--top, default 100) with a line saying how
much was left out. Only the Python 3 standard library is used.

Examples:
  python3 nginx_report.py                                  # yesterday, /var/log/nginx -> /home/cpa-api/report/nginx
  python3 nginx_report.py --date 2026-10-24                # a specific day
  python3 nginx_report.py --date 2026-10-24 --top 0        # no row limit
  python3 nginx_report.py --log-file sample/access.log --date 2026-10-24
"""

import argparse
import csv
import glob
import gzip
import html
import ipaddress
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlsplit

# ---------------------------------------------------------------------------
# Settings you may want to tweak
# ---------------------------------------------------------------------------

# Where the daily reports are written: <DEFAULT_OUT_DIR>/<YYYY-MM-DD>.csv and .html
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

# Where our nginx log_format puts the x-api-key header, counted among the quoted fields after the
# status code: "referer" "host" "user agent" "x-api-key" ... -> 4. --api-key-field overrides, 0 = not logged.
DEFAULT_API_KEY_FIELD = 4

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

# Rows shown per long table (keys, IPs, symbols, endpoints, probes). --top overrides, 0 = everything.
DEFAULT_TOP = 100

# NEEDS ATTENTION thresholds, per day. Lower = more rows flagged.
ATTN_AUTH_FAILS = 50       # 401/403 answers to one IP            -> guessing keys / revoked key
ATTN_NOT_FOUND = 200       # 404 answers to one IP                -> path enumeration
ATTN_RATE_LIMITED = 100    # 429 answers to one IP                -> hammering past the limit
ATTN_PROBES = 10           # probe requests from one IP           -> vulnerability scanner
ATTN_NOKEY_API = 1000      # public API requests without a key from one IP
ATTN_KEYS_PER_IP = 2       # different API keys used by one IP    -> free-trial abuse
ATTN_IPS_PER_KEY = 10      # different IPs using one API key      -> shared / leaked key
ATTN_DEAD_KEY = 20         # requests with a key that never got a 2xx/3xx
ATTN_5XX = 20              # 5xx answers on one endpoint (and at least 1% of its hits)
ATTN_INTERNAL = 1000       # requests from a private address      -> real visitor IP is not logged
ATTN_MAX_PER_SIGNAL = 15   # keep the list short; the tables below have the rest

# A request matching this is counted as a probe (scanner / exploit attempt), not as an endpoint.
# It is matched against the lower-cased, URL-decoded path + query string.
PROBE_RE = re.compile(r"""
      /\.(?!well-known(?:/|$))[a-z_]                # dotfiles: /.git /.aws /.ssh, env files ...
    | \.(?:php\d?|phtml|asp|aspx|jsp|jspa|cgi|pl|sh|sql|bak|old|orig|save|swp|ini|conf|cfg
          |yml|yaml|toml|pem|key|log|zip|tar|gz|tgz|rar|7z|sqlite|db)(?:$|[/?])
    | /(?:wp-admin|wp-content|wp-includes|wp-login|wordpress|phpmyadmin|pma|cgi-bin|actuator
          |vendor/phpunit|solr|jenkins|manager/html|boaform|hnap1|owa|autodiscover|telescope
          |_profiler|server-status)(?:$|[/?])
    | \.\.[/\\] | /etc/passwd | /proc/self | win\.ini           # path traversal
    | union[\s+]+(?:all[\s+]+)?select | information_schema | xp_cmdshell
    | \bsleep\(\d | \bbenchmark\(                               # SQL injection
    | <script | \$\{jndi | /bin/(?:ba)?sh
    | (?:;|\||`|\$\()\s*(?:wget|curl|cat|id|uname)\b            # command injection
    | mstshash
""", re.VERBOSE)

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "PROPFIND"}
MALFORMED = "(malformed request)"   # TLS handshakes on the HTTP port, RDP scanners, binary junk
MAX_CELL = 160                      # longer paths / user agents are cut in the report

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7")]

# ---------------------------------------------------------------------------

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

# 1.2.3.4 - user [24/Oct/2026:00:01:38 +0000] "GET /path HTTP/1.1" 200 123 "ref" "host" "ua" ...
LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\S+)(?P<rest>.*)$'
)
QUOTED_RE = re.compile(r'"([^"]*)"')

# Shown in the API KEY column for API requests that carried no key.
NO_KEY = "(no key)"

# /v2/rates/latest/XAU -> endpoint "/v2/rates/latest/{symbol}", symbol "XAU"
LATEST_SYMBOL_RE = re.compile(r"^(/v\d+/rates/latest)/([^/]+)$", re.IGNORECASE)

# Positions in the per-IP counters.
REQ, API, NOKEY, NOKEY_OK, AUTH, NOTFOUND, LIMITED, SERVER, PROBES = range(9)


def parse_args():
    p = argparse.ArgumentParser(description="Build a daily CSV + HTML report from nginx access logs.")
    p.add_argument("--date", help="Day to report on, YYYY-MM-DD (default: yesterday, server local time).")
    p.add_argument("--log-dir", default="/var/log/nginx", help="Folder with the nginx logs (default: /var/log/nginx).")
    p.add_argument("--log-glob", default="access.log*", help="Which files in --log-dir to read (default: access.log*).")
    p.add_argument("--log-file", action="append",
                   help="Read this exact file instead of --log-dir (can be given several times).")
    p.add_argument("--out-dir", default=DEFAULT_OUT_DIR,
                   help="Where to write the CSV and HTML (default: %s)." % DEFAULT_OUT_DIR)
    p.add_argument("--top", type=int, default=DEFAULT_TOP,
                   help="Rows shown per long table (default: %d, 0 = everything)." % DEFAULT_TOP)
    p.add_argument("--no-html", action="store_true", help="Write only the CSV.")
    p.add_argument("--api-key-field", type=int, default=DEFAULT_API_KEY_FIELD,
                   help="Position of the logged x-api-key header among the quoted fields after the status code "
                        "(1 = referer, 2 = host, 3 = user agent, 4, 5, ...). Default: %d. "
                        "0 = the header is not logged, read keys from the URL only." % DEFAULT_API_KEY_FIELD)
    p.add_argument("--ip-field", type=int,
                   help="If nginx sits behind a proxy / Cloudflare, the first field of every line is the proxy, "
                        "not the visitor. Give the position of the quoted field that holds the real client IP "
                        "(e.g. \"$http_x_forwarded_for\"), counted the same way as --api-key-field.")
    p.add_argument("--ua-field", type=int, default=3,
                   help="Position of the user agent among the quoted fields, counted the same way (default: 3).")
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


def is_internal(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in INTERNAL_NETS)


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


# ---------------------------------------------------------------------------
# 1. Read the logs
# ---------------------------------------------------------------------------

def build_report(files, day, args):
    # Every line from the target day contains e.g. "[24/Oct/2026:" -> cheap pre-filter.
    day_token = "[%02d/%s/%04d:" % (day.day, MONTHS[day.month - 1], day.year)
    public_lookup = {p.lower(): p for p in PUBLIC_ENDPOINTS}

    d = SimpleNamespace(
        stats=Counter(),
        status=Counter(),                     # status code -> requests
        hours=defaultdict(lambda: [0] * 5),   # "13" -> [requests, api, 4xx, 5xx, probes]
        endpoints=Counter(),                  # endpoint -> hits (probes not included)
        endpoint_status=Counter(),            # (endpoint, status) -> hits
        public=Counter({p: 0 for p in PUBLIC_ENDPOINTS}),  # show unused ones too
        keys=Counter(),                       # api key -> requests
        key_ok=Counter(),                     # api key -> requests answered 2xx/3xx
        key_status=Counter(),                 # (api key, status) -> requests
        key_ips=defaultdict(set),
        key_endpoints=defaultdict(set),
        symbols=Counter(),
        ips=defaultdict(lambda: [0] * 9),     # ip -> counters, see REQ..PROBES
        ip_keys=defaultdict(set),             # ip -> API keys it used
        ip_agents=defaultdict(Counter),       # ip -> user agents
        ip_probe_paths=defaultdict(set),      # ip -> probe paths it tried
        ip_detail={},                         # (ip, api key, endpoint) -> [hits, failed], API traffic only
        probes=Counter(),                     # probe path -> hits
        probe_status=Counter(),               # (probe path, status) -> hits
        probe_ips=defaultdict(set),
    )
    stats = d.stats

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

                # Anything that is not "METHOD /path ..." is scanner junk, not a real request.
                parts = m.group("request").split()
                url = None
                if len(parts) >= 2 and parts[0].upper() in HTTP_METHODS \
                        and parts[1].startswith(("/", "http://", "https://", "*")):
                    try:
                        url = urlsplit(parts[1])
                    except ValueError:
                        pass
                if url is None:
                    url_path, probe = MALFORMED, True
                else:
                    url_path = url.path or "/"
                    probe = bool(PROBE_RE.search(unquote(parts[1]).lower()))
                    if not probe and is_static(url_path) and not args.include_static:
                        stats["static_skipped"] += 1
                        continue
                    if len(url_path) > 1:
                        url_path = url_path.rstrip("/") or "/"

                status = m.group("status")
                code = int(status)
                extra = QUOTED_RE.findall(m.group("rest"))  # referer, host, user agent, ...
                ip = extract_ip(m.group("ip"), extra, args.ip_field)
                ipc = d.ips[ip]
                hour = d.hours[m.group("time")[12:14]]

                stats["requests"] += 1
                d.status[status] += 1
                ipc[REQ] += 1
                hour[0] += 1
                if 400 <= code < 500:
                    hour[2] += 1
                    if code in (401, 403):
                        ipc[AUTH] += 1
                    elif code == 404:
                        ipc[NOTFOUND] += 1
                    elif code == 429:
                        ipc[LIMITED] += 1
                elif code >= 500:
                    hour[3] += 1
                    ipc[SERVER] += 1
                if len(extra) >= args.ua_field:
                    d.ip_agents[ip][extra[args.ua_field - 1][:MAX_CELL]] += 1

                if probe:
                    stats["probes"] += 1
                    ipc[PROBES] += 1
                    hour[4] += 1
                    d.probes[url_path] += 1
                    d.probe_status[(url_path, status)] += 1
                    d.probe_ips[url_path].add(ip)
                    d.ip_probe_paths[ip].add(url_path)
                    continue

                # Normalise: turn /rates/latest/XAU into /rates/latest/{symbol}
                path_symbols = []
                lm = LATEST_SYMBOL_RE.match(url_path)
                if lm:
                    url_path = lm.group(1) + "/{symbol}"
                    path_symbols.append(unquote(lm.group(2)).strip().upper())

                query = parse_qs(url.query)
                endpoint = url_path
                if args.with_host:
                    host = extra[1] if len(extra) > 1 and extra[1] != "-" else ""
                    endpoint = host + url_path

                d.endpoints[endpoint] += 1
                d.endpoint_status[(endpoint, status)] += 1

                key = extract_api_key(query, extra, args.api_key_field)
                public = public_lookup.get(url_path.lower())
                if public:
                    stats["api_requests"] += 1
                    d.public[public] += 1
                    ipc[API] += 1
                    hour[1] += 1
                    if not key:
                        stats["api_without_key"] += 1
                        ipc[NOKEY] += 1
                        if code < 400:
                            ipc[NOKEY_OK] += 1

                if key:
                    stats["with_key"] += 1
                    d.keys[key] += 1
                    d.key_status[(key, status)] += 1
                    d.key_ips[key].add(ip)
                    d.key_endpoints[key].add(endpoint)
                    d.ip_keys[ip].add(key)
                    if code < 400:
                        d.key_ok[key] += 1

                for sym in path_symbols + extract_symbols(query):
                    d.symbols[sym] += 1

                if key or public:  # website page views would only bury the API traffic
                    cell = d.ip_detail.setdefault((ip, key or NO_KEY, endpoint), [0, 0])
                    cell[0] += 1
                    if code >= 400:
                        cell[1] += 1
    return d


# ---------------------------------------------------------------------------
# 2. Turn the counters into tables (shared by the CSV and the HTML)
# ---------------------------------------------------------------------------

def ranked(counter):
    """Most hits first, ties sorted alphabetically."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))


def pct(part, whole):
    return "%.1f%%" % (100.0 * part / whole) if whole else ""


def by_name(status_counter):
    """(name, status) -> hits   becomes   name -> {status: hits}"""
    out = defaultdict(dict)
    for (name, status), hits in status_counter.items():
        out[name][status] = hits
    return out


def failed(statuses):
    return sum(hits for status, hits in statuses.items() if status >= "400")


def status_text(statuses):
    """{'200': 5, '401': 30} -> '401 x30, 200 x5'"""
    top = sorted(statuses.items(), key=lambda kv: -kv[1])[:4]
    return ", ".join("%s x%d" % kv for kv in top)


def with_status_columns(header, rows, statuses):
    """Append one column per status code seen. rows: [(name, ...)], statuses: name -> {status: hits}."""
    codes = sorted({s for row in rows for s in statuses.get(row[0], ())})
    return header + codes, [list(row) + [statuses.get(row[0], {}).get(c, "") for c in codes] for row in rows]


def cut(rows, top, weight=1):
    """Keep the first `top` rows; describe what was left out."""
    if not top or len(rows) <= top:
        return rows, None
    rest = rows[top:]
    return rows[:top], "... %d more rows not shown (%d requests in total). Run with --top 0 to list everything." % (
        len(rest), sum(r[weight] for r in rest))


def find_attention(d, endpoint_statuses, key_statuses):
    """Everything worth a human look, as (severity, signal, who, count, details)."""
    groups = []

    def add(severity, signal, rows):
        rows.sort(key=lambda r: -r[1])
        shown = rows[:ATTN_MAX_PER_SIGNAL]
        out = [(severity, signal, who, count, details) for who, count, details in shown]
        if len(rows) > len(shown):
            out.append((severity, signal, "(+ %d more)" % (len(rows) - len(shown)),
                        sum(r[1] for r in rows[len(shown):]), "Raise ATTN_MAX_PER_SIGNAL to list them."))
        groups.append(out)

    def agent(ip):
        agents = d.ip_agents.get(ip)
        return agents.most_common(1)[0][0] if agents else "-"

    probe_statuses = by_name(d.probe_status)
    add("HIGH", "Probe path answered with success", [
        (path, sum(h for s, h in st.items() if s < "300"),
         "A scanner got a 2xx here (%s). Check this is not a real exposed file." % status_text(st))
        for path, st in probe_statuses.items()
        if path != MALFORMED and any(s < "300" for s in st)])

    add("HIGH", "Scanner / exploit probes from one IP", [
        (ip, c[PROBES], "%d different paths, e.g. %s | UA: %s" % (
            len(d.ip_probe_paths[ip]), sorted(d.ip_probe_paths[ip])[0][:60], agent(ip)))
        for ip, c in d.ips.items() if c[PROBES] >= ATTN_PROBES])

    add("HIGH", "Many auth failures (401/403) from one IP", [
        (ip, c[AUTH], "%d requests, %d API keys tried | UA: %s" % (c[REQ], len(d.ip_keys[ip]), agent(ip)))
        for ip, c in d.ips.items() if c[AUTH] >= ATTN_AUTH_FAILS])

    add("MEDIUM", "API key that never works", [
        (key, hits, "No 2xx/3xx all day (%s) from %d IPs. Wrong, revoked, placeholder or out-of-quota key." % (
            status_text(key_statuses[key]), len(d.key_ips[key])))
        for key, hits in d.keys.items() if hits >= ATTN_DEAD_KEY and not d.key_ok[key]])

    add("MEDIUM", "One API key used from many IPs", [
        (key, len(ips), "%d requests. Shared or leaked key - or a cloud platform (Google Sheets, AWS Lambda)." % d.keys[key])
        for key, ips in d.key_ips.items() if len(ips) >= ATTN_IPS_PER_KEY])

    add("MEDIUM", "One IP using several API keys", [
        (ip, len(keys), "Keys: %s%s. Free-trial abuse - or a shared office / cloud IP." % (
            ", ".join(sorted(keys)[:4]), " ..." if len(keys) > 4 else ""))
        for ip, keys in d.ip_keys.items() if len(keys) >= ATTN_KEYS_PER_IP])

    add("MEDIUM", "Heavy API use without a key", [
        (ip, c[NOKEY], "%s answered 2xx/3xx. %s | UA: %s" % (
            pct(c[NOKEY_OK], c[NOKEY]),
            "Answered without any key: an open endpoint, or check --api-key-field (see README)." if c[NOKEY_OK] * 2 > c[NOKEY]
            else "Mostly rejected: someone calling the API without a valid key.", agent(ip)))
        for ip, c in d.ips.items() if c[NOKEY] >= ATTN_NOKEY_API])

    add("MEDIUM", "Many 404s from one IP (path guessing)", [
        (ip, c[NOTFOUND], "%d requests in total | UA: %s" % (c[REQ], agent(ip)))
        for ip, c in d.ips.items() if c[NOTFOUND] >= ATTN_NOT_FOUND])

    add("MEDIUM", "Rate limited (429) IP", [
        (ip, c[LIMITED], "%d requests in total | UA: %s" % (c[REQ], agent(ip)))
        for ip, c in d.ips.items() if c[LIMITED] >= ATTN_RATE_LIMITED])

    server_errors = []
    for endpoint, st in endpoint_statuses.items():
        errors = sum(h for s, h in st.items() if s >= "500")
        if errors >= ATTN_5XX and errors * 100 >= d.endpoints[endpoint]:
            server_errors.append((endpoint, errors, "%s of its %d hits (%s). Our side is failing." % (
                pct(errors, d.endpoints[endpoint]), d.endpoints[endpoint], status_text(st))))
    add("MEDIUM", "Server errors (5xx) on an endpoint", server_errors)

    add("INFO", "Traffic from an internal address", [
        (ip, c[REQ], "Docker / proxy address: the real visitor IP is not in the log for these requests "
                     "(%d of them API calls). See --ip-field in the README." % c[API])
        for ip, c in d.ips.items() if c[REQ] >= ATTN_INTERNAL and is_internal(ip)])

    return [row for group in groups for row in group]


def build_sections(d, top):
    stats, total = d.stats, d.stats["requests"]
    endpoint_statuses = by_name(d.endpoint_status)
    key_statuses = by_name(d.key_status)
    probe_statuses = by_name(d.probe_status)
    attention = find_attention(d, endpoint_statuses, key_statuses)

    def status_sum(lo, hi):
        return sum(h for s, h in d.status.items() if lo <= int(s) < hi)

    def share(n):
        return [n, pct(n, total)]

    summary = [
        ["Total requests", total, ""],
        ["Public API requests"] + share(stats["api_requests"]),
        ["  ...with an API key"] + share(stats["api_requests"] - stats["api_without_key"]),
        ["  ...without a key"] + share(stats["api_without_key"]),
        ["Answered OK (2xx / 3xx)"] + share(status_sum(200, 400)),
        ["Client errors (4xx)"] + share(status_sum(400, 500)),
        ["  ...401 / 403 (auth failed)"] + share(d.status["401"] + d.status["403"]),
        ["  ...404 (not found)"] + share(d.status["404"]),
        ["  ...429 (rate limited)"] + share(d.status["429"]),
        ["Server errors (5xx)"] + share(status_sum(500, 600)),
        ["Probe / scanner requests"] + share(stats["probes"]),
        ["Unique IPs", len(d.ips), ""],
        ["IPs sending probes", len(d.ip_probe_paths), ""],
        ["IPs using more than one API key", sum(1 for k in d.ip_keys.values() if len(k) > 1), ""],
        ["Unique API keys", len(d.keys), ""],
        ["Unique symbols", len(d.symbols), ""],
        ["Unique endpoints (all, without probes)", len(d.endpoints), ""],
        ["Public API endpoints used", sum(1 for c in d.public.values() if c), ""],
        ["Rows in NEEDS ATTENTION", len(attention), ""],
    ]

    hours = [["%s:00" % h] + d.hours[h] for h in sorted(d.hours)]

    public_rows = [(p, hits, pct(failed(endpoint_statuses.get(p, {})), hits)) for p, hits in ranked(d.public)]
    public_header, public_rows = with_status_columns(["Endpoint", "Hits", "Failed %"], public_rows, endpoint_statuses)

    key_rows, key_more = cut([
        (key, hits, len(d.key_ips[key]), len(d.key_endpoints[key]), pct(hits - d.key_ok[key], hits))
        for key, hits in ranked(d.keys)], top)
    key_header, key_rows = with_status_columns(
        ["API key", "Requests", "IPs", "Endpoints", "Failed %"], key_rows, key_statuses)

    # Busiest IPs first, plus every IP named in NEEDS ATTENTION so its numbers are always there.
    ip_order = sorted(d.ips, key=lambda ip: (-d.ips[ip][REQ], ip))
    flagged = {row[2] for row in attention if row[2] in d.ips}
    shown = ip_order if not top else ip_order[:top] + [ip for ip in ip_order[top:] if ip in flagged]
    ip_rows = []
    for ip in shown:
        c = d.ips[ip]
        agents = d.ip_agents.get(ip)
        notes = [n for n, yes in (("flagged", ip in flagged), ("internal", is_internal(ip))) if yes]
        ip_rows.append([ip, c[REQ], c[API], c[NOKEY], len(d.ip_keys[ip]), c[AUTH], c[NOTFOUND], c[LIMITED],
                        c[SERVER], c[PROBES], agents.most_common(1)[0][0] if agents else "-", ", ".join(notes)])
    ip_more = None
    if len(shown) < len(ip_order):
        ip_more = "... %d more IPs not shown (%d requests in total). Run with --top 0 to list everything." % (
            len(ip_order) - len(shown), total - sum(r[1] for r in ip_rows))

    # API traffic per IP, the IPs with the most API traffic first.
    api_hits = Counter()
    for (ip, _key, _endpoint), (hits, _failed) in d.ip_detail.items():
        api_hits[ip] += hits
    detail = sorted(d.ip_detail.items(), key=lambda kv: (-api_hits[kv[0][0]], kv[0][0], kv[0][1], -kv[1][0], kv[0][2]))
    detail_rows, detail_more = cut([[ip, key, endpoint, hits, bad] for (ip, key, endpoint), (hits, bad) in detail],
                                   top * 5, weight=3)

    symbol_rows, symbol_more = cut(ranked(d.symbols), top)

    endpoint_rows, endpoint_more = cut(ranked(d.endpoints), top)
    endpoint_header, endpoint_rows = with_status_columns(["Endpoint", "Hits"], endpoint_rows, endpoint_statuses)

    probe_rows, probe_more = cut([(p, hits, len(d.probe_ips[p])) for p, hits in ranked(d.probes)], top)
    probe_header, probe_rows = with_status_columns(["Path", "Hits", "IPs"], probe_rows, probe_statuses)

    sections = [
        ("SUMMARY", "The whole day in numbers. Share = part of all requests.",
         ["Metric", "Value", "Share"], summary, None),
        ("NEEDS ATTENTION", "Start here. Everything that looks like abuse or a fault, worst first. "
                            "A row is a reason to look, not proof.",
         ["Severity", "Signal", "Who / what", "Count", "Details"], attention, None),
        ("TRAFFIC BY HOUR", "Server time. A spike in errors or probes shows when something happened.",
         ["Hour", "Requests", "API requests", "4xx", "5xx", "Probes"], hours, None),
        ("PUBLIC API ENDPOINTS", "Every documented endpoint, with hits per HTTP status code. Failed = 4xx + 5xx.",
         public_header, public_rows, None),
        ("API KEYS", "Keys sent in the URL or the x-api-key header. IPs = how many addresses used the key.",
         key_header, key_rows, key_more),
        ("IP ADDRESSES", "Busiest first, plus every IP named in NEEDS ATTENTION. "
                         "401/403, 404, 429, 5xx = answers that IP received.",
         ["IP", "Requests", "API requests", "API without key", "API keys", "401/403", "404", "429", "5xx",
          "Probes", "Top user agent", "Note"], ip_rows, ip_more),
        ("IP / API KEY / ENDPOINT", "API traffic only: who used which key on which endpoint. Failed = 4xx + 5xx.",
         ["IP", "API key", "Endpoint", "Hits", "Failed"], detail_rows, detail_more),
        ("SYMBOLS", "Commodity symbols requested.", ["Symbol", "Requests"], symbol_rows, symbol_more),
        ("ENDPOINTS (ALL)", "Everything that was hit, website pages included, probes excluded.",
         endpoint_header, endpoint_rows, endpoint_more),
        ("PROBES", "Requests that match a known scanner / exploit pattern. Any 2xx column here needs a look.",
         probe_header, probe_rows, probe_more),
    ]
    return [SimpleNamespace(number=i, title=title, note=note, header=header, rows=rows, more=more)
            for i, (title, note, header, rows, more) in enumerate(sections, 1)]


# ---------------------------------------------------------------------------
# 3. Write the files
# ---------------------------------------------------------------------------

def shorten(value):
    if isinstance(value, str) and len(value) > MAX_CELL:
        return value[:MAX_CELL] + "..."
    return value


def csv_cell(value):
    """Paths, keys and user agents come from strangers: stop Excel running them as formulas."""
    value = shorten(value)
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") and value != "-":
        return "'" + value
    return value


def write_atomic(out_path, write):
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "w", newline="", encoding="utf-8") as f:
        write(f)
    os.replace(tmp_path, out_path)  # never leave a half-written report behind


def write_csv(out_path, day, sections):
    def write(f):
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["NGINX DAILY REPORT", day.isoformat()])
        w.writerow(["Generated", datetime.now().strftime("%Y-%m-%d %H:%M")])
        w.writerow([])
        w.writerow(["CONTENTS"])
        for s in sections:
            w.writerow(["%d. %s" % (s.number, s.title), s.note])
        for s in sections:
            w.writerow([])
            w.writerow([])
            w.writerow(["## %d. %s" % (s.number, s.title)])
            w.writerow([s.note])
            w.writerow(s.header)
            if not s.rows:
                w.writerow(["(none)"])
            for row in s.rows:
                w.writerow([csv_cell(v) for v in row])
            if s.more:
                w.writerow([s.more])
    write_atomic(out_path, write)


HTML_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NGINX report __DAY__</title>
<style>
:root { --bg:#f6f7f9; --card:#fff; --text:#1b1f24; --muted:#5d6672; --line:#dfe3e8; --head:#eef1f4;
        --ok:#1a7f37; --warn:#9a6700; --bad:#cf222e; --accent:#0969da; --zebra:#fafbfc; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0f1318; --card:#171c23; --text:#e6e9ed; --muted:#9aa4b1; --line:#2c343f; --head:#1f262f;
          --ok:#4ac26b; --warn:#d4a72c; --bad:#ff7b72; --accent:#58a6ff; --zebra:#1a2028; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text);
       font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
main { max-width:1500px; margin:0 auto; padding:20px 20px 60px; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:16px; margin:0; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
.sub, .note, .more { color:var(--muted); }
nav { display:flex; flex-wrap:wrap; gap:6px 14px; margin:14px 0 6px; }
section { background:var(--card); border:1px solid var(--line); border-radius:8px; margin-top:18px; padding:14px 16px; }
.bar { display:flex; flex-wrap:wrap; align-items:baseline; gap:6px 14px; margin-bottom:10px; }
.bar .note { flex:1 1 320px; }
input { font:inherit; color:inherit; background:var(--bg); border:1px solid var(--line); border-radius:6px;
        padding:4px 8px; width:220px; }
.scroll { overflow:auto; max-height:640px; border:1px solid var(--line); border-radius:6px; }
table { border-collapse:collapse; width:100%; font-variant-numeric:tabular-nums; }
th, td { padding:5px 10px; text-align:left; border-bottom:1px solid var(--line); vertical-align:top; }
th { position:sticky; top:0; background:var(--head); cursor:pointer; white-space:nowrap; user-select:none; }
th:hover { color:var(--accent); }
tbody tr:nth-child(even) { background:var(--zebra); }
tbody tr:last-child td { border-bottom:0; }
.num { text-align:right; white-space:nowrap; }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; word-break:break-all; }
.s2 { color:var(--ok); } .s3 { color:var(--muted); }
.s4 { color:var(--warn); font-weight:600; } .s5 { color:var(--bad); font-weight:600; }
.sev { font-weight:700; white-space:nowrap; }
.HIGH { color:var(--bad); } .MEDIUM { color:var(--warn); } .INFO { color:var(--muted); }
.more { margin:8px 0 0; }
#s2 { border-color:var(--warn); }
</style></head><body><main>
<h1>NGINX report &middot; __DAY__</h1>
<div class="sub">commoditypriceapi.com &middot; generated __NOW__ &middot; click a column header to sort</div>
<nav>__NAV__</nav>
__SECTIONS__
</main>
<script>
document.querySelectorAll('table').forEach(function (t) {
  t.querySelectorAll('th').forEach(function (th, i) {
    th.addEventListener('click', function () {
      var num = th.classList.contains('num'), body = t.tBodies[0];
      var dir = th.dataset.dir ? -th.dataset.dir : (num ? -1 : 1);
      th.dataset.dir = dir;
      var val = function (r) {
        var s = r.cells[i] ? r.cells[i].textContent : '';
        return num ? (parseFloat(s.replace(/[,%]/g, '')) || 0) : s.toLowerCase();
      };
      Array.from(body.rows).sort(function (a, b) {
        var x = val(a), y = val(b);
        return (x < y ? -1 : x > y ? 1 : 0) * dir;
      }).forEach(function (r) { body.appendChild(r); });
    });
  });
});
document.querySelectorAll('input[data-for]').forEach(function (box) {
  box.addEventListener('input', function () {
    var q = box.value.toLowerCase();
    document.querySelectorAll('#' + box.dataset.for + ' tbody tr').forEach(function (r) {
      r.style.display = r.textContent.toLowerCase().indexOf(q) < 0 ? 'none' : '';
    });
  });
});
</script>
</body></html>
"""

MONO_COLUMNS = {"API key", "IP", "Endpoint", "Path", "Who / what", "Symbol"}


def html_section(s):
    esc = html.escape
    columns = range(len(s.header))
    # A column is numeric when it holds counts or percentages (blank cells allowed).
    numeric = [any(isinstance(r[j], int) for r in s.rows) or
               (bool(s.rows) and all(isinstance(r[j], str) and r[j].endswith("%") for r in s.rows if r[j] != ""))
               and any(r[j] != "" for r in s.rows) for j in columns]
    classes = []
    for j, name in enumerate(s.header):
        css = []
        if numeric[j]:
            css.append("num")
        if name in MONO_COLUMNS:
            css.append("mono")
        if len(name) == 3 and name.isdigit():      # a status-code column
            css.append("s" + name[0])
        elif name in ("401/403", "404", "429", "4xx"):
            css.append("s4")
        elif name in ("5xx", "Failed"):
            css.append("s5")
        classes.append(css)

    out = ['<section id="s%d"><div class="bar"><h2>%d. %s</h2><span class="note">%s</span>' % (
        s.number, s.number, esc(s.title), esc(s.note))]
    if len(s.rows) > 15:
        out.append('<input type="search" data-for="s%d" placeholder="Filter rows..." aria-label="Filter %s">' % (
            s.number, esc(s.title)))
    out.append('</div><div class="scroll"><table><thead><tr>')
    for j, name in enumerate(s.header):
        out.append('<th%s>%s</th>' % (' class="num"' if numeric[j] else "", esc(name)))
    out.append('</tr></thead><tbody>')
    if not s.rows:
        out.append('<tr><td colspan="%d" class="note">(none)</td></tr>' % len(s.header))
    for row in s.rows:
        out.append("<tr>")
        for j, value in enumerate(row):
            css = list(classes[j])
            if isinstance(value, int):
                text = "{:,}".format(value)
                if value == 0:                      # a zero is not an error: no warning colour
                    css = [c for c in css if c not in ("s4", "s5")]
            else:
                text = esc(str(shorten(value)))
            if s.header[j] == "Severity":
                css += ["sev", str(value)]
            out.append('<td%s>%s</td>' % (' class="%s"' % esc(" ".join(css)) if css else "", text))
        out.append("</tr>")
    out.append("</tbody></table></div>")
    if s.more:
        out.append('<p class="more">%s</p>' % esc(s.more))
    out.append("</section>")
    return "".join(out)


def write_html(out_path, day, sections):
    nav = "".join('<a href="#s%d">%d. %s</a>' % (s.number, s.number, html.escape(s.title.title()))
                  for s in sections)
    page = (HTML_PAGE
            .replace("__DAY__", day.isoformat())
            .replace("__NOW__", datetime.now().strftime("%Y-%m-%d %H:%M"))
            .replace("__NAV__", nav)
            .replace("__SECTIONS__", "\n".join(html_section(s) for s in sections)))
    write_atomic(out_path, lambda f: f.write(page))


def main():
    args = parse_args()
    if args.date:
        try:
            day = datetime.strptime(args.date, "%Y-%m-%d").date()
        except ValueError:
            sys.exit("ERROR: --date must look like 2026-10-24")
    else:
        day = date.today() - timedelta(days=1)
    if args.top < 0 or args.ua_field < 1:
        sys.exit("ERROR: --top must be 0 or more and --ua-field 1 or more")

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

    d = build_report(files, day, args)
    sections = build_sections(d, args.top)

    out_path = os.path.join(args.out_dir, day.isoformat() + ".csv")
    write_csv(out_path, day, sections)
    written = out_path
    if not args.no_html:
        html_path = os.path.join(args.out_dir, day.isoformat() + ".html")
        write_html(html_path, day, sections)
        written += " + " + html_path

    # Diagnostics go to the cron log, not the report.
    stats = d.stats
    print("[%s] %s: %d files, %d lines, %d requests (%d API, %d probes), %d static skipped, "
          "%d unparsable, %d attention rows -> %s" % (
              datetime.now().strftime("%Y-%m-%d %H:%M:%S"), day.isoformat(), len(files),
              stats["lines_for_day"], stats["requests"], stats["api_requests"], stats["probes"],
              stats["static_skipped"], stats["unparsable_lines"], len(sections[1].rows), written))
    if stats["lines_for_day"] == 0:
        print("WARNING: no log lines found for %s - check --log-dir / --date." % day.isoformat(),
              file=sys.stderr)


if __name__ == "__main__":
    main()
