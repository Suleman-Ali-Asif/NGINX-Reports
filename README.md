# nginx daily report

Reads yesterday's nginx access logs and writes two files per day with the same content, named after that day:
`2026-10-24.csv` (Excel / Google Sheets) and `2026-10-24.html` (browser: click a column header to sort, type in the box to filter).

Both are a stack of numbered tables. Each one starts with a `## N. TITLE` row and one line saying what it shows.

| # | table | what it answers |
|---|-------|-----------------|
| 1 | SUMMARY | totals, how much failed (4xx / 5xx), how much was probes |
| 2 | NEEDS ATTENTION | **start here** - everything that looks like abuse or a fault, worst first |
| 3 | TRAFFIC BY HOUR | when did the spike / the errors / the probes happen |
| 4 | PUBLIC API ENDPOINTS | hits per HTTP status code for all 15 documented v2/v3 endpoints (unused ones show 0) |
| 5 | API KEYS | requests, number of IPs, failed % and status codes per key |
| 6 | IP ADDRESSES | busiest IPs plus every flagged IP: API calls, 401/403, 404, 429, 5xx, probes, user agent |
| 7 | IP / API KEY / ENDPOINT | API traffic only: who used which key on which endpoint, and how many failed |
| 8 | SYMBOLS | commodity symbols requested |
| 9 | ENDPOINTS (ALL) | everything that was hit, website pages included, with status codes |
| 10 | PROBES | scanner / exploit paths (dotfiles, `wp-login.php`, `../`, SQL injection, binary junk) |

Long tables show the top 100 rows and end with a line saying how many rows and requests were left out.
Use `--top 500` for more or `--top 0` for everything (on a busy day that is 100,000+ rows).

### What NEEDS ATTENTION flags

| severity | signal | usually means |
|----------|--------|---------------|
| HIGH | a probe path answered 2xx | a scanner found something that exists - check it is not a real exposed file |
| HIGH | many probes from one IP | vulnerability scanner |
| HIGH | many 401/403 from one IP | guessing keys, or a client stuck on a revoked key |
| MEDIUM | API key that never works | wrong, revoked, placeholder or out-of-quota key being hammered |
| MEDIUM | one API key used from many IPs | shared or leaked key - or a cloud platform (Google Sheets, AWS Lambda) |
| MEDIUM | one IP using several API keys | free-trial abuse - or a shared office / cloud IP |
| MEDIUM | heavy API use without a key | keyless calls being rejected, an open endpoint, or a wrong `--api-key-field` |
| MEDIUM | many 404s from one IP | path guessing / broken crawler |
| MEDIUM | rate limited (429) IP | client hammering past its limit |
| MEDIUM | 5xx on an endpoint | our side is failing |
| INFO | traffic from an internal address | Docker / proxy address, so the real visitor IP is not in the log |

The thresholds are the `ATTN_*` settings at the top of `nginx_report.py`, and the probe patterns are `PROBE_RE`.
A row is a reason to look, not proof: offices, universities, VPNs, mobile carriers and cloud platforms share one IP between many real users.

Probe requests are counted in table 10 only, so they do not bury the real endpoints in table 9.
Cells that start with `=`, `+`, `-` or `@` get a leading `'` in the CSV so Excel never runs a logged path or user agent as a formula.

Public API endpoints are the ones documented at https://commoditypriceapi.com/docs (`PUBLIC_ENDPOINTS` at the top of the script).
`/rates/latest/XAU` is counted as `/rates/latest/{symbol}`, and `XAU` is counted as a symbol.
Run details (files read, lines skipped) are printed to the cron log, not the CSV.

Only uses the Python 3 standard library, so there's nothing to install.

## Try it locally

```bash
python3 nginx_report.py --log-file sample/access.log --date 2026-10-24 --out-dir ./reports
cat reports/2026-10-24.csv
xdg-open reports/2026-10-24.html
```

## Install on the server

Reports are written to `/home/cpa-api/report/nginx/<YYYY-MM-DD>.csv` and `.html` (change `DEFAULT_OUT_DIR` in the script or pass `--out-dir`).

```bash
git clone https://github.com/<you>/<repo>.git /home/cpa-api/code/NGINX-Reports
mkdir -p /home/cpa-api/report/nginx            # as cpa-api, so you own the folder

# nginx logs are only readable by root, so run with sudo
sudo python3 /home/cpa-api/code/NGINX-Reports/nginx_report.py
```

## Cron (every day at 02:00, after logrotate)

```bash
(sudo crontab -l 2>/dev/null; echo "0 2 * * * /usr/bin/python3 /home/cpa-api/code/NGINX-Reports/nginx_report.py >> /var/log/nginx-report.log 2>&1") | sudo crontab -
sudo crontab -l    # verify
```

## Download a report (run on your own computer)

```bash
scp 'cpa-api@<server-ip>:/home/cpa-api/report/nginx/2026-11-10.*' ~/Downloads/
```

## Options

| flag | meaning |
|------|---------|
| `--date YYYY-MM-DD` | report on a specific day (default: yesterday) |
| `--log-dir` / `--log-glob` | where the logs are (default `/var/log/nginx`, `access.log*`, `.gz` files included) |
| `--log-file PATH` | read exactly this file (repeatable) |
| `--out-dir` | where the CSV and HTML go (default `/home/cpa-api/report/nginx`) |
| `--top N` | rows shown per long table (default 100, `0` = everything) |
| `--no-html` | write only the CSV |
| `--ua-field N` | position of the user agent among the quoted log fields (default 3) |
| `--with-host` | prefix endpoints with the domain, e.g. `api.commoditypriceapi.com/v2/rates/latest` |
| `--api-key-field N` | which quoted log field holds the `x-api-key` header (default 4, `0` = not logged, see below) |
| `--ip-field N` | read the visitor's IP from the Nth quoted log field (only needed behind a proxy / Cloudflare, see below) |
| `--include-static` | also count `.js`, `.css`, images and fonts as endpoints |

API key and symbol query-parameter names are set at the top of `nginx_report.py` (`API_KEY_PARAMS`, `SYMBOL_PARAMS`).

## API keys sent in the `x-api-key` header

Most clients send the key in the `x-api-key` header, not in `?apiKey=`. Our `log_format` logs that header as the 4th quoted
field after the status code (`"referer" "host" "user agent" "x-api-key" ...`), and the script reads it from there by default
(`DEFAULT_API_KEY_FIELD = 4`). A key in the URL wins if both are present.

If the `log_format` changes, pass `--api-key-field N` with the new position (1 = referer, 2 = host, 3 = user agent, ...),
or `--api-key-field 0` if the header is not logged at all.

## Real visitor IPs behind a proxy / Cloudflare

The IP is taken from the start of each log line (`$remote_addr`). If nginx sits behind Cloudflare or a load balancer, that is the proxy's IP
and every visitor looks the same. In that case log `"$http_x_forwarded_for"` (or `"$http_cf_connecting_ip"`) in your `log_format`
and pass `--ip-field N`, counted the same way as `--api-key-field`.
