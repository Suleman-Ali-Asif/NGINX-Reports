# nginx daily report

Reads yesterday's nginx access logs and writes one CSV per day, named after that day (e.g. `2026-10-24.csv`).

The CSV is a stack of small tables separated by blank lines, so it reads well both in a text editor and in Excel / Google Sheets:

```
REPORT DATE,2026-10-24

SUMMARY
Total requests,11
Public API requests,8
...

PUBLIC API ENDPOINT,Hits      <- all 15 documented v2/v3 endpoints, unused ones show 0
/v2/rates/latest,2
...

API KEY,Requests
SYMBOL,Requests
ENDPOINT (ALL),Hits           <- everything that was hit, website pages included

IP,Requests,API Requests,API Keys     <- one row per IP, IPs using the most API keys first
203.0.113.31,3,3,2

IP,API KEY,ENDPOINT,Hits              <- who used which key on which endpoint
203.0.113.31,TEST-KEY-AAA,/v3/usage,1
203.0.113.31,TEST-KEY-CCC,/v3/rates/intraday,1
...
```

### Spotting free-trial abuse

The summary has an `IPs using more than one API key` count. The `IP` table is sorted with those IPs on top
(`API Keys` column = how many different keys that IP used), and the `IP, API KEY, ENDPOINT` table below it lists
exactly which keys they were and what each one called. That last table only covers API traffic (a request with a key,
or to a public API endpoint); website page views are counted in the `IP` table's `Requests` column only.
API requests without a key show `(no key)`.

One IP with several keys is a hint, not proof: offices, universities, VPNs and mobile carriers share one IP between many real users.

Public API endpoints are the ones documented at https://commoditypriceapi.com/docs (`PUBLIC_ENDPOINTS` at the top of the script).
`/rates/latest/XAU` is counted as `/rates/latest/{symbol}`, and `XAU` is counted as a symbol.
Run details (files read, lines skipped) are printed to the cron log, not the CSV.

Only uses the Python 3 standard library, so there's nothing to install.

## Try it locally

```bash
python3 nginx_report.py --log-file sample/access.log --date 2026-10-24 --out-dir ./reports
cat reports/2026-10-24.csv
```

## Install on the server

Reports are written to `/home/cpa-api/report/nginx/<YYYY-MM-DD>.csv` (change `DEFAULT_OUT_DIR` in the script or pass `--out-dir`).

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
scp cpa-api@<server-ip>:/home/cpa-api/report/nginx/2026-11-10.csv ~/Downloads/
```

## Options

| flag | meaning |
|------|---------|
| `--date YYYY-MM-DD` | report on a specific day (default: yesterday) |
| `--log-dir` / `--log-glob` | where the logs are (default `/var/log/nginx`, `access.log*`, `.gz` files included) |
| `--log-file PATH` | read exactly this file (repeatable) |
| `--out-dir` | where the CSV goes (default `/home/cpa-api/report/nginx`) |
| `--with-host` | prefix endpoints with the domain, e.g. `api.commoditypriceapi.com/v2/rates/latest` |
| `--api-key-field N` | read the API key from the Nth quoted log field (for keys sent in the `x-api-key` header, see below) |
| `--ip-field N` | read the visitor's IP from the Nth quoted log field (only needed behind a proxy / Cloudflare, see below) |
| `--include-static` | also count `.js`, `.css`, images and fonts as endpoints |

API key and symbol query-parameter names are set at the top of `nginx_report.py` (`API_KEY_PARAMS`, `SYMBOL_PARAMS`).

## API keys sent in the `x-api-key` header

nginx does not log request headers by default, so keys sent in the header (instead of `?apiKey=`) are invisible.
Add `"$http_x_api_key"` to the end of your `log_format` in `/etc/nginx/nginx.conf`, reload nginx (`sudo nginx -t && sudo systemctl reload nginx`),
then pass `--api-key-field N`, where N counts the quoted fields after the status code (1 = referer, 2 = host, 3 = user agent, ...).

## Real visitor IPs behind a proxy / Cloudflare

The IP is taken from the start of each log line (`$remote_addr`). If nginx sits behind Cloudflare or a load balancer, that is the proxy's IP
and every visitor looks the same. In that case log `"$http_x_forwarded_for"` (or `"$http_cf_connecting_ip"`) in your `log_format`
and pass `--ip-field N`, counted the same way as `--api-key-field`.
