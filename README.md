# StealthScan

Lightweight stealth web scanner for authorized bug bounty recon. Written from scratch in pure Python 3 (standard library only) — no pip dependencies, so it runs anywhere, including a phone, a VPS, or an Ubuntu container on Android (Droidspaces).

> ⚠️ **Authorized use only.** Only run StealthScan against systems you own or have explicit written permission to test — your own lab (DVWA / OWASP Juice Shop), or a bug bounty program whose scope covers the target. Scanning a target without authorization may be illegal. You are responsible for how you use this tool.

## What it does

StealthScan performs a small set of read-only, low-profile checks over plain sequential GET requests:

1. **WAF / CDN fingerprinting** — detects Cloudflare, Akamai, Sucuri, Incapsula/Imperva, ModSecurity, AWS WAF / CloudFront, Azure Front Door, Fastly and others from response headers, cookies and body markers.
2. **Security-header audit** — reports presence/absence of `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `X-Content-Type-Options` and `Referrer-Policy`.
3. **Sensitive-path probe** — checks `/robots.txt`, `/sitemap.xml`, `/.git/HEAD`, `/.env`, `/.htaccess`, `/config.php`, `/admin`, `/wp-admin/`, `/backup.zip`, `/.DS_Store` and reports the HTTP status of each.
4. **Reflected-input probe** — sends a unique canary string as a query parameter and reports whether it is reflected in the response (an XSS indicator only — no script is executed).
5. **SQL-error probe** — appends a single quote to a parameter and checks the response for common SQL error strings (detection only, no exploitation).

## How it stays stealthy

- **Rotating User-Agents** — 9 realistic desktop and mobile browser identities.
- **Random delays with jitter** between requests (default 1–3s, configurable).
- **Random `X-Forwarded-For` / `X-Real-IP`** header per request.
- **Varied `Accept-Language`** per request.
- **Sequential requests only** — no threads, no bursts, no hammering.

Stealth here means "low-profile and polite", not "invisible". A good WAF can still see you — this tool simply avoids looking like a noisy scanner.

## Requirements

- Python 3.7+ — nothing else. No pip packages needed.

## Usage

```bash
# Clone it
git clone https://github.com/bizera12/stealthscan.git
cd stealthscan

# Basic scan
python3 stealthscan.py -u https://target.com

# Slower / quieter scan with a JSON report
python3 stealthscan.py -u https://target.com --delay-min 2 --delay-max 5 --output report.json

# Through a proxy (e.g. Burp Suite on 127.0.0.1:8080)
python3 stealthscan.py -u https://target.com --proxy http://127.0.0.1:8080

# Faster local-lab scan (lab only, still be polite on real targets)
python3 stealthscan.py -u http://127.0.0.1:8899 --delay-min 0.2 --delay-max 0.5
```

### Options

| Option | Default | Description |
|---|---|---|
| `-u, --url` | *(required)* | Target base URL, e.g. `https://target.com` |
| `--delay-min` | `1.0` | Minimum delay between requests (seconds) |
| `--delay-max` | `3.0` | Maximum delay between requests (seconds) |
| `--timeout` | `10` | Request timeout (seconds) |
| `--proxy` | — | Proxy URL, e.g. `http://127.0.0.1:8080` |
| `--output` | — | Write a JSON report to this file |
| `--version` | — | Print version and exit |

## Example output

```
== [1/5] Baseline request + WAF fingerprint ==
[OK] Baseline request returned HTTP 200
[!] WAF/CDN detected: Cloudflare

== [2/5] Security headers audit ==
[!] Header missing: Content-Security-Policy
[OK] Header present: X-Frame-Options

== [3/5] Sensitive-path probe ==
[-]    /robots.txt  -> 200  [EXISTS - robots file (may list hidden paths)]
[-]     /.git/HEAD  -> 404
...
```

## Running it on an Ubuntu container (Droidspaces / phone lab)

```bash
# inside the container
apt update && apt install -y git python3
git clone https://github.com/bizera12/stealthscan.git
cd stealthscan
python3 stealthscan.py -u http://127.0.0.1:8080 --delay-min 0.2 --delay-max 0.5
```

Point it at your own lab first (DVWA, Juice Shop) before using it on any authorized program target.

## Updating

```bash
cd stealthscan
git pull
```

## License

MIT — see [LICENSE](LICENSE).

## Author

Prabu Bimasena — https://github.com/bizera12
