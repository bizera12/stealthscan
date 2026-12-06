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
6. **Cloudflare origin discovery (`--find-origin`)** — finds the real origin IP behind Cloudflare via Certificate Transparency (crt.sh) and forgotten subdomains (`mail`, `ftp`, `direct`, `origin`, …), then verifies each candidate with a direct HTTPS request (SNI + `Host` header set to the domain) and scores it HIGH/LOW by comparing title and status against the Cloudflare-fronted response.
7. **Subdomain enumeration (`--enum-subdomains`)** — collects subdomains from crt.sh plus a built-in DNS wordlist (~40 common names), resolves each, probes it for liveness (one GET, https then http fallback), and marks whether it sits behind Cloudflare.
8. **Directory brute-force (`--dir-brute`)** — checks a built-in wordlist of ~80 common paths (or a custom wordlist via `--wordlist`) and reports only interesting statuses: 200, redirects (with `Location`), 401, 403. 404s are counted quietly.
9. **JS endpoint finder (`--js-scan`)** — downloads the page's `<script src>` files (max 10, max 1 MB each) and extracts absolute URLs and API-style paths (`/api/...`, `/v1/...`, `/graphql`, …) plus potential secrets (api keys, tokens, passwords, AWS keys, private keys, Slack tokens — heuristics only, flagged POTENTIAL for manual review).

## How it stays stealthy

- **Rotating User-Agents** — 9 realistic desktop and mobile browser identities.
- **Random delays with jitter** between requests (default 1–3s, configurable).
- **Random `X-Forwarded-For` / `X-Real-IP`** header per request.
- **Varied `Accept-Language`** per request.
- **Sequential requests only** — no threads, no bursts, no hammering.

Stealth here means "low-profile and polite", not "invisible". A good WAF can still see you — this tool simply avoids looking like a noisy scanner.

## Cloudflare origin discovery (`--find-origin`)

Fighting Cloudflare head-on (header tricks, fake browsers) is a losing game — Cloudflare's job is exactly to spot that. The honest way to "bypass" it is to **skip it entirely**: find the origin server's real IP and connect to it directly.

How `--find-origin` works:

1. Resolves the target domain and checks whether its IPs are in Cloudflare's published ranges. If not, the target is not behind Cloudflare and the check stops.
2. Fetches a baseline response through Cloudflare (status, `Server` header, page `<title>`).
3. Queries **crt.sh** (Certificate Transparency) for historical subdomains of the target.
4. Probes origin-leaking hostnames (`mail`, `ftp`, `direct`, `origin`, `smtp`, `cpanel`, `dev`, `staging`, `backup`, `api`, …) and collects IPs that are **not** Cloudflare IPs.
5. Verifies each candidate with a direct HTTPS request to the IP, with SNI and `Host` header set to the domain. A certificate mismatch is expected and recorded, not fatal. Confidence is **HIGH** when the title matches the baseline, **LOW** when reachable but different.

### Limits — read this first

- **If the origin firewall only accepts Cloudflare IPs, direct access will fail.** That is the correct setup, and no header trick will fix it. In that case the right approach is a real browser session (e.g. [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr)), not more evasion headers.
- A HIGH-confidence match means the content looks identical — still confirm it manually before using the IP in any test.
- The Cloudflare IP ranges are embedded in `stealthscan.py` (from Cloudflare's published list at cloudflare.com/ips). Refresh them if Cloudflare publishes changes.

```bash
# Origin discovery only
python3 stealthscan.py -u https://target.com --find-origin

# Origin discovery + normal scan together
python3 stealthscan.py -u https://target.com --find-origin --scan --output report.json
```

## New in v3: subdomains, dir brute-force, JS endpoints

All three flags can be combined with each other and with `--scan` / `--find-origin`. Findings land in the JSON report under `subdomains`, `dir_brute` and `js_scan`.

### Subdomain enumeration (`--enum-subdomains`)

```bash
python3 stealthscan.py -u https://target.com --enum-subdomains
```

1. Queries **crt.sh** (Certificate Transparency) for historical subdomains.
2. Tries a built-in DNS wordlist (~40 names: `www`, `mail`, `api`, `dev`, `staging`, `admin`, `blog`, `shop`, `app`, `portal`, `vpn`, `git`, `jira`, …).
3. Resolves every unique subdomain, probes it with one GET (https, falling back to http), and marks whether it is behind Cloudflare.

Output is a table: subdomain, IP, live status, HTTP status, behind-Cloudflare yes/no.

**Limits:** crt.sh only knows subdomains that ever had a certificate issued; the DNS wordlist only covers common names. A subdomain that never had a cert and isn't in the wordlist will not be found. Liveness probing is sequential, so a target with hundreds of subdomains takes a while — that is intentional (polite beats fast).

### Directory brute-force (`--dir-brute`, `--wordlist`)

```bash
# Built-in wordlist (~80 paths)
python3 stealthscan.py -u https://target.com --dir-brute

# Custom wordlist (one path per line; blank lines and # comments skipped)
python3 stealthscan.py -u https://target.com --dir-brute --wordlist mylist.txt
```

Reports only interesting statuses: **200** (exists), **301/302/307/308** (redirect, with the `Location` header recorded), **401** (auth required), **403** (forbidden — the path probably exists). 404s and other misses are counted quietly at the end.

**Limits:** dir brute-force is noisy by nature — ~80 requests even with the built-in list. On real targets use higher delays (`--delay-min 2 --delay-max 5`) and prefer a small targeted wordlist over a giant one. A 200 on a path does not mean it is vulnerable; it only means the path exists.

### JS endpoint finder (`--js-scan`)

```bash
python3 stealthscan.py -u https://target.com --js-scan
```

Downloads the homepage's external `<script src>` files (max 10 files, max 1 MB each) and extracts:

- **Endpoints:** absolute `https://…` URLs and root-relative API-style paths (`/api/…`, `/v1/…`, `/graphql`, `/auth`, `/admin`, …), deduplicated, capped at 50 per file.
- **Potential secrets:** `api_key` / `secret` / `token` / `password` assignments, AWS access keys (`AKIA…`), private-key headers, Slack tokens. Every match is labelled **POTENTIAL** and the snippet is truncated to 80 characters — these are regex heuristics, not proof. Most matches turn out to be test values, placeholders, or public keys. Verify manually before reporting anything.

**Limits:** only scripts linked from the homepage are fetched (inline `<script>` blocks are not analysed, and scripts loaded dynamically by other scripts are not followed). Minified bundles can produce false-positive secret matches.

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

# Find the real origin IP behind Cloudflare (see section above)
python3 stealthscan.py -u https://target.com --find-origin

# Origin discovery + full scan, with JSON report
python3 stealthscan.py -u https://target.com --find-origin --scan --output report.json

# Subdomain enumeration
python3 stealthscan.py -u https://target.com --enum-subdomains

# Directory brute-force (built-in wordlist, or custom one)
python3 stealthscan.py -u https://target.com --dir-brute
python3 stealthscan.py -u https://target.com --dir-brute --wordlist mylist.txt

# JS endpoint + potential-secret finder
python3 stealthscan.py -u https://target.com --js-scan

# Everything at once
python3 stealthscan.py -u https://target.com --scan --find-origin --enum-subdomains --dir-brute --js-scan --output report.json
```

### Options

| Option | Default | Description |
|---|---|---|
| `-u, --url` | *(required)* | Target base URL, e.g. `https://target.com` |
| `--find-origin` | — | Discover the real origin IP behind Cloudflare (standalone, or with `--scan`) |
| `--scan` | — | Run the normal stealth scan (default unless `--find-origin` is given alone) |
| `--enum-subdomains` | — | Enumerate subdomains via crt.sh + DNS wordlist, probe each for liveness |
| `--dir-brute` | — | Brute-force common directories/paths (built-in wordlist, or `--wordlist <file>`) |
| `--wordlist` | — | Custom wordlist file for `--dir-brute` (one path per line) |
| `--js-scan` | — | Download page scripts, extract API endpoints and potential secrets |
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
