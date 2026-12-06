<p align="center">
  <img src="assets/banner.svg" alt="StealthScan" width="1200">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-4.0.0-blue" alt="version 4.0.0">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="license MIT">
  <img src="https://img.shields.io/badge/python-3.8%2B-yellow" alt="python 3.8+">
  <img src="https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-lightgrey" alt="platform linux, macOS, windows">
</p>

# StealthScan

**Low-profile web recon for authorized bug bounty hunting.**

StealthScan is a single-file Python scanner that checks a website the quiet way: rotating user agents, random delays, sequential requests, no bursts. It fingerprints WAFs, audits security headers, probes sensitive paths, enumerates subdomains, finds the real origin IP behind Cloudflare, and audits WordPress sites, then writes the findings to JSON or a self-contained HTML report. It uses only the Python standard library, so it runs anywhere Python runs, with nothing to install.

> **Authorized use only.** Only run StealthScan against systems you own or have explicit permission to test: your own lab (DVWA, OWASP Juice Shop) or a bug bounty program whose scope covers the target. Scanning without authorization may be illegal. You are responsible for how you use this tool.

## Features

| Feature | Flag | What it does |
|---|---|---|
| Stealth scan (default) | `--scan` | WAF fingerprint, security-header audit, sensitive-path probe, reflected-input canary, SQL-error probe |
| Cloudflare origin discovery | `--find-origin` | Finds the real origin IP behind Cloudflare via crt.sh and forgotten subdomains, then verifies candidates directly |
| Subdomain enumeration | `--enum-subdomains` | Collects subdomains from crt.sh plus a built-in DNS wordlist, probes each for liveness |
| Directory brute-force | `--dir-brute` | Checks ~80 common paths (or a custom list via `--wordlist`), reports interesting statuses only |
| JS endpoint finder | `--js-scan` | Downloads page scripts, extracts API endpoints and flags potential secrets |
| WordPress checks | `--wp-check` | Detects WordPress, finds version, plugins/themes, xmlrpc status, wp-json users |
| Port scan | `--port-scan` | Sequential TCP connect scan of 23 common ports (custom list via `--ports`) |
| Wayback Machine | `--wayback` | Fetches historical URLs for the domain from web.archive.org |
| Tech detection | `--tech-detect` | Fingerprints CMS/framework from headers, cookies and HTML markers |
| Robots/sitemap auto-read | `--robots-sitemap` | Fetches robots.txt, probes Disallow paths, lists sitemap URLs |
| JSON report | `--output` | Writes all findings to a JSON file |
| HTML report | `--html-report` | Writes a self-contained HTML report (inline CSS, no external resources) |

## Quick start

```bash
git clone https://github.com/bizera12/stealthscan.git
cd stealthscan
python3 stealthscan.py -u https://target.com
```

Requirements: Python 3.8 or newer. No pip packages, no setup, no API keys.

## Usage

```bash
python3 stealthscan.py -u https://target.com --scan --output report.json
```

### Examples

```bash
# Basic stealth scan
python3 stealthscan.py -u https://target.com

# Slower and quieter, with a JSON report
python3 stealthscan.py -u https://target.com --delay-min 2 --delay-max 5 --output report.json

# Full recon: scan, subdomains, dir brute-force, JS, WordPress, ports, Wayback,
# tech detection, robots/sitemap, with JSON and HTML reports
python3 stealthscan.py -u https://target.com --scan --enum-subdomains --dir-brute \
  --js-scan --wp-check --port-scan --wayback --tech-detect --robots-sitemap \
  --output report.json --html-report report.html

# Find the real origin IP behind Cloudflare (standalone, or combined with --scan)
python3 stealthscan.py -u https://target.com --find-origin

# WordPress audit on a WordPress target
python3 stealthscan.py -u https://target.com --wp-check --tech-detect

# Through a proxy (for example Burp Suite on 127.0.0.1:8080)
python3 stealthscan.py -u https://target.com --proxy http://127.0.0.1:8080
```

### Options

| Option | Default | Description |
|---|---|---|
| `-u, --url` | *(required)* | Target base URL, for example `https://target.com` |
| `--scan` | on by default | Run the normal stealth scan |
| `--find-origin` | off | Discover the real origin IP behind Cloudflare |
| `--enum-subdomains` | off | Enumerate subdomains via crt.sh and a DNS wordlist |
| `--dir-brute` | off | Brute-force common directories and paths |
| `--wordlist` | built-in | Custom wordlist file for `--dir-brute` (one path per line) |
| `--js-scan` | off | Extract API endpoints and potential secrets from page scripts |
| `--wp-check` | off | WordPress checks: version, plugins/themes, xmlrpc, wp-json users |
| `--port-scan` | off | Sequential TCP connect scan (noisy, authorized targets only) |
| `--ports` | 23 common ports | Custom port list for `--port-scan`, for example `"80,443,8080"` |
| `--wayback` | off | Fetch historical URLs from the Wayback Machine (CDX API) |
| `--tech-detect` | off | Fingerprint CMS/framework from headers, cookies and HTML markers |
| `--robots-sitemap` | off | Fetch robots.txt and sitemap.xml, probe Disallow paths |
| `--output` | off | Write a JSON report to this file |
| `--html-report` | off | Write a self-contained HTML report to this file |
| `--delay-min` | `1.0` | Minimum delay between requests (seconds) |
| `--delay-max` | `3.0` | Maximum delay between requests (seconds) |
| `--timeout` | `10` | Request timeout (seconds) |
| `--proxy` | off | Proxy URL, for example `http://127.0.0.1:8080` |
| `--version` | off | Print version and exit |

## Example output

Illustrative sample output (trimmed):

```
== [1/5] Baseline request + WAF fingerprint ==
[OK] Baseline request returned HTTP 200
[!] WAF/CDN detected: Cloudflare

== [2/5] Security headers audit ==
[!] Header missing: Content-Security-Policy
[OK] Header present: X-Frame-Options

== [3/5] Sensitive-path probe ==
[!]    /robots.txt  -> 200  [EXISTS - robots file (may list hidden paths)]
[-]     /.git/HEAD  -> 404
[!]     /wp-admin/  -> 200  [EXISTS - WordPress admin panel]

== [4/5] Reflected-input probe (canary) ==
[OK] Canary 'sscan123456' not reflected

== [5/5] SQL-error probe (detection only) ==
[OK] No SQL error strings in response
```

Markers: `[!]` is a finding worth a manual look, `[OK]` is clean, `[-]` is informational.

## Output

**JSON report** (`--output report.json`) with these top-level keys:

| Key | Contents |
|---|---|
| `tool`, `version`, `target` | Tool name, version, scanned target |
| `waf` | Detected WAF/CDN names |
| `security_headers` | Present/missing status per header |
| `paths` | HTTP status per probed path |
| `reflected_canary`, `sql_error_probe` | Canary reflection and SQL error detection results |
| `find_origin` | Cloudflare check and candidate origin IPs with confidence |
| `subdomains` | Subdomain, IP, liveness, HTTP status, behind-Cloudflare flag |
| `dir_brute` | Interesting paths with status and redirect location |
| `js_scan` | Endpoints and potential secrets found per script file |
| `wordpress` | Detection, version, plugins, themes, xmlrpc, wp-json users |
| `ports` | Open ports with service names |
| `wayback` | Historical URLs from the archive |
| `tech` | Detected technologies with matching evidence |
| `robots_sitemap` | robots.txt findings and sitemap URLs |

Keys for features that did not run are `null`.

**HTML report** (`--html-report report.html`): a single self-contained file with inline CSS and no external resources. It has a summary plus one section per feature that ran (features that did not run say "Not run."). Open it in any browser; no server needed.

## How it stays stealthy

- **Rotating user agents**: 9 realistic desktop and mobile browser identities.
- **Random delays with jitter** between requests (default 1-3s, configurable).
- **Random `X-Forwarded-For` / `X-Real-IP`** header per request.
- **Varied `Accept-Language`** per request.
- **Sequential requests only**: no threads, no bursts, no hammering.

Stealth here means low-profile and polite, not invisible. A good WAF can still see you. This tool simply avoids looking like a noisy scanner.

## Cloudflare origin discovery

Fighting Cloudflare head-on with header tricks or fake browsers is a losing game, since spotting that is exactly Cloudflare's job. The honest way to bypass it is to skip it entirely: find the origin server's real IP and connect to it directly.

`--find-origin` does this in five steps:

1. Resolves the target and checks whether its IPs are in Cloudflare's published ranges. If not, the target is not behind Cloudflare and the check stops.
2. Fetches a baseline response through Cloudflare (status, `Server` header, page title).
3. Queries **crt.sh** (Certificate Transparency) for historical subdomains.
4. Probes origin-leaking hostnames (`mail`, `ftp`, `direct`, `origin`, `smtp`, `cpanel`, `dev`, `staging`, `backup`, `api`, and more) and keeps IPs that are not Cloudflare IPs.
5. Verifies each candidate with a direct HTTPS request to the IP, with SNI and `Host` header set to the domain. Confidence is HIGH when the title matches the baseline, LOW when reachable but different. A certificate mismatch is expected and recorded, not fatal.

Limits: if the origin firewall only accepts Cloudflare IPs, direct access will fail. That is the correct setup, and no header trick will fix it. In that case use a real browser session (for example FlareSolverr). A HIGH-confidence match still needs manual confirmation before use.

## Project structure

```
stealthscan/
├── stealthscan.py      # The whole tool: single file, Python stdlib only
├── README.md           # This file
├── CHANGELOG.md        # Version history
├── CONTRIBUTING.md     # How to contribute
├── SECURITY.md         # How to report a vulnerability in this tool
├── LICENSE             # MIT
└── assets/
    └── banner.svg      # README banner
```

## Roadmap

Done:

- **v1.0.0**: stealth scan (WAF fingerprint, headers, paths, canary, SQL probe, JSON report)
- **v2.0.0**: Cloudflare origin discovery (`--find-origin`)
- **v3.0.0**: subdomain enumeration, directory brute-force, JS endpoint finder
- **v4.0.0**: WordPress checks, port scan, Wayback Machine, tech detection, robots/sitemap, HTML report

Ideas for later (not promises): link crawler, more detection-only vulnerability probes, subdomain takeover checks, parameter discovery. If you need one of these, open an issue.

## Updating

```bash
cd stealthscan
git pull
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Issues and pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE).

## Author

Prabu Bimasena - https://github.com/bizera12
