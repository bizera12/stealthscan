# Changelog

All notable changes to StealthScan. The format is simple: one entry per release.

## 4.0.0 - 2026-12-06

- WordPress checks (`--wp-check`): version detection, plugins/themes, xmlrpc status, wp-json user enumeration.
- Port scan (`--port-scan`, `--ports`): sequential TCP connect scan of 23 common ports.
- Wayback Machine (`--wayback`): historical URLs from the web.archive.org CDX API.
- Tech detection (`--tech-detect`): fingerprinting for 14 CMS/frameworks.
- Robots/sitemap auto-read (`--robots-sitemap`): probes Disallow paths, follows sitemap indexes.
- HTML report (`--html-report`): self-contained HTML report with inline CSS.

## 3.0.0 - 2026-12-06

- Subdomain enumeration (`--enum-subdomains`): crt.sh plus a built-in DNS wordlist, with liveness probing.
- Directory brute-force (`--dir-brute`, `--wordlist`): built-in wordlist of ~80 paths, or a custom wordlist file.
- JS endpoint finder (`--js-scan`): extracts API endpoints and flags potential secrets from page scripts.

## 2.0.0 - 2026-12-06

- Cloudflare origin discovery (`--find-origin`): finds the real origin IP behind Cloudflare via crt.sh and forgotten subdomains, then verifies candidates directly.

## 1.0.0 - 2026-12-06

- Initial release: stealth scan with WAF fingerprinting, security-header audit, sensitive-path probe, reflected-input canary, SQL-error probe, and JSON report output.
- Stealth engine: rotating user agents, random delays with jitter, random X-Forwarded-For, sequential requests only.
