#!/usr/bin/env python3
"""
StealthScan - Lightweight stealth web scanner for authorized bug bounty recon.

What it does
------------
Performs a small set of read-only, low-profile checks against a web target:

  * WAF / CDN fingerprinting from response headers and cookies
  * Security-header audit (CSP, X-Frame-Options, HSTS, ...)
  * Common sensitive-path probing (robots.txt, .git/HEAD, .env, admin, ...)
  * Reflected-input probe using a harmless canary string (XSS indicator only)
  * Basic SQL-error probe (detection only, single quote in a parameter)
  * Cloudflare origin discovery (--find-origin): find the real origin IP
    via Certificate Transparency and forgotten subdomains, then verify it
    with a direct HTTPS request (SNI + Host header set to the domain)
  * Subdomain enumeration (--enum-subdomains): crt.sh + a built-in DNS
    wordlist, with a liveness probe for each subdomain found
  * Directory brute-force (--dir-brute): built-in or custom wordlist of
    common paths, reporting only interesting statuses (200/3xx/401/403)
  * JS endpoint finder (--js-scan): downloads the page's scripts and
    extracts API endpoints and potential secrets (heuristics only -
    verify anything it flags manually)

Everything is done with plain sequential GET requests, realistic headers,
random delays and jitter, so the scan stays quiet and does not hammer the
target. No concurrency, no destructive payloads, no exploitation.

IMPORTANT - authorized use only
-------------------------------
Only run StealthScan against systems you own or have explicit written
permission to test (your own lab, DVWA / OWASP Juice Shop, or a bug bounty
program whose scope covers the target). Scanning a target without
authorization may be illegal. You are responsible for how you use this tool.

Author: Prabu Bimasena (https://github.com/bizera12)
License: MIT
"""

import argparse
import gzip
import ipaddress
import json
import random
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "3.0.0"

BANNER = r"""
   _____ _             _ _   _ ____
  / ____| |           | | | | / ____|
 | (___ | |_ ___  __ _| | |_| |  ___  ___ __ _ _ __
  \___ \| __/ _ \/ _` | | __| | |_ / __/ _` | '_ \
  ____) | ||  __/ (_| | | |_| |__| | (_| (_| | | | |
 |_____/ \__\___|\__,_|_|\__\_____|\___\__,_|_| |_|
  v{version} - stealth web scanner for authorized recon
  ONLY test targets you own or are authorized to test.
""".format(version=VERSION)

# ---------------------------------------------------------------------------
# Stealth data: rotating identities
# ---------------------------------------------------------------------------

USER_AGENTS = [
    # Desktop browsers
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) "
    "Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Edg/120.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    # Mobile browsers
    "Mozilla/5.0 (Linux; Android 13; SM-A035F) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.6099.210 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 "
    "Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.6099.210 Mobile Safari/537.36",
]

ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.8",
    "en-US,en;q=0.9,id;q=0.7",
    "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    "en-US,en;q=0.5",
]

# ---------------------------------------------------------------------------
# Detection signatures
# ---------------------------------------------------------------------------

# header-name/value (lowercase) -> WAF/CDN name
WAF_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "__cfduid": "Cloudflare",
    "cf-request-id": "Cloudflare",
    "x-akamai-transformed": "Akamai",
    "akamai-grn": "Akamai",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "x-iinfo": "Incapsula / Imperva",
    "x-cdn": "Incapsula / Imperva",
    "incap_ses": "Incapsula / Imperva",
    "visid_incap": "Incapsula / Imperva",
    "x-mod-security": "ModSecurity",
    "x-aws-waf": "AWS WAF",
    "x-amzn-requestid": "AWS (CloudFront / ALB)",
    "x-amz-cf-id": "AWS CloudFront",
    "x-azure-ref": "Azure Front Door / WAF",
    "x-fastly-request-id": "Fastly",
    "server: cloudflare": "Cloudflare",
    "server: akamai": "Akamai",
    "server: sucuri": "Sucuri",
    "server: awselb": "AWS ELB",
}

# body / cookie substring (lowercase) -> WAF/CDN name
WAF_BODY_MARKERS = {
    "attention required! | cloudflare": "Cloudflare",
    "cloudflare ray id": "Cloudflare",
    "sucuri website firewall": "Sucuri",
    "access denied - sucuri": "Sucuri",
    "incapsula incident id": "Incapsula / Imperva",
    "generated by akamai": "Akamai",
    "request unsuccessful. incapsula": "Incapsula / Imperva",
    "aws waf": "AWS WAF",
    "mod_security": "ModSecurity",
}

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "Referrer-Policy",
]

# path -> short description
SENSITIVE_PATHS = [
    ("/robots.txt", "robots file (may list hidden paths)"),
    ("/sitemap.xml", "sitemap (site structure)"),
    ("/.git/HEAD", "exposed git repository metadata"),
    ("/.env", "exposed environment file (secrets risk)"),
    ("/.htaccess", "exposed Apache config"),
    ("/config.php", "exposed application config"),
    ("/admin", "admin panel"),
    ("/wp-admin/", "WordPress admin panel"),
    ("/backup.zip", "exposed backup archive"),
    ("/.DS_Store", "exposed macOS metadata file"),
]

SQL_ERROR_PATTERNS = [
    "sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "ora-01756",
    "ora-00933",
    "sqlite",
    "postgresql",
    "pg_query",
    "syntax error",
    "odbc drivers error",
    "microsoft ole db provider",
]

# Subdomain prefixes for the --enum-subdomains DNS wordlist.
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin",
    "blog", "shop", "app", "portal", "secure", "login", "auth", "cdn",
    "static", "media", "img", "files", "support", "help", "docs",
    "status", "beta", "demo", "old", "new", "m", "mobile", "webmail",
    "remote", "vpn", "git", "jira", "confluence", "ci", "jenkins",
    "db", "ns1", "ns2", "mx", "smtp",
]

# Built-in directory wordlist for --dir-brute (~80 common paths).
DIR_WORDLIST = [
    "admin", "administrator", "login", "login.php", "log-in", "signin",
    "dashboard", "panel", "control", "config", "configuration",
    "backup", "backups", "db", "database", ".git", ".env", ".htaccess",
    "api", "api/v1", "api/v2", "v1", "v2", "uploads", "upload", "files",
    "static", "assets", "images", "img", "css", "js", "includes", "inc",
    "lib", "src", "test", "tests", "dev", "staging", "old", "new",
    "tmp", "temp", "private", "secret", "hidden", "server-status",
    "phpinfo.php", "info.php", "robots.txt", "sitemap.xml",
    ".well-known", "wp-admin", "wp-login.php", "wordpress",
    "administrator/index.php", "cgi-bin", "bin", "shell", "console",
    "manage", "manager", "system", "app", "apps", "web", "site",
    "cms", "editor", "install", "setup", "update", "maintenance",
    "debug", "health", "status", "metrics", "actuator/health",
    "admin.php",
]

# -- JS endpoint finder (--js-scan) -----------------------------------------

# <script src="..."> extraction (single or double quotes, relative or
# absolute). data: URIs are skipped later.
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""",
                           re.IGNORECASE)

# Absolute URLs found inside JS source.
JS_ABSOLUTE_URL_RE = re.compile(
    r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")

# Root-relative API-style paths found inside JS source.
JS_PATH_RE = re.compile(
    r"""["'`](/(?:api|v\d+|graphql|auth|admin|users?|accounts?|static|assets|actuator)[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*)["'`]""")

# Potential-secret heuristics. These are PATTERNS, not proof: anything
# matched is labelled POTENTIAL and must be verified manually. Matched
# snippets are truncated to 80 characters in output.
SECRET_PATTERNS = [
    ("api_key",
     re.compile(r"""api[_-]?key\s*[:=]\s*['"][^'"]{8,}['"]""",
                re.IGNORECASE)),
    ("secret",
     re.compile(r"""secret\s*[:=]\s*['"][^'"]{8,}['"]""", re.IGNORECASE)),
    ("token",
     re.compile(r"""token\s*[:=]\s*['"][^'"]{8,}['"]""", re.IGNORECASE)),
    ("password",
     re.compile(r"""password\s*[:=]\s*['"][^'"]{4,}['"]""", re.IGNORECASE)),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
]


# ---------------------------------------------------------------------------
# Cloudflare origin discovery (--find-origin)
# ---------------------------------------------------------------------------

# Published Cloudflare IPv4 ranges (https://www.cloudflare.com/ips).
# NOTE: 104.16.0.0 is a /13, NOT /12 - 104.28.0.0/14 is not Cloudflare.
# Refresh this list from cloudflare.com/ips if Cloudflare publishes changes.
CLOUDFLARE_IPV4_RANGES = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
]

_CLOUDFLARE_NETWORKS = [ipaddress.ip_network(c)
                        for c in CLOUDFLARE_IPV4_RANGES]


def is_cloudflare_ip(ip):
    """True if the IPv4 address belongs to a published Cloudflare range."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CLOUDFLARE_NETWORKS)


# Subdomain prefixes that often point straight at the origin server instead
# of the CDN (forgotten DNS records are the classic origin leak).
ORIGIN_HOSTNAMES = [
    "mail", "ftp", "direct", "origin", "smtp", "pop", "imap", "webmail",
    "cpanel", "cp", "ssh", "vpn", "remote", "admin", "beta", "dev",
    "staging", "test", "old", "backup", "api", "static", "media", "img",
    "files", "download", "git", "svn", "ns1", "ns2", "mx", "email",
]

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>",
                       re.IGNORECASE | re.DOTALL)


def extract_title(body):
    """Return the page <title> text, or None."""
    if not body:
        return None
    m = _TITLE_RE.search(body)
    if not m:
        return None
    title = re.sub(r"\s+", " ", m.group(1)).strip()
    return title or None


def resolve_host(host):
    """Return a list of unique IPv4 addresses for host, [] on failure."""
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET,
                                   socket.SOCK_STREAM)
    except Exception:
        return []
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


def query_crtsh(domain, timeout=20):
    """Collect historical subdomains from crt.sh Certificate Transparency.

    Returns a sorted, deduplicated list of subdomain names, [] on failure.
    """
    url = "https://crt.sh/?q=%25.{}&output=json".format(
        urllib.parse.quote(domain))
    req = urllib.request.Request(
        url, headers={"User-Agent": random.choice(USER_AGENTS)})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
    except Exception:
        return []
    names = set()
    for entry in data:
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower()
            if name.startswith("*."):
                name = name[2:]
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)


def _decode_body(raw, headers):
    """Undo chunked transfer encoding and gzip, best effort."""
    body = raw
    if headers.get("transfer-encoding", "").lower() == "chunked":
        out = b""
        buf = body
        while True:
            line, _, rest = buf.partition(b"\r\n")
            try:
                size = int(line.strip().split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out += rest[:size]
            buf = rest[size + 2:]
        body = out
    if headers.get("content-encoding", "").lower() == "gzip":
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    return body


def fetch_direct_ip(ip, domain, timeout=10):
    """GET https://<ip>/ with Host header and SNI set to the target domain.

    Tries a verified TLS handshake first; on certificate mismatch it falls
    back to an unverified handshake (the mismatch is expected when talking
    to the origin directly and is recorded, not fatal). Returns a dict with
    keys: ip, reachable, status, server, title, cert_matches, error.
    """
    result = {"ip": ip, "reachable": False, "status": None, "server": None,
              "title": None, "cert_matches": None, "error": None}
    request = (
        "GET / HTTP/1.1\r\n"
        "Host: {domain}\r\n"
        "User-Agent: {ua}\r\n"
        "Accept: text/html,*/*\r\n"
        "Connection: close\r\n\r\n"
    ).format(domain=domain, ua=random.choice(USER_AGENTS))

    for verify in (True, False):
        ctx = ssl.create_default_context()
        if verify:
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        sock = None
        ssock = None
        try:
            sock = socket.create_connection((ip, 443), timeout=timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=domain)
            ssock.settimeout(timeout)
            ssock.sendall(request.encode("utf-8", errors="ignore"))
            data = b""
            while True:
                chunk = ssock.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 2000000:
                    break
        except (ssl.SSLCertVerificationError, ssl.CertificateError):
            continue  # cert mismatch: retry without verification
        except Exception as e:
            result["error"] = str(e)
            return result
        finally:
            for s in (ssock, sock):
                try:
                    if s is not None:
                        s.close()
                except Exception:
                    pass

        head, _, raw_body = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        status = None
        if lines and len(lines[0].split()) > 1:
            try:
                status = int(lines[0].split()[1])
            except ValueError:
                status = None
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                key, _, val = line.partition(b":")
                headers[key.decode("utf-8", "ignore").strip().lower()] = \
                    val.decode("utf-8", "ignore").strip()
        body = _decode_body(raw_body, headers).decode("utf-8",
                                                      errors="ignore")
        result.update({
            "reachable": True,
            "status": status,
            "server": headers.get("server"),
            "title": extract_title(body),
            "cert_matches": verify,
        })
        return result

    result["error"] = "TLS handshake failed (verified and unverified)"
    return result


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def log_ok(msg):
    print("[OK] " + msg)


def log_warn(msg):
    print("[!] " + msg)


def log_info(msg):
    print("[-] " + msg)


def random_ip():
    """Return a random, plausible public IPv4 address (header spoofing only)."""
    first = random.choice([x for x in range(1, 224) if x not in (10, 127, 169, 172, 192)])
    return "{}.{}.{}.{}".format(first, random.randint(0, 255),
                               random.randint(0, 255), random.randint(1, 254))


def random_headers():
    """Build one request's worth of varied, browser-like headers."""
    ip = random_ip()
    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                  "image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": random.choice(ACCEPT_LANGUAGES),
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "X-Forwarded-For": ip,
        "X-Real-IP": ip,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirect handler that refuses to follow redirects.

    Returning None makes urllib raise HTTPError with the original 3xx
    status, so the caller sees the raw redirect status and Location
    header instead of the final page.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class StealthScanner:
    """Sequential, low-profile scanner. One request at a time, with jitter."""

    def __init__(self, target, delay_min=1.0, delay_max=3.0,
                 timeout=10, proxy=None):
        self.target = target.rstrip("/")
        self.delay_min = delay_min
        self.delay_max = delay_max
        self.timeout = timeout
        self.proxy = proxy
        # Cached homepage fetch (run() fills these; js_scan reuses them so
        # the homepage is not fetched twice when --scan and --js-scan run
        # together).
        self.homepage_body = None
        self.homepage_status = None
        self.report = {
            "tool": "stealthscan",
            "version": VERSION,
            "target": self.target,
            "waf": [],
            "security_headers": {},
            "paths": {},
            "reflected_canary": None,
            "sql_error_probe": None,
            "find_origin": None,
            "subdomains": None,
            "dir_brute": None,
            "js_scan": None,
        }

    # -- request plumbing ---------------------------------------------------

    def _opener(self, follow_redirects=True):
        if self.proxy:
            handlers = [urllib.request.ProxyHandler(
                {"http": self.proxy, "https": self.proxy})]
        else:
            handlers = [urllib.request.ProxyHandler({})]
        if not follow_redirects:
            handlers.append(_NoRedirect())
        return urllib.request.build_opener(*handlers)

    def _sleep_jitter(self):
        delay = random.uniform(self.delay_min, self.delay_max)
        time.sleep(delay)

    def get(self, url, follow_redirects=True):
        """One quiet GET. Returns (status, headers_dict, body_text).

        With follow_redirects=False the raw 3xx status and its Location
        header are returned instead of following the redirect.
        """
        req = urllib.request.Request(url, headers=random_headers(),
                                     method="GET")
        try:
            with self._opener(follow_redirects).open(
                    req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                return resp.status, dict(resp.headers), body
        except urllib.error.HTTPError as e:
            try:
                body = e.read().decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            return e.code, dict(e.headers), body
        except Exception as e:
            return None, {}, "request error: {}".format(e)

    # -- checks --------------------------------------------------------------

    def detect_waf(self, headers, body):
        """Fingerprint WAF/CDN from headers, cookies and body markers."""
        found = set()
        lowered = {k.lower(): str(v).lower() for k, v in headers.items()}
        for key, name in WAF_HEADERS.items():
            if ":" in key:
                h, _, val = key.partition(":")
                if h.strip() in lowered and val.strip() in lowered[h.strip()]:
                    found.add(name)
            elif key in lowered or key in lowered.get("set-cookie", ""):
                found.add(name)
        body_low = body.lower()
        for marker, name in WAF_BODY_MARKERS.items():
            if marker in body_low:
                found.add(name)
        self.report["waf"] = sorted(found)
        return sorted(found)

    def check_security_headers(self, headers):
        lowered = {k.lower() for k in headers}
        result = {}
        for header in SECURITY_HEADERS:
            present = header.lower() in lowered
            result[header] = present
            if present:
                log_ok("Header present: {}".format(header))
            else:
                log_warn("Header missing: {}".format(header))
        self.report["security_headers"] = result
        return result

    def check_paths(self):
        for path, desc in SENSITIVE_PATHS:
            url = self.target + path
            status, _, _ = self.get(url)
            self.report["paths"][path] = status
            if status is None:
                log_info("{:>14}  -> no response ({})".format(path, desc))
            elif status == 200:
                log_warn("{:>14}  -> {}  [EXISTS - {}]".format(path, status, desc))
            elif status in (301, 302, 307, 308):
                log_info("{:>14}  -> {}  [redirect]".format(path, status))
            elif status == 403:
                log_info("{:>14}  -> {}  [forbidden]".format(path, status))
            else:
                log_info("{:>14}  -> {}".format(path, status))
            self._sleep_jitter()

    def check_reflected_canary(self):
        canary = "sscan{}".format(random.randint(100000, 999999))
        url = self.target + "/?q=" + urllib.parse.quote(canary)
        status, _, body = self.get(url)
        reflected = bool(status) and canary in body
        self.report["reflected_canary"] = {
            "canary": canary, "reflected": reflected, "status": status,
        }
        if reflected:
            log_warn("Canary '{}' REFLECTED in response (possible XSS "
                     "sink - verify manually)".format(canary))
        else:
            log_ok("Canary '{}' not reflected".format(canary))
        self._sleep_jitter()

    def check_sql_error(self):
        url = self.target + "/?id=1%27"
        status, _, body = self.get(url)
        low = body.lower()
        hits = [p for p in SQL_ERROR_PATTERNS if p in low]
        self.report["sql_error_probe"] = {
            "status": status, "error_strings_found": hits,
        }
        if hits:
            log_warn("SQL error strings found in response: {}"
                     .format(", ".join(hits)))
        else:
            log_ok("No SQL error strings in response")
        self._sleep_jitter()

    # -- Cloudflare origin discovery ----------------------------------------

    def find_origin(self):
        """Try to find the real origin IP behind Cloudflare.

        The honest way to 'bypass' Cloudflare is not to fight it, but to
        find the origin server's real IP and talk to it directly. Returns
        True when the discovery ran to completion, False on fatal errors
        (e.g. DNS totally unavailable).
        """
        parsed = urllib.parse.urlparse(self.target)
        domain = (parsed.netloc or "").split(":")[0].lower()
        if not domain:
            log_warn("Could not parse a domain from target URL")
            return False

        print("== Cloudflare origin discovery for {} ==".format(domain))
        if self.proxy:
            log_info("Note: direct-IP probing ignores --proxy by design")

        # [1] Resolve the target and check whether it is on Cloudflare.
        print("\n-- [1/5] Resolving target --")
        target_ips = resolve_host(domain)
        if not target_ips:
            log_warn("Could not resolve {} (DNS unavailable?)".format(domain))
            return False
        cf_ips = [ip for ip in target_ips if is_cloudflare_ip(ip)]
        print("    Resolved IPs: {}".format(", ".join(target_ips)))
        if not cf_ips:
            log_ok("Target does NOT appear to be behind Cloudflare "
                   "({} not in Cloudflare ranges)".format(
                       ", ".join(target_ips)))
            self.report["find_origin"] = {
                "domain": domain, "behind_cloudflare": False,
                "cloudflare_ips": [], "candidates": [],
            }
            return True
        log_warn("Target IS behind Cloudflare: {}".format(", ".join(cf_ips)))

        # [2] Baseline: the Cloudflare-fronted response, for comparison.
        print("\n-- [2/5] Baseline request (through Cloudflare) --")
        base_status, base_headers, base_body = self.get(self.target + "/")
        lowered = {k.lower(): v for k, v in base_headers.items()}
        baseline = {"status": base_status,
                    "server": lowered.get("server"),
                    "title": extract_title(base_body)}
        if base_status is None:
            log_warn("Baseline request failed: {}".format(base_body))
        else:
            log_ok("Baseline: HTTP {} | Server: {} | Title: {}".format(
                base_status, baseline["server"] or "-",
                baseline["title"] or "-"))
        self._sleep_jitter()

        # [3] crt.sh Certificate Transparency: historical subdomains.
        print("\n-- [3/5] Certificate Transparency (crt.sh) --")
        subdomains = query_crtsh(domain)
        if subdomains:
            log_ok("Found {} historical subdomains".format(len(subdomains)))
            for name in subdomains[:20]:
                print("    - {}".format(name))
            if len(subdomains) > 20:
                print("    ... and {} more".format(len(subdomains) - 20))
        else:
            log_info("crt.sh returned nothing (offline or no certificates)")
        self._sleep_jitter()

        # [4] Probe origin-leaking hostnames for non-Cloudflare IPs.
        print("\n-- [4/5] Probing origin-leaking hostnames --")
        candidates = {}  # ip -> [hostnames that resolve to it]
        for prefix in ORIGIN_HOSTNAMES:
            host = "{}.{}".format(prefix, domain)
            ips = resolve_host(host)
            for ip in ips:
                if not is_cloudflare_ip(ip):
                    candidates.setdefault(ip, []).append(host)
            time.sleep(0.2)
        if not candidates:
            log_info("No non-Cloudflare IPs found via hostname probing")
        else:
            for ip, hosts in sorted(candidates.items()):
                log_ok("Candidate origin {} (via {})".format(
                    ip, ", ".join(hosts)))

        # [5] Verify each candidate with a direct HTTPS request.
        print("\n-- [5/5] Verifying candidates (direct HTTPS, SNI={}) --"
              .format(domain))
        verified = []
        for ip in sorted(candidates):
            res = fetch_direct_ip(ip, domain, timeout=self.timeout)
            if not res["reachable"]:
                log_info("{} unreachable ({}) - discarded".format(
                    ip, res["error"] or "no response"))
                continue
            title_match = bool(baseline.get("title") and res["title"] and
                               baseline["title"].lower() ==
                               res["title"].lower())
            status_match = bool(baseline.get("status") and
                               res["status"] == baseline["status"])
            confidence = "HIGH" if title_match else "LOW"
            entry = {
                "ip": ip,
                "via_hostnames": candidates[ip],
                "confidence": confidence,
                "status": res["status"],
                "server": res["server"],
                "title": res["title"],
                "cert_matches_domain": res["cert_matches"],
                "title_matches_baseline": title_match,
                "status_matches_baseline": status_match,
            }
            verified.append(entry)
            if confidence == "HIGH":
                log_warn("HIGH confidence origin: {} (HTTP {} | title "
                         "matches baseline)".format(ip, res["status"]))
            else:
                log_info("LOW confidence: {} (HTTP {} | title: {} | "
                         "server: {})".format(
                             ip, res["status"], res["title"] or "-",
                             res["server"] or "-"))
            if res["cert_matches"] is False:
                log_info("    (TLS certificate does NOT match {} - "
                         "expected for direct origin access)".format(domain))
            self._sleep_jitter()

        print("\n== Origin discovery summary ==")
        if verified:
            for entry in verified:
                print("[{}] {}  (via {})".format(
                    entry["confidence"], entry["ip"],
                    ", ".join(entry["via_hostnames"])))
        else:
            print("[-] No origin IP confirmed.")
        print("\nNote: if the origin firewall only accepts Cloudflare IPs, "
              "direct access will fail. Then the correct approach is a real "
              "browser session (e.g. FlareSolverr), not header tricks.")

        self.report["find_origin"] = {
            "domain": domain,
            "behind_cloudflare": True,
            "cloudflare_ips": cf_ips,
            "crtsh_subdomains": subdomains,
            "candidates": verified,
        }
        return True

    # -- Subdomain enumeration ----------------------------------------------

    def enum_subdomains(self):
        """Enumerate subdomains via crt.sh + DNS wordlist, probe liveness.

        Returns True on completion. Results go to report["subdomains"].
        """
        parsed = urllib.parse.urlparse(self.target)
        domain = (parsed.netloc or "").split(":")[0].lower()
        if not domain:
            log_warn("Could not parse a domain from target URL")
            return False

        print("== Subdomain enumeration for {} ==".format(domain))

        # [1] Historical subdomains from Certificate Transparency.
        print("\n-- crt.sh (Certificate Transparency) --")
        discovered = {}
        for name in query_crtsh(domain):
            discovered[name] = resolve_host(name)
        if discovered:
            log_ok("crt.sh returned {} historical subdomains"
                   .format(len(discovered)))
        else:
            log_info("crt.sh returned nothing (offline or no certificates)")

        # [2] Built-in DNS wordlist.
        print("\n-- DNS wordlist ({} names) --".format(len(SUBDOMAIN_WORDLIST)))
        found_by_dns = 0
        for prefix in SUBDOMAIN_WORDLIST:
            host = "{}.{}".format(prefix, domain)
            if host not in discovered:
                ips = resolve_host(host)
                if ips:
                    discovered[host] = ips
                    found_by_dns += 1
            time.sleep(0.1)
        log_ok("DNS wordlist found {} additional subdomains"
               .format(found_by_dns))

        if not discovered:
            log_info("No subdomains found at all")
            self.report["subdomains"] = []
            return True

        # [3] Liveness probe for each subdomain (https, fallback http).
        print("\n-- Probing {} subdomains (one GET each) --"
              .format(len(discovered)))
        results = []
        for sub in sorted(discovered):
            ips = discovered[sub]
            behind_cf = any(is_cloudflare_ip(ip) for ip in ips)
            status = None
            for scheme in ("https", "http"):
                st, _, _ = self.get("{}://{}/".format(scheme, sub))
                if st is not None:
                    status = st
                    break
            live = status is not None
            results.append({
                "subdomain": sub,
                "ips": ips,
                "live": live,
                "status": status,
                "behind_cloudflare": behind_cf,
            })
            ip_show = ips[0] if ips else "-"
            cf_tag = " [Cloudflare]" if behind_cf else ""
            if live:
                log_ok("{:<40} {:<15} HTTP {}{}".format(
                    sub, ip_show, status, cf_tag))
            else:
                log_info("{:<40} {:<15} unreachable{}".format(
                    sub, ip_show, cf_tag))
            self._sleep_jitter()

        live_count = sum(1 for r in results if r["live"])
        print("\n{} subdomains total, {} live.".format(len(results),
                                                       live_count))
        self.report["subdomains"] = results
        return True

    # -- Directory brute-force ----------------------------------------------

    def dir_brute(self, wordlist_file=None):
        """Brute-force common paths (built-in or custom wordlist).

        Reports only interesting statuses (200, 3xx, 401, 403); 404s and
        other misses are counted quietly. Results go to report["dir_brute"].
        """
        if wordlist_file:
            try:
                with open(wordlist_file, "r", encoding="utf-8",
                          errors="ignore") as f:
                    paths = []
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            paths.append(line)
            except OSError as e:
                log_warn("Could not read wordlist {}: {}".format(
                    wordlist_file, e))
                return False
        else:
            paths = list(DIR_WORDLIST)

        print("== Directory brute-force: {} paths on {} ==".format(
            len(paths), self.target))
        if not wordlist_file:
            log_info("Built-in wordlist. Use --wordlist for a custom one.")
        print("    (Tip: dir brute-force is noisy by nature - use higher "
              "--delay-min / --delay-max on real targets.)")

        findings = []
        ignored = 0
        for raw in paths:
            path = "/" + raw.lstrip("/")
            url = self.target + path
            status, headers, _ = self.get(url, follow_redirects=False)
            if status in (200, 301, 302, 307, 308, 401, 403):
                lowered = {k.lower(): v for k, v in headers.items()}
                entry = {"path": path, "status": status}
                if status in (301, 302, 307, 308):
                    entry["location"] = lowered.get("location")
                findings.append(entry)
                if status == 200:
                    log_warn("{}  -> 200  [EXISTS]".format(path))
                elif status in (301, 302, 307, 308):
                    log_info("{}  -> {}  [redirect -> {}]".format(
                        path, status, lowered.get("location") or "-"))
                elif status == 403:
                    log_info("{}  -> 403  [forbidden - exists?]".format(path))
                else:
                    log_info("{}  -> 401  [auth required]".format(path))
            else:
                ignored += 1
            self._sleep_jitter()

        print("\n{} interesting, {} ignored (404/other)."
              .format(len(findings), ignored))
        self.report["dir_brute"] = findings
        return True

    # -- JS endpoint finder --------------------------------------------------

    def js_scan(self):
        """Download page scripts, extract endpoints + potential secrets.

        Secrets are heuristics only (POTENTIAL - verify manually) and are
        printed truncated to 80 chars. Results go to report["js_scan"].
        """
        print("== JS endpoint finder for {} ==".format(self.target))

        # Reuse the homepage fetch from --scan when available.
        if self.homepage_body is not None:
            status, body = self.homepage_status, self.homepage_body
        else:
            status, _, body = self.get(self.target + "/")
        if status is None:
            log_warn("Could not fetch homepage: {}".format(body))
            return False

        srcs = SCRIPT_SRC_RE.findall(body)
        urls = []
        for src in srcs:
            src = src.strip()
            if not src or src.lower().startswith("data:"):
                continue
            full = urllib.parse.urljoin(self.target + "/", src)
            if full not in urls:
                urls.append(full)
        urls = urls[:10]
        if not urls:
            log_info("No external <script src> tags found on the homepage")
            self.report["js_scan"] = []
            return True
        log_ok("Found {} external script(s) (capped at 10)".format(len(urls)))

        results = []
        for js_url in urls:
            st, _, js_body = self.get(js_url)
            if st is None:
                log_info("{} - could not fetch".format(js_url))
                results.append({"script_url": js_url, "status": None,
                                "endpoints": [], "potential_secrets": []})
                self._sleep_jitter()
                continue
            if len(js_body.encode("utf-8", errors="ignore")) > 1000000:
                log_info("{} - skipped (over 1 MB)".format(js_url))
                results.append({"script_url": js_url, "status": st,
                                "endpoints": [], "potential_secrets": [],
                                "skipped": "over 1 MB"})
                self._sleep_jitter()
                continue

            endpoints = []
            for match in JS_ABSOLUTE_URL_RE.findall(js_body):
                if match not in endpoints:
                    endpoints.append(match)
            for match in JS_PATH_RE.findall(js_body):
                if match not in endpoints:
                    endpoints.append(match)
            endpoints = endpoints[:50]

            secrets = []
            seen = set()
            for kind, pattern in SECRET_PATTERNS:
                for match in pattern.findall(js_body):
                    snippet = match[:80]
                    if (kind, snippet) not in seen:
                        seen.add((kind, snippet))
                        secrets.append({"type": kind, "snippet": snippet})

            print("\n-- {} (HTTP {}) --".format(js_url, st))
            if endpoints:
                log_ok("{} endpoint(s) found:".format(len(endpoints)))
                for ep in endpoints[:15]:
                    print("    - {}".format(ep))
                if len(endpoints) > 15:
                    print("    ... and {} more (see JSON report)".format(
                        len(endpoints) - 15))
            else:
                log_info("No endpoints found")
            if secrets:
                for s in secrets:
                    log_warn("POTENTIAL {} (verify manually): {}".format(
                        s["type"], s["snippet"]))
            else:
                log_ok("No potential secrets found")
            results.append({"script_url": js_url, "status": st,
                            "endpoints": endpoints,
                            "potential_secrets": secrets})
            self._sleep_jitter()

        self.report["js_scan"] = results
        return True

    # -- main flow -----------------------------------------------------------

    def run(self):
        print("Target : {}".format(self.target))
        print("Delay  : {:.1f}-{:.1f}s random + jitter, sequential requests"
              .format(self.delay_min, self.delay_max))
        if self.proxy:
            print("Proxy  : {}".format(self.proxy))
        print("")

        print("== [1/5] Baseline request + WAF fingerprint ==")
        status, headers, body = self.get(self.target + "/")
        self.homepage_status = status
        self.homepage_body = body
        if status is None:
            log_warn("Target unreachable: {}".format(body))
            return False
        log_ok("Baseline request returned HTTP {}".format(status))
        waf = self.detect_waf(headers, body)
        if waf:
            log_warn("WAF/CDN detected: {}".format(", ".join(waf)))
        else:
            log_ok("No known WAF/CDN signature detected")
        self._sleep_jitter()

        print("\n== [2/5] Security headers audit ==")
        self.check_security_headers(headers)

        print("\n== [3/5] Sensitive-path probe ==")
        self.check_paths()

        print("\n== [4/5] Reflected-input probe (canary) ==")
        self.check_reflected_canary()

        print("\n== [5/5] SQL-error probe (detection only) ==")
        self.check_sql_error()

        print("\nScan finished. Review the findings above; anything marked "
              "[!] deserves a manual look (with authorization).")
        return True


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="StealthScan v{} - lightweight stealth web scanner for "
                    "authorized bug bounty recon.".format(VERSION),
        epilog="Only test targets you own or are authorized to test.")
    parser.add_argument("-u", "--url", required=True,
                        help="Target base URL, e.g. https://target.com")
    parser.add_argument("--delay-min", type=float, default=1.0,
                        help="Minimum delay between requests in seconds "
                             "(default: 1.0)")
    parser.add_argument("--delay-max", type=float, default=3.0,
                        help="Maximum delay between requests in seconds "
                             "(default: 3.0)")
    parser.add_argument("--timeout", type=float, default=10,
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--proxy", default=None,
                        help="Optional proxy, e.g. http://127.0.0.1:8080")
    parser.add_argument("--output", default=None,
                        help="Write JSON report to this file")
    parser.add_argument("--find-origin", action="store_true",
                        help="Discover the real origin IP behind Cloudflare "
                             "(standalone, or combined with --scan)")
    parser.add_argument("--scan", action="store_true",
                        help="Run the normal stealth scan (default unless "
                             "--find-origin is given alone)")
    parser.add_argument("--enum-subdomains", action="store_true",
                        help="Enumerate subdomains via crt.sh + a built-in "
                             "DNS wordlist, probe each for liveness")
    parser.add_argument("--dir-brute", action="store_true",
                        help="Brute-force common directories/paths "
                             "(built-in wordlist, or --wordlist <file>)")
    parser.add_argument("--wordlist", default=None,
                        help="Custom wordlist file for --dir-brute "
                             "(one path per line)")
    parser.add_argument("--js-scan", action="store_true",
                        help="Download page scripts and extract API "
                             "endpoints and potential secrets")
    parser.add_argument("--version", action="version",
                        version="stealthscan {}".format(VERSION))
    args = parser.parse_args(argv)

    if args.delay_min < 0 or args.delay_max < args.delay_min:
        parser.error("--delay-max must be >= --delay-min and both >= 0")

    if not re.match(r"^https?://", args.url, re.IGNORECASE):
        parser.error("URL must start with http:// or https://")

    scanner = StealthScanner(
        target=args.url,
        delay_min=args.delay_min,
        delay_max=args.delay_max,
        timeout=args.timeout,
        proxy=args.proxy,
    )
    print(BANNER)

    # Sections to run, in order. The normal scan runs when --scan is given
    # or when no feature flag was given at all (default behaviour).
    todo = []
    if args.find_origin:
        todo.append("origin")
    if args.enum_subdomains:
        todo.append("enum")
    if args.dir_brute:
        todo.append("dir")
    if args.js_scan:
        todo.append("js")
    if args.scan or not todo:
        todo.append("scan")

    ok = True
    for i, section in enumerate(todo):
        if i > 0:
            print("")
        if section == "origin":
            ok = scanner.find_origin() and ok
        elif section == "enum":
            ok = scanner.enum_subdomains() and ok
        elif section == "dir":
            ok = scanner.dir_brute(wordlist_file=args.wordlist) and ok
        elif section == "js":
            ok = scanner.js_scan() and ok
        elif section == "scan":
            ok = scanner.run() and ok

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(scanner.report, f, indent=2)
        print("\nJSON report written to: {}".format(args.output))

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
