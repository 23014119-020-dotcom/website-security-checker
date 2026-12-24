#!/usr/bin/env python3
"""Check a website's HTTPS setup and security headers, and write a report.

The program works in three steps:
  1. collect - make a few normal connections and write down the facts
  2. judge   - compare the facts with OWASP advice and create Findings
  3. report  - print the findings, or write them as Markdown or JSON

It sends no attacks: only normal page requests and TLS handshakes. Even so, use
it only on a website that you own or have written permission to test.
"""

import argparse
import http.client
import json
import re
import socket
import ssl
import sys
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

TIMEOUT = 10
USER_AGENT = "website-security-checker"

# -------------------------------------------------------------- 1. collect


@dataclass
class Facts:
    host: str
    page: str = ""  # the address that was judged, after redirects
    status: int = 0
    headers: list = field(default_factory=list)  # (lowercase name, value) pairs
    tls_version: str = ""
    certificate_error: str = ""
    certificate_days_left: int | None = None
    # True or False when known, None when we could not test it.
    old_tls: dict = field(default_factory=dict)
    redirects_to_https: bool | None = None

    def header(self, name):
        """All values of a header joined, or "" when it is missing."""
        return ", ".join(value for key, value in self.headers if key == name).strip()


class CheckError(Exception):
    """The site could not be reached at all."""


def connect(host, port, proxy=None):
    """Open a plain connection, straight or through an HTTP proxy such as Burp."""
    if not proxy:
        return socket.create_connection((host, port), TIMEOUT)
    sock = socket.create_connection(proxy, TIMEOUT)
    sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    answer = b""
    while b"\r\n\r\n" not in answer:
        part = sock.recv(1)  # one byte at a time, so we never read past the headers
        if not part or len(answer) > 65536:
            break
        answer += part
    if not re.match(rb"HTTP/1\.[01] 200 ", answer):
        sock.close()
        raise OSError(f"the proxy refused {host}:{port}")
    return sock


def no_verify_context():
    """For reading a page whose certificate is already known to be bad, and for
    asking about old TLS versions. Nothing secret is ever sent over it."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def supports_tls(host, port, version, proxy=None):
    """True if the server accepts this old TLS version, False if it refuses,
    None if our own computer is not able to ask."""
    context = no_verify_context()
    try:
        # Modern OpenSSL hides old versions. Level 0 lets us offer them.
        context.set_ciphers("ALL:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # asking is the point
            context.minimum_version = context.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None
    try:
        sock = connect(host, port, proxy)
    except OSError:
        return None
    with sock:
        try:
            with context.wrap_socket(sock, server_hostname=host):
                return True
        except ssl.SSLError as error:
            return None if "NO_PROTOCOLS_AVAILABLE" in str(error) else False
        except ConnectionResetError:
            return False
        except OSError:
            return None


def get(sock, host, path):
    """Send one GET request on an open connection. Return status and headers."""
    connection = http.client.HTTPConnection(host, timeout=TIMEOUT)
    connection.sock = sock
    try:
        connection.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
        response = connection.getresponse()
        return response.status, [(k.lower(), v) for k, v in response.getheaders()]
    finally:
        connection.close()


def location(headers):
    return next((value for key, value in headers if key == "location"), "")


def check_certificate(facts, port, trusted, proxy):
    """Do one strict handshake, as a browser would."""
    try:
        with connect(facts.host, port, proxy) as sock:
            with trusted.wrap_socket(sock, server_hostname=facts.host) as tls:
                facts.tls_version = tls.version()
                expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                left = expires - datetime.now(timezone.utc).timestamp()
                facts.certificate_days_left = int(left // 86400)
    except ssl.SSLCertVerificationError as error:
        facts.certificate_error = error.verify_message
    except OSError as error:
        raise CheckError(f"Could not open https://{facts.host}: {error}") from error


def check_redirect(host, http_port):
    """Does plain http send visitors to https?"""
    try:
        status, headers = get(connect(host, http_port), host, "/")
    except ConnectionRefusedError:
        return True  # nothing answers on http, so nobody can use it by mistake
    except (OSError, http.client.HTTPException):
        return None
    return 300 <= status < 400 and location(headers).lower().startswith("https://")


def collect(host, port=443, http_port=80, ca_file=None, proxy=None):
    facts = Facts(host)
    trusted = ssl.create_default_context(cafile=ca_file)
    check_certificate(facts, port, trusted, proxy)
    context = no_verify_context() if facts.certificate_error else trusted

    path = "/"
    for _ in range(5):  # follow redirects, but never leave the host we may test
        try:
            tls = context.wrap_socket(connect(host, port, proxy), server_hostname=host)
            facts.tls_version = facts.tls_version or tls.version()
            facts.status, facts.headers = get(tls, host, path)
        except (OSError, http.client.HTTPException) as error:
            raise CheckError(f"Could not read https://{host}{path}: {error}") from error
        facts.page = f"https://{host}{path}"
        target = location(facts.headers)
        if not 300 <= facts.status < 400 or not target:
            break
        parts = urlsplit(urljoin(facts.page, target))
        if parts.scheme != "https" or parts.hostname != host:
            raise CheckError(f"{host} sends visitors to {parts.scheme}://{parts.hostname}. "
                             "If you may test that host, check it instead.")
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    else:
        raise CheckError(f"{host} redirects too many times.")

    facts.old_tls = {
        "TLS 1.0": supports_tls(host, port, ssl.TLSVersion.TLSv1, proxy),
        "TLS 1.1": supports_tls(host, port, ssl.TLSVersion.TLSv1_1, proxy),
    }
    facts.redirects_to_https = None if proxy else check_redirect(host, http_port)
    return facts


# ---------------------------------------------------------------- 2. judge

SEVERITIES = ["high", "medium", "low", "info"]
# Each weakness (CWE) and the OWASP Top 10:2025 category that lists it.
OWASP = {
    "CWE-200": "A01 Broken Access Control",
    "CWE-295": "A07 Authentication Failures",
    "CWE-319": "A04 Cryptographic Failures",
    "CWE-327": "A04 Cryptographic Failures",
    "CWE-614": "A02 Security Misconfiguration",
    "CWE-693": "A06 Insecure Design",
    "CWE-1004": "A02 Security Misconfiguration",
    "CWE-1021": "A06 Insecure Design",
    "CWE-1275": "A01 Broken Access Control",
}
SIX_MONTHS = 15_552_000  # seconds


@dataclass
class Finding:
    severity: str
    title: str
    seen: str
    risk: str
    fix: str
    cwe: str


def judge_tls(facts):
    if facts.certificate_error:
        yield Finding("high", "The certificate is not trusted", facts.certificate_error,
                      "Browsers show a warning, and visitors cannot tell the real site from a fake one.",
                      "Install a valid certificate for this exact name.", "CWE-295")
    elif facts.certificate_days_left < 14:
        yield Finding("medium", "The certificate expires soon", f"{facts.certificate_days_left} days left",
                      "When it expires, browsers block the site.",
                      "Renew it now and set up automatic renewal.", "CWE-295")
    accepted = [name for name, answer in facts.old_tls.items() if answer]
    if accepted:
        yield Finding("medium", "Old TLS versions are accepted", ", ".join(accepted),
                      "These versions have known weaknesses.",
                      "Allow only TLS 1.2 and TLS 1.3.", "CWE-327")
    if facts.redirects_to_https is False:
        yield Finding("medium", "http is not sent to https", "http:// answers without a redirect to https://",
                      "Someone on the same network can read or change the page.",
                      "Redirect every http request to https.", "CWE-319")

    hsts = facts.header("strict-transport-security")
    age = re.search(r'max-age\s*=\s*"?(\d+)', hsts, re.I)
    if not age or int(age[1]) == 0:
        yield Finding("medium", "HSTS is missing", hsts or "no Strict-Transport-Security header",
                      "The browser may try http first, where an attacker can step in.",
                      "Strict-Transport-Security: max-age=63072000; includeSubDomains", "CWE-319")
    elif int(age[1]) < SIX_MONTHS:
        yield Finding("low", "HSTS time is short", hsts, "The protection ends soon after a visit.",
                      "Raise max-age to 63072000 (two years).", "CWE-319")


def parse_csp(text):
    """Turn "a b c; d e" into {"a": ["b", "c"], "d": ["e"]}."""
    policy = {}
    for part in text.lower().split(";"):
        words = part.split()
        if words:
            policy.setdefault(words[0], words[1:])  # browsers use the first copy
    return policy


def judge_headers(facts):
    csp_text = facts.header("content-security-policy")
    csp = parse_csp(csp_text)
    if not csp:
        yield Finding("medium", "No Content Security Policy", "no Content-Security-Policy header",
                      "If an attacker manages to insert a script, nothing stops it from running.",
                      "Start with: default-src 'self'; object-src 'none'; base-uri 'self'. "
                      "Try it in Report-Only mode first.", "CWE-693")
    else:
        scripts = csp.get("script-src", csp.get("default-src"))
        # Browsers ignore 'unsafe-inline' when a nonce or hash is also there.
        strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts or [])
        if scripts is None:
            weak = "scripts are not limited"
        elif "*" in scripts:
            weak = "scripts are allowed from any site"
        elif "'unsafe-inline'" in scripts and not strict:
            weak = "'unsafe-inline' is allowed for scripts"
        else:
            weak = ""
        if weak:
            yield Finding("low", "Content Security Policy is weak", weak,
                          "An inserted script could still run.",
                          "Allow scripts by nonce or hash instead.", "CWE-693")

    frame_header = facts.header("x-frame-options").lower()
    if "frame-ancestors" not in csp and frame_header not in ("deny", "sameorigin"):
        yield Finding("medium", "The site can be put inside another page",
                      frame_header or "no frame-ancestors and no X-Frame-Options",
                      "A fake page can hide this site under its own buttons (clickjacking).",
                      "Content-Security-Policy: frame-ancestors 'none'  (or X-Frame-Options: DENY)", "CWE-1021")

    if facts.header("x-content-type-options").lower() != "nosniff":
        yield Finding("low", "Browsers may guess file types", "no X-Content-Type-Options: nosniff",
                      "An uploaded file could be treated as a script.",
                      "X-Content-Type-Options: nosniff", "CWE-693")

    referrer = facts.header("referrer-policy").lower()
    if not referrer or "unsafe-url" in referrer:
        yield Finding("low", "Page addresses may leak to other sites", referrer or "no Referrer-Policy header",
                      "Links to other sites can carry the full address of the page.",
                      "Referrer-Policy: strict-origin-when-cross-origin", "CWE-200")

    if not facts.header("permissions-policy"):
        yield Finding("info", "Browser features are not limited", "no Permissions-Policy header",
                      "An inserted script could ask for the camera or location.",
                      "Permissions-Policy: geolocation=(), camera=(), microphone=()", "CWE-693")

    leaks = [f"{name}: {facts.header(name)}" for name in ("server", "x-powered-by", "x-aspnet-version")
             if facts.header(name) and (name != "server" or re.search(r"/\d", facts.header(name)))]
    if leaks:
        yield Finding("low", "The server tells its software", "; ".join(leaks),
                      "An attacker can look up known holes for that software.",
                      "Remove these headers or hide the version.", "CWE-200")


def judge_cookies(facts):
    checks = [
        ("secure", "medium", "Cookies can travel over http", "CWE-614", "Add Secure.",
         "The cookie can be read on an unsafe network."),
        ("httponly", "low", "Scripts can read cookies", "CWE-1004",
         "Add HttpOnly, unless the page's own script needs the cookie.",
         "An inserted script could steal the cookie."),
        ("samesite", "low", "Cookies have no SameSite rule", "CWE-1275", "Add SameSite=Lax or Strict.",
         "Another site may be able to send requests as the visitor (CSRF)."),
    ]
    cookies = [value for key, value in facts.headers if key == "set-cookie"]
    for attribute, severity, title, cwe, fix, risk in checks:
        # Only the names go in the report. The values can be secret.
        names = [c.split("=", 1)[0].strip() for c in cookies
                 if attribute not in {p.split("=")[0].strip().lower() for p in c.split(";")[1:]}]
        if names:
            yield Finding(severity, title, ", ".join(names), risk, fix, cwe)


def judge(facts):
    findings = [*judge_tls(facts), *judge_headers(facts), *judge_cookies(facts)]
    return sorted(findings, key=lambda f: SEVERITIES.index(f.severity))


def not_tested(facts):
    """Things we could not check. Silence would look like a pass."""
    items = [name for name, answer in facts.old_tls.items() if answer is None]
    if facts.redirects_to_https is None:
        items.append("redirect from http to https")
    if facts.status >= 400:
        items.append(f"the normal page (the site answered with error {facts.status}, "
                     "so its real headers may be different)")
    return items


# --------------------------------------------------------------- 3. report


def clean(text):
    """Header values come from the website. Keep them from changing the look of
    the terminal or adding links and HTML to the report."""
    return re.sub(r"[^ -~]|[`<>|]", "?", text)[:200]


def summary(findings):
    counts = [(s, sum(f.severity == s for f in findings)) for s in SEVERITIES]
    return ", ".join(f"{n} {s}" for s, n in counts if n) or "no problems found"


def to_text(facts, findings):
    lines = [f"{clean(facts.page)} (status {facts.status}, {facts.tls_version})", summary(findings)]
    for f in findings:
        lines += ["", f"[{f.severity.upper()}] {f.title}", f"  seen  {clean(f.seen)}", f"  risk  {f.risk}",
                  f"  fix   {f.fix}", f"  ref   {f.cwe}, OWASP {OWASP[f.cwe]}"]
    if not_tested(facts):
        lines += ["", "Could not test: " + ", ".join(not_tested(facts))]
    return "\n".join(lines) + "\n"


def to_markdown(facts, findings):
    lines = [f"# Website security report: {facts.host}", "",
             f"- Page: `{clean(facts.page)}` (status {facts.status})",
             f"- Date: {datetime.now(timezone.utc):%Y-%m-%d}",
             f"- Connection: {facts.tls_version}",
             f"- Certificate: {facts.certificate_error or f'valid, {facts.certificate_days_left} days left'}",
             f"- Result: {summary(findings)}"]
    if not_tested(facts):
        lines.append(f"- Could not test: {', '.join(not_tested(facts))}")
    for number, f in enumerate(findings, 1):
        lines += ["", f"## {number}. {f.title}", "", f"- Severity: **{f.severity}**", f"- Seen: `{clean(f.seen)}`",
                  f"- Risk: {f.risk}", f"- Fix: `{f.fix}`" if ": " in f.fix else f"- Fix: {f.fix}",
                  f"- Reference: {f.cwe}, OWASP Top 10:2025 {OWASP[f.cwe]}"]
    return "\n".join(lines) + "\n"


def to_json(facts, findings):
    return json.dumps({
        "page": facts.page, "status": facts.status, "tls_version": facts.tls_version,
        "certificate_error": facts.certificate_error, "certificate_days_left": facts.certificate_days_left,
        "not_tested": not_tested(facts),
        "findings": [{**vars(f), "owasp": OWASP[f.cwe]} for f in findings],
    }, indent=2) + "\n"


FORMATS = {"text": to_text, "markdown": to_markdown, "json": to_json}


def host_and_port(text):
    parts = urlsplit(text if "//" in text else "//" + text)
    try:
        port = parts.port
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if not parts.hostname or not re.fullmatch(r"[a-z0-9.:-]+", parts.hostname):
        raise argparse.ArgumentTypeError("write a host name, for example example.com")
    return parts.hostname, port


def main(argv=None):
    cli = argparse.ArgumentParser(description="Check a website's HTTPS setup and security headers.")
    cli.add_argument("site", type=host_and_port, help="host name, for example example.com")
    cli.add_argument("--i-have-permission", action="store_true",
                     help="confirm that you own the site or have written permission")
    cli.add_argument("--format", choices=FORMATS, default="text")
    cli.add_argument("--proxy", type=host_and_port, help="HTTP proxy such as Burp, for example 127.0.0.1:8080")
    cli.add_argument("--ca-file", help="extra certificate to trust, for a lab")
    cli.add_argument("--http-port", type=int, default=80, help="port for plain http (default 80)")
    args = cli.parse_args(argv)

    if not args.i_have_permission:
        print("Only test a site that you own or have written permission to test.\n"
              "If that is true, run again with --i-have-permission.", file=sys.stderr)
        return 2
    host, port = args.site
    proxy = (args.proxy[0], args.proxy[1] or 8080) if args.proxy else None
    try:
        facts = collect(host, port or 443, args.http_port, args.ca_file, proxy)
    except (CheckError, OSError) as error:
        print(error, file=sys.stderr)
        return 2
    findings = judge(facts)
    sys.stdout.write(FORMATS[args.format](facts, findings))
    return 1 if any(f.severity != "info" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
