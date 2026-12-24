# Website Security Checker

A small web pentesting tool. It looks at how a website is set up and writes a report that
the site owner can act on: what was seen, why it matters, and the exact fix.

One Python file, no packages to install.

## The problem

Many small websites work fine but miss basic protection: an old TLS version is still on,
the login cookie has no `Secure` flag, or the page can be hidden inside a fake one. The fixes
are often one line each. The owner just does not know which lines.

## Permission first

Use it only on a website that you own or have **written permission** to test. The tool stops
unless you confirm this with `--i-have-permission`. It sends no attacks, only normal page
requests and TLS handshakes, and it never follows a redirect to another host.

## Try it in the lab

You need Python 3.11 or newer and the `openssl` command.

```bash
python lab/lab_sites.py
```

This starts two websites on your own computer, one badly set up and one well set up, and
prints the command to check each of them. The badly set up one gives:

```text
https://localhost/ (status 200, TLSv1.3)
1 high, 6 medium, 5 low, 1 info

[HIGH] The certificate is not trusted
  seen  self-signed certificate
  risk  Browsers show a warning, and visitors cannot tell the real site from a fake one.
  fix   Install a valid certificate for this exact name.
  ref   CWE-295, OWASP A07 Authentication Failures
...
```

The full report is in [samples/lab-weak-site.md](samples/lab-weak-site.md). The well set up
site gives `no problems found`.

## Check your own site

```bash
python site_checker.py your-site.example --i-have-permission --format markdown > report.md
```

| Option | Meaning |
| --- | --- |
| `--format text`, `markdown` or `json` | output style |
| `--proxy 127.0.0.1:8080` | go through a proxy such as Burp |
| `--ca-file cert.pem` | trust an extra certificate, for a lab |
| `--http-port 80` | port for plain http |

Exit code: 0 nothing to fix, 1 problems found, 2 the check could not run.

## What it checks

| Area | Checks | Weakness |
| --- | --- | --- |
| Certificate | trusted, right name, days left | CWE-295 |
| TLS | whether TLS 1.0 or 1.1 is still accepted | CWE-327 |
| https | http redirect, HSTS and how long it lasts | CWE-319 |
| Headers | Content Security Policy, nosniff, Permissions-Policy | CWE-693 |
| Clickjacking | `frame-ancestors` or X-Frame-Options | CWE-1021 |
| Information leaks | software versions, Referrer-Policy | CWE-200 |
| Cookies | Secure, HttpOnly, SameSite | CWE-614, CWE-1004, CWE-1275 |

Each finding also names its [OWASP Top 10:2025](https://top10.owasp.org/2025/) category. The
advice follows the [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).

If something could not be tested, the report says so. It is never counted as a pass.

## Limits

- It checks the setup, not the application. It does not look for SQL injection, broken login
  or missing access control. A clean report does not mean the site is secure.
- It reads one page, the home page. Other pages can send different headers and cookies.
- Severity is a fixed guess for each check. A real tester adjusts it to the site.
- It checks which old TLS versions are accepted, but not every cipher.
- With `--proxy`, the http redirect is not tested. If the proxy opens the encryption, as Burp does,
  the certificate and TLS results describe the proxy and not the site.

## Tests

```bash
pip install pytest
python -m pytest
```

The tests run the tool against the two lab sites over real TLS connections. They also check
that cookie values never appear in a report, and that a hostile header cannot put HTML in it.

## How it was built

Built with help from an AI assistant (Claude).

## Copyright

Copyright 2026 Muhammad Qasim Imtiaz. All rights reserved.
