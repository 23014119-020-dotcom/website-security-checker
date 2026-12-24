# Website security report: localhost

- Page: `https://localhost/` (status 200)
- Date: 2026-12-24
- Connection: TLSv1.3
- Certificate: self-signed certificate
- Result: 1 high, 6 medium, 5 low, 1 info

## 1. The certificate is not trusted

- Severity: **high**
- Seen: `self-signed certificate`
- Risk: Browsers show a warning, and visitors cannot tell the real site from a fake one.
- Fix: Install a valid certificate for this exact name.
- Reference: CWE-295, OWASP Top 10:2025 A07 Authentication Failures

## 2. Old TLS versions are accepted

- Severity: **medium**
- Seen: `TLS 1.0, TLS 1.1`
- Risk: These versions have known weaknesses.
- Fix: Allow only TLS 1.2 and TLS 1.3.
- Reference: CWE-327, OWASP Top 10:2025 A04 Cryptographic Failures

## 3. http is not sent to https

- Severity: **medium**
- Seen: `http:// answers without a redirect to https://`
- Risk: Someone on the same network can read or change the page.
- Fix: Redirect every http request to https.
- Reference: CWE-319, OWASP Top 10:2025 A04 Cryptographic Failures

## 4. HSTS is missing

- Severity: **medium**
- Seen: `no Strict-Transport-Security header`
- Risk: The browser may try http first, where an attacker can step in.
- Fix: `Strict-Transport-Security: max-age=63072000; includeSubDomains`
- Reference: CWE-319, OWASP Top 10:2025 A04 Cryptographic Failures

## 5. No Content Security Policy

- Severity: **medium**
- Seen: `no Content-Security-Policy header`
- Risk: If an attacker manages to insert a script, nothing stops it from running.
- Fix: `Start with: default-src 'self'; object-src 'none'; base-uri 'self'. Try it in Report-Only mode first.`
- Reference: CWE-693, OWASP Top 10:2025 A06 Insecure Design

## 6. The site can be put inside another page

- Severity: **medium**
- Seen: `no frame-ancestors and no X-Frame-Options`
- Risk: A fake page can hide this site under its own buttons (clickjacking).
- Fix: `Content-Security-Policy: frame-ancestors 'none'  (or X-Frame-Options: DENY)`
- Reference: CWE-1021, OWASP Top 10:2025 A06 Insecure Design

## 7. Cookies can travel over http

- Severity: **medium**
- Seen: `session`
- Risk: The cookie can be read on an unsafe network.
- Fix: Add Secure.
- Reference: CWE-614, OWASP Top 10:2025 A02 Security Misconfiguration

## 8. Browsers may guess file types

- Severity: **low**
- Seen: `no X-Content-Type-Options: nosniff`
- Risk: An uploaded file could be treated as a script.
- Fix: `X-Content-Type-Options: nosniff`
- Reference: CWE-693, OWASP Top 10:2025 A06 Insecure Design

## 9. Page addresses may leak to other sites

- Severity: **low**
- Seen: `no Referrer-Policy header`
- Risk: Links to other sites can carry the full address of the page.
- Fix: `Referrer-Policy: strict-origin-when-cross-origin`
- Reference: CWE-200, OWASP Top 10:2025 A01 Broken Access Control

## 10. The server tells its software

- Severity: **low**
- Seen: `server: Apache/2.2.8; x-powered-by: PHP/5.6.40`
- Risk: An attacker can look up known holes for that software.
- Fix: Remove these headers or hide the version.
- Reference: CWE-200, OWASP Top 10:2025 A01 Broken Access Control

## 11. Scripts can read cookies

- Severity: **low**
- Seen: `session`
- Risk: An inserted script could steal the cookie.
- Fix: Add HttpOnly, unless the page's own script needs the cookie.
- Reference: CWE-1004, OWASP Top 10:2025 A02 Security Misconfiguration

## 12. Cookies have no SameSite rule

- Severity: **low**
- Seen: `session`
- Risk: Another site may be able to send requests as the visitor (CSRF).
- Fix: Add SameSite=Lax or Strict.
- Reference: CWE-1275, OWASP Top 10:2025 A01 Broken Access Control

## 13. Browser features are not limited

- Severity: **info**
- Seen: `no Permissions-Policy header`
- Risk: An inserted script could ask for the camera or location.
- Fix: `Permissions-Policy: geolocation=(), camera=(), microphone=()`
- Reference: CWE-693, OWASP Top 10:2025 A06 Insecure Design
