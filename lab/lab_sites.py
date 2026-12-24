#!/usr/bin/env python3
"""Two small websites on this computer: one badly set up, one well set up.

    python lab/lab_sites.py

Then, in a second terminal, check them (the exact commands are printed).
They listen on 127.0.0.1 only. The certificate and key are made fresh every
time in a temporary folder, so there is no private key in this repository.
Needs the "openssl" command.
"""

import ssl
import subprocess
import tempfile
import threading
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WEAK_HEADERS = [
    ("X-Powered-By", "PHP/5.6.40"),
    ("Set-Cookie", "session=lab-secret-value; Path=/"),
]
STRONG_HEADERS = [
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("Content-Security-Policy",
     "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "geolocation=(), camera=(), microphone=()"),
    ("Set-Cookie", "session=lab-secret-value; Path=/; Secure; HttpOnly; SameSite=Lax"),
]


def make_certificate(folder):
    cert, key = Path(folder, "cert.pem"), Path(folder, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True)
    return cert, key


def serve(status, headers, server_name, context=None):
    """Start one site on a free port and return the server."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", "3")
            self.end_headers()
            self.wfile.write(b"lab")

        def version_string(self):
            return server_name

        def log_message(self, *_):
            pass

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, *_):
            pass  # refused handshakes are part of the lab

    server = Quiet(("127.0.0.1", 0), Handler)
    if context:
        # The handshake happens in the handler thread, on the first read.
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start(folder):
    """Return {"weak": (https, http), "strong": (https, http)} ports and the certificate."""
    cert, key = make_certificate(folder)

    weak_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    weak_tls.load_cert_chain(cert, key)
    weak_tls.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # old TLS on purpose
        weak_tls.minimum_version = ssl.TLSVersion.TLSv1

    strong_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    strong_tls.load_cert_chain(cert, key)
    strong_tls.minimum_version = ssl.TLSVersion.TLSv1_2

    servers = {
        "weak": (serve(200, WEAK_HEADERS, "Apache/2.2.8", weak_tls),
                 serve(200, WEAK_HEADERS, "Apache/2.2.8")),
        "strong": (serve(200, STRONG_HEADERS, "webserver", strong_tls),
                   serve(301, [("Location", "https://localhost/")], "webserver")),
    }
    ports = {name: tuple(s.server_address[1] for s in pair) for name, pair in servers.items()}
    return ports, cert


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        ports, cert = start(folder)
        run = "python site_checker.py localhost:{} --http-port {} --i-have-permission"
        print("Weak site:   ", run.format(*ports["weak"]))
        print("Strong site: ", run.format(*ports["strong"]), f'--ca-file "{cert}"')
        input("\nPress Enter to stop the lab.\n")
