import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "lab")]

import lab_sites  # noqa: E402
import site_checker as sc  # noqa: E402


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    return lab_sites.start(tmp_path_factory.mktemp("lab"))


def good_facts(**changes):
    headers = [(k.lower(), v) for k, v in lab_sites.STRONG_HEADERS]
    base = dict(host="x.test", page="https://x.test/", status=200, headers=headers, tls_version="TLSv1.3",
                certificate_days_left=60, old_tls={"TLS 1.0": False, "TLS 1.1": False}, redirects_to_https=True)
    return sc.Facts(**{**base, **changes})


def with_header(name, *values):
    facts = good_facts()
    facts.headers = [h for h in facts.headers if h[0] != name] + [(name, v) for v in values]
    return facts


def titles(facts):
    return [f.title for f in sc.judge(facts)]


# --- against real servers on this computer

def test_weak_lab_site(lab, capsys):
    https, http = lab[0]["weak"]
    code = sc.main([f"localhost:{https}", "--http-port", str(http), "--i-have-permission", "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert code == 1
    assert data["not_tested"] == []
    assert {f["title"] for f in data["findings"]} == {
        "The certificate is not trusted", "Old TLS versions are accepted", "http is not sent to https",
        "HSTS is missing", "No Content Security Policy", "The site can be put inside another page",
        "Browsers may guess file types", "Page addresses may leak to other sites",
        "Browser features are not limited", "The server tells its software", "Cookies can travel over http",
        "Scripts can read cookies", "Cookies have no SameSite rule"}
    old = next(f for f in data["findings"] if f["title"] == "Old TLS versions are accepted")
    assert old["seen"] == "TLS 1.0, TLS 1.1"
    assert "lab-secret-value" not in out  # cookie values never reach the report


def test_strong_lab_site_has_no_findings(lab, capsys):
    (https, http), cert = lab[0]["strong"], lab[1]
    code = sc.main([f"localhost:{https}", "--http-port", str(http), "--ca-file", str(cert),
                    "--i-have-permission", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert (code, data["findings"], data["not_tested"]) == (0, [], [])
    assert data["tls_version"] == "TLSv1.3"
    assert 88 <= data["certificate_days_left"] <= 90


def test_certificate_for_another_name(lab):
    (https, http), cert = lab[0]["strong"], lab[1]
    facts = sc.collect("127.0.0.1", https, http, str(cert))
    assert "127.0.0.1" in facts.certificate_error


def test_nothing_is_sent_without_permission(monkeypatch, capsys):
    monkeypatch.setattr(sc.socket, "create_connection", lambda *a: pytest.fail("connected"))
    assert sc.main(["example.com"]) == 2
    assert "permission" in capsys.readouterr().err


def test_redirect_to_another_host_is_not_followed(tmp_path):
    _, key = lab_sites.make_certificate(tmp_path)
    context = lab_sites.ssl.SSLContext(lab_sites.ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert.pem", key)
    site = lab_sites.serve(302, [("Location", "https://other.example/")], "x", context)
    with pytest.raises(sc.CheckError, match="other.example"):
        sc.collect("localhost", site.server_address[1])


def test_closed_port_is_a_clear_error(capsys):
    assert sc.main(["localhost:1", "--i-have-permission"]) == 2
    assert "Could not open" in capsys.readouterr().err


# --- the rules

def test_good_site_is_clean():
    assert titles(good_facts()) == []


@pytest.mark.parametrize("value, expected", [
    ("max-age=0", "HSTS is missing"), ("includeSubDomains", "HSTS is missing"),
    ("max-age=3600", "HSTS time is short")])
def test_hsts(value, expected):
    assert titles(with_header("strict-transport-security", value)) == [expected]


@pytest.mark.parametrize("scripts, weak", [
    ("script-src 'self' 'unsafe-inline'", True), ("script-src *", True), ("img-src 'self'", True),
    ("default-src 'self' 'unsafe-inline'", True),
    ("script-src 'nonce-abc' 'unsafe-inline'", False), ("default-src 'self'", False)])
def test_csp(scripts, weak):
    facts = with_header("content-security-policy", scripts + "; frame-ancestors 'none'")
    assert titles(facts) == (["Content Security Policy is weak"] if weak else [])


def test_x_frame_options_alone_is_enough():
    facts = with_header("content-security-policy", "default-src 'self'")
    assert titles(facts) == ["The site can be put inside another page"]
    facts.headers.append(("x-frame-options", "SAMEORIGIN"))
    assert titles(facts) == []


def test_server_name_without_version_is_fine():
    assert titles(with_header("server", "cloudflare")) == []
    assert titles(with_header("server", "nginx/1.18.0")) == ["The server tells its software"]


def test_only_the_bad_cookie_is_named():
    facts = with_header("set-cookie", "good=1; Secure; HttpOnly; SameSite=Lax", "bad=secure; HttpOnly; SameSite=Lax")
    [finding] = sc.judge(facts)
    assert (finding.title, finding.seen) == ("Cookies can travel over http", "bad")


def test_certificate_ending_soon():
    assert titles(good_facts(certificate_days_left=5)) == ["The certificate expires soon"]


def test_unknown_is_reported_as_not_tested():
    facts = good_facts(old_tls={"TLS 1.0": None, "TLS 1.1": False}, redirects_to_https=None)
    assert titles(facts) == []
    for write in (sc.to_text, sc.to_markdown):
        assert "ould not test: TLS 1.0, redirect from http to https" in write(facts, [])


def test_error_page_is_not_reported_as_the_real_page():
    assert "error 403" in sc.to_text(good_facts(status=403), [])


def test_report_neutralises_hostile_headers():
    facts = with_header("x-powered-by", "\x1b[31m`<script>alert(1)</script>")
    for write in (sc.to_text, sc.to_markdown):
        out = write(facts, sc.judge(facts))
        assert "\x1b" not in out and "<script>" not in out


@pytest.mark.parametrize("text, expected", [
    ("example.com", ("example.com", None)), ("https://example.com:8443/a", ("example.com", 8443))])
def test_reading_the_site_argument(text, expected):
    assert sc.host_and_port(text) == expected
