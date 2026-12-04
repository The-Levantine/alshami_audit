from __future__ import annotations

import socket

import pytest

from scanner.cookies import analyze_cookies
from scanner.guard import GuardError, validate_and_resolve_target
from scanner.headers import analyze_security_headers


def _fake_getaddrinfo_public(*_args, **_kwargs):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)),
    ]


def _fake_getaddrinfo_loopback(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]


def _fake_getaddrinfo_private(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]


def _fake_getaddrinfo_link_local(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]


def _fake_getaddrinfo_ipv6_loopback(*_args, **_kwargs):
    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))]


def test_valid_public_domain_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    target = validate_and_resolve_target("example.com/path?q=1")
    assert target.normalized_url == "https://example.com/path?q=1"
    assert target.host == "example.com"
    assert target.port == 443
    assert "93.184.216.34" in target.resolved_ips
    assert "2606:2800:220:1:248:1893:25c8:1946" in target.resolved_ips


def test_scheme_is_prepended_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)
    target = validate_and_resolve_target("example.com")
    assert target.normalized_url == "https://example.com/"


@pytest.mark.parametrize("url", ["ftp://example.com", "file:///etc/passwd", "javascript:alert(1)"])
def test_rejects_disallowed_schemes(url: str) -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target(url)


def test_rejects_localhost(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_loopback)
    with pytest.raises(GuardError):
        validate_and_resolve_target("http://localhost")


def test_rejects_ipv4_loopback() -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target("http://127.0.0.1")


def test_rejects_ipv6_loopback() -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target("http://[::1]")


def test_rejects_private_rfc1918_ip() -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target("http://192.168.1.10")


def test_rejects_private_rfc1918_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_private)
    with pytest.raises(GuardError):
        validate_and_resolve_target("https://internal.example.com")


def test_rejects_link_local_metadata_ip() -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target("http://169.254.169.254")


def test_rejects_link_local_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_link_local)
    with pytest.raises(GuardError):
        validate_and_resolve_target("https://metadata.example.internal")


def test_rejects_userinfo_in_url() -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target("https://user:pass@example.com")


def test_rejects_empty_or_malformed_url() -> None:
    with pytest.raises(GuardError):
        validate_and_resolve_target("   ")
    with pytest.raises(GuardError):
        validate_and_resolve_target("https://")

def _finding_map(findings):
    return {f.name: f for f in findings}


def test_analyze_security_headers_well_hardened() -> None:
    headers = {
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    }
    findings = analyze_security_headers(headers)
    by_name = _finding_map(findings)

    assert by_name["Content-Security-Policy"].passed is True
    assert by_name["Strict-Transport-Security"].passed is True
    assert "preload" in by_name["Strict-Transport-Security"].summary.lower()
    assert by_name["X-Content-Type-Options"].passed is True
    assert by_name["X-Frame-Options"].passed is True
    assert by_name["Referrer-Policy"].passed is True
    assert by_name["Permissions-Policy"].passed is True
    assert by_name["X-XSS-Protection"].passed is True


def test_analyze_security_headers_missing_and_weak() -> None:
    headers = {
        "Content-Security-Policy": "default-src * 'unsafe-inline'",
        "Strict-Transport-Security": "max-age=3600",
        "X-Content-Type-Options": "nope",
        "X-Frame-Options": "ALLOW-FROM https://example.com",
        "Referrer-Policy": "unsafe-url",
        "X-XSS-Protection": "1; mode=block",
    }
    findings = analyze_security_headers(headers)
    by_name = _finding_map(findings)

    assert by_name["Content-Security-Policy"].passed is False
    assert "unsafe-inline" in by_name["Content-Security-Policy"].summary
    assert by_name["Strict-Transport-Security"].passed is False
    assert "max-age is short" in by_name["Strict-Transport-Security"].summary
    assert by_name["X-Content-Type-Options"].passed is False
    assert by_name["X-Frame-Options"].passed is False
    assert by_name["Referrer-Policy"].passed is False
    assert by_name["Permissions-Policy"].passed is False
    assert by_name["X-XSS-Protection"].passed is False
    assert "legacy" in by_name["X-XSS-Protection"].summary.lower()


def test_analyze_security_headers_case_insensitive() -> None:
    headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000; includesubdomains",
        "x-content-type-options": "NOSNIFF",
        "x-frame-options": "sameorigin",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=()",
    }
    findings = analyze_security_headers(headers)
    by_name = _finding_map(findings)

    assert by_name["Content-Security-Policy"].passed is True
    assert by_name["Strict-Transport-Security"].passed is True
    assert by_name["X-Content-Type-Options"].passed is True
    assert by_name["X-Frame-Options"].passed is True
    assert by_name["Referrer-Policy"].passed is True
    assert by_name["Permissions-Policy"].passed is True


def test_analyze_cookies_multiple_headers_and_flags() -> None:
    cookies = [
        "sessionid=abc123; Path=/; HttpOnly; Secure; SameSite=Strict",
        "csrftoken=xyz; Path=/; SameSite=Lax",
        "prefs=1; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly; SameSite=None",
    ]
    findings = analyze_cookies(cookies)

    assert len(findings) == 3
    by_name = {c.name: c for c in findings}

    assert by_name["sessionid"].secure is True
    assert by_name["sessionid"].httponly is True
    assert by_name["sessionid"].samesite == "Strict"
    assert by_name["sessionid"].issues == []

    assert by_name["csrftoken"].secure is False
    assert by_name["csrftoken"].httponly is False
    assert by_name["csrftoken"].samesite == "Lax"
    assert any("Secure" in issue for issue in by_name["csrftoken"].issues)
    assert any("HttpOnly" in issue for issue in by_name["csrftoken"].issues)

    # SameSite=None must be Secure; this one is Secure so it should not have that specific issue.
    assert by_name["prefs"].secure is True
    assert by_name["prefs"].httponly is True
    assert by_name["prefs"].samesite == "None"
    assert not any("SameSite=None requires the Secure attribute" in issue for issue in by_name["prefs"].issues)


def test_analyze_cookies_flags_missing_and_invalid_samesite() -> None:
    cookies = [
        "a=1; Path=/",
        "b=2; Path=/; SameSite=None",
        "c=3; Path=/; Secure; HttpOnly; SameSite=Banana",
    ]
    findings = analyze_cookies(cookies)
    by_name = {c.name: c for c in findings}

    assert any("Missing Secure" in i for i in by_name["a"].issues)
    assert any("Missing HttpOnly" in i for i in by_name["a"].issues)
    assert any("Missing SameSite" in i for i in by_name["a"].issues)

    assert any("SameSite=None requires the Secure attribute" in i for i in by_name["b"].issues)
    assert any("unrecognized value" in i for i in by_name["c"].issues)


def test_analyze_cookies_handles_combined_string_without_breaking_expires() -> None:
    combined = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly; SameSite=Lax, b=2; Path=/; Secure; HttpOnly; SameSite=Strict"
    findings = analyze_cookies(combined)
    names = [c.name for c in findings]
    assert names == ["a", "b"]
    assert findings[0].issues == []
    assert findings[1].issues == []

from datetime import datetime, timedelta, timezone

from scanner.engine import FetchResult, scan_target
from scanner.tls_check import inspect_tls


class _FakeSSLSocket:
    def __init__(self, cert, protocol='TLSv1.3', cipher=('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256)):
        self._cert = cert
        self._protocol = protocol
        self._cipher = cipher

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def getpeercert(self):
        return self._cert

    def version(self):
        return self._protocol

    def cipher(self):
        return self._cipher


class _FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def settimeout(self, _timeout):
        return None


class _FakeContext:
    def __init__(self, cert):
        self._cert = cert
        self.check_hostname = True
        self.verify_mode = None

    def wrap_socket(self, _sock, server_hostname=None):
        assert server_hostname == 'example.com'
        return _FakeSSLSocket(self._cert)


def test_inspect_tls_parses_cert_and_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    expires = (datetime.now(timezone.utc) + timedelta(days=90)).strftime('%b %d %H:%M:%S %Y GMT')
    cert = {
        'subject': ((('commonName', 'example.com'),),),
        'issuer': ((('countryName', 'US'),), (('organizationName', "Let's Encrypt"),), (('commonName', 'R3'),)),
        'notAfter': expires,
        'subjectAltName': (('DNS', 'example.com'), ('DNS', 'www.example.com')),
    }

    monkeypatch.setattr('scanner.tls_check.socket.create_connection', lambda *a, **k: _FakeSocket())
    monkeypatch.setattr('scanner.tls_check.ssl.create_default_context', lambda: _FakeContext(cert))

    summary = inspect_tls('example.com', 443, timeout=1.0)
    assert summary.ok is True
    assert summary.protocol == 'TLSv1.3'
    assert summary.cipher == 'TLS_AES_256_GCM_SHA384'
    assert summary.certificate_issuer is not None and "Let's Encrypt" in summary.certificate_issuer
    assert summary.certificate_subject is not None and 'commonName=example.com' in summary.certificate_subject
    assert summary.certificate_subject is not None and 'DNS:www.example.com' in summary.certificate_subject
    assert summary.certificate_expires_at is not None
    assert summary.days_until_expiry is not None
    assert 89 <= summary.days_until_expiry <= 90
    assert summary.hostname_matches is True


def test_scan_target_strong_response_scores_high(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr('scanner.engine.validate_and_resolve_target', lambda url: type('T', (), {
        'original_url': url,
        'normalized_url': 'https://example.com/',
        'host': 'example.com',
        'port': 443,
        'resolved_ips': ['93.184.216.34'],
    })())

    def fake_fetch(url, timeout, max_bytes):
        return FetchResult(
            headers={
                'Content-Security-Policy': "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
                'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
                'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': 'DENY',
                'Referrer-Policy': 'strict-origin-when-cross-origin',
                'Permissions-Policy': 'geolocation=(), camera=()',
            },
            set_cookies=['session=abc; Secure; HttpOnly; SameSite=Strict'],
            body_text='ok',
            final_url=url,
        )

    def fake_tls(host, port, timeout):
        return type('Tls', (), {
            'ok': True, 'protocol': 'TLSv1.3', 'cipher': 'TLS_AES_256_GCM_SHA384',
            'certificate_subject': 'CN=example.com', 'certificate_issuer': 'CN=R3',
            'certificate_expires_at': '2026-09-01T00:00:00+00:00', 'days_until_expiry': 120,
            'hostname_matches': True, 'error': None,
            'model_dump': lambda self=None: {}
        })()

    # Use real TlsSummary model for type consistency
    from scanner.models import TlsSummary
    def fake_tls_summary(host, port, timeout):
        return TlsSummary(ok=True, protocol='TLSv1.3', cipher='TLS_AES_256_GCM_SHA384', days_until_expiry=120, hostname_matches=True)

    report = scan_target('https://example.com', fetch_fn=fake_fetch, tls_fn=fake_tls_summary)
    assert report.grade == 'A'
    assert report.score >= 90
    assert report.tls is not None and report.tls.ok is True
    assert any(f.name == 'Content-Security-Policy' and f.passed for f in report.headers)


def test_scan_target_weak_response_scores_low(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr('scanner.engine.validate_and_resolve_target', lambda url: type('T', (), {
        'original_url': url,
        'normalized_url': 'https://example.com/',
        'host': 'example.com',
        'port': 443,
        'resolved_ips': ['93.184.216.34'],
    })())

    def fake_fetch(url, timeout, max_bytes):
        return FetchResult(
            headers={
                'Content-Security-Policy': "default-src * 'unsafe-inline'",
                'X-XSS-Protection': '1; mode=block',
            },
            set_cookies=['session=abc; Path=/'],
            body_text='ok',
            final_url=url,
        )

    from scanner.models import TlsSummary
    def bad_tls(host, port, timeout):
        return TlsSummary(ok=False, error='cert expired', hostname_matches=False)

    report = scan_target('https://example.com', fetch_fn=fake_fetch, tls_fn=bad_tls)
    assert report.score < 60
    assert report.grade == 'F'
    assert any('TLS inspection issue' in w for w in report.warnings)
    assert any(c.name == 'session' and c.issues for c in report.cookies)
    csp = [f for f in report.headers if f.name == 'Content-Security-Policy'][0]
    assert csp.passed is False


def test_scan_target_http_skips_tls_with_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr('scanner.engine.validate_and_resolve_target', lambda url: type('T', (), {
        'original_url': url,
        'normalized_url': 'http://example.com/',
        'host': 'example.com',
        'port': 80,
        'resolved_ips': ['93.184.216.34'],
    })())

    def fake_fetch(url, timeout, max_bytes):
        return FetchResult(headers={}, set_cookies=[], body_text='ok', final_url=url)

    called = {'tls': False}
    def tls_should_not_run(host, port, timeout):
        called['tls'] = True
        raise AssertionError('TLS should not be called for HTTP')

    report = scan_target('http://example.com', fetch_fn=fake_fetch, tls_fn=tls_should_not_run)
    assert called['tls'] is False
    assert report.tls is None
    assert any('TLS inspection was skipped' in w for w in report.warnings)


def test_scan_target_bubbles_up_ssrf_rejection() -> None:
    with pytest.raises(GuardError):
        scan_target('http://127.0.0.1')

import json

from cli.main import main as cli_main


def test_cli_json_output_and_exit_code_success(monkeypatch, capsys) -> None:
    from scanner.models import ScanReport

    def fake_scan(url, timeout=5.0):
        return ScanReport(
            target_url=url,
            normalized_url='https://example.com/',
            grade='A',
            score=95,
            headers=[],
            cookies=[],
            tls=None,
            warnings=[],
        )

    monkeypatch.setattr('cli.main.scan_target', fake_scan)
    code = cli_main(['https://example.com', '--json'])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload['grade'] == 'A'
    assert payload['score'] == 95
    assert payload['normalized_url'] == 'https://example.com/'


def test_cli_min_grade_exit_code(monkeypatch, capsys) -> None:
    from scanner.models import ScanReport

    def fake_scan(url, timeout=5.0):
        return ScanReport(
            target_url=url,
            normalized_url='https://example.com/',
            grade='C',
            score=72,
            headers=[],
            cookies=[],
            tls=None,
            warnings=[],
        )

    monkeypatch.setattr('cli.main.scan_target', fake_scan)
    code = cli_main(['https://example.com', '--min-grade', 'B'])
    captured = capsys.readouterr()
    assert code == 2
    assert 'FAIL' in captured.err


def test_cli_guard_error_returns_nonzero(monkeypatch, capsys) -> None:
    def fake_scan(url, timeout=5.0):
        raise GuardError('blocked')

    monkeypatch.setattr('cli.main.scan_target', fake_scan)
    code = cli_main(['http://127.0.0.1', '--json'])
    captured = capsys.readouterr()
    assert code == 2
    payload = json.loads(captured.out)
    assert 'Invalid target' in payload['error']


def test_api_health_and_scan_with_mock(monkeypatch) -> None:
    fastapi = pytest.importorskip('fastapi')
    _ = fastapi
    from fastapi.testclient import TestClient
    import api.main as api_main
    from scanner.models import ScanReport

    def fake_scan(url, timeout=5.0):
        return ScanReport(
            target_url=url,
            normalized_url='https://example.com/',
            grade='B',
            score=85,
            headers=[],
            cookies=[],
            tls=None,
            warnings=['note'],
        )

    monkeypatch.setattr(api_main, 'scan_target', fake_scan)
    client = TestClient(api_main.app)

    health = client.get('/health')
    assert health.status_code == 200
    assert health.json() == {'status': 'ok'}

    resp = client.post('/api/scan', json={'url': 'https://example.com'})
    assert resp.status_code == 200
    data = resp.json()
    assert data['grade'] == 'B'
    assert data['score'] == 85
    assert data['normalized_url'] == 'https://example.com/'
    assert data['warnings'] == ['note']


def test_api_scan_guard_error_maps_to_400(monkeypatch) -> None:
    pytest.importorskip('fastapi')
    from fastapi.testclient import TestClient
    import api.main as api_main

    def fake_scan(url, timeout=5.0):
        raise GuardError('Target resolves to a blocked IP address (127.0.0.1).')

    monkeypatch.setattr(api_main, 'scan_target', fake_scan)
    client = TestClient(api_main.app)

    resp = client.post('/api/scan', json={'url': 'http://127.0.0.1'})
    assert resp.status_code == 400
    data = resp.json()
    assert 'blocked' in data['detail'].lower()
