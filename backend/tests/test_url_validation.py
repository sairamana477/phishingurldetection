import pytest

from app.detection.url_validation import (
    SSRFBlockedError,
    URLValidationError,
    normalize_url,
    redact_url_for_storage,
    validate_submission,
)


@pytest.mark.parametrize("raw,expected", [
    ("https://Example.COM", "https://example.com/"),
    ("HTTP://example.com:80/a/b?x=1#frag", "http://example.com/a/b?x=1"),
    ("https://example.com:443/", "https://example.com/"),
    ("https://example.com:8443/x", "https://example.com:8443/x"),
    ("example.com/path", "http://example.com/path"),
    ("https://bücher.example/", "https://xn--bcher-kva.example/"),
    ("https://example.com./", "https://example.com/"),
])
def test_normalization(raw, expected):
    assert normalize_url(raw).normalized == expected


def test_scheme_inference_is_recorded():
    n = normalize_url("example.com")
    assert n.scheme_inferred and n.notes


@pytest.mark.parametrize("raw", [
    "", "   ", "ftp://example.com/file", "javascript:alert(1)", "file:///etc/passwd",
    "data:text/html,hi", "http://", "https://exa mple.com", "http://example.com/\x00",
    "http://" + "a" * 2100 + ".com", "https://-bad-.com/", "http://example.com:99999/",
])
def test_invalid_urls_rejected(raw):
    with pytest.raises(URLValidationError):
        normalize_url(raw)


@pytest.mark.parametrize("raw", [
    "http://localhost/", "http://LOCALHOST:8000/admin", "http://127.0.0.1/", "http://10.0.0.5/",
    "http://192.168.1.1/", "http://172.16.3.4/", "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/", "http://[fe80::1]/", "http://0.0.0.0/", "http://metadata.google.internal/",
    "http://2130706433/", "http://0x7f.1/", "http://printer.local/", "http://100.64.1.1/",
    "http://[::ffff:127.0.0.1]/", "http://224.0.0.1/", "http://intranet/",
])
def test_ssrf_targets_blocked_at_submission(raw):
    with pytest.raises(URLValidationError):
        validate_submission(raw)


def test_ssrf_error_type_for_private_ip():
    with pytest.raises(SSRFBlockedError):
        validate_submission("http://192.168.0.10/login")


def test_public_ip_literal_allowed():
    n = validate_submission("http://8.8.8.8/x")
    assert n.is_ip_literal and n.hostname == "8.8.8.8"


def test_userinfo_flagged_and_host_is_real_destination():
    n = normalize_url("https://paypal.com@evil.example/login")
    assert n.has_userinfo
    assert n.hostname == "evil.example"


def test_redact_query_for_storage():
    n = normalize_url("https://example.com/reset?token=secret123")
    assert redact_url_for_storage(n, strip_query=True) == "https://example.com/reset"
    assert redact_url_for_storage(n, strip_query=False) == n.normalized
