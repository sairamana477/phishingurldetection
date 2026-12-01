"""SSRF protection, DNS-rebinding defense and redirect validation (no real network)."""
import httpx
import pytest

from app.detection import network
from app.detection.url_validation import SSRFBlockedError, URLValidationError, resolve_public_addresses


def resolver_from(mapping):
    def _resolve(host, port):
        if host not in mapping:
            raise URLValidationError(f"Hostname '{host}' did not resolve")
        return mapping[host]
    return _resolve


def test_resolution_to_private_address_blocked():
    with pytest.raises(SSRFBlockedError):
        resolve_public_addresses("evil.example", 80, resolver=resolver_from({"evil.example": ["10.1.2.3"]}))


def test_mixed_public_and_private_answers_blocked():
    """A rebinding-style answer containing any internal address is refused."""
    r = resolver_from({"rebind.example": ["93.184.215.14", "127.0.0.1"]})
    with pytest.raises(SSRFBlockedError):
        resolve_public_addresses("rebind.example", 80, resolver=r)


def test_metadata_ip_blocked_via_dns():
    r = resolver_from({"meta.example": ["169.254.169.254"]})
    with pytest.raises(SSRFBlockedError):
        resolve_public_addresses("meta.example", 80, resolver=r)


def test_public_resolution_allowed():
    r = resolver_from({"ok.example": ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"]})
    assert resolve_public_addresses("ok.example", 443, resolver=r) == [
        "93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"]


def test_redirect_to_private_target_rejected():
    r = resolver_from({"start.example": ["93.184.215.14"]})
    with pytest.raises(URLValidationError):
        network.safe_redirect_target("http://start.example/", "http://127.0.0.1/admin", resolver=r)
    with pytest.raises(URLValidationError):
        network.safe_redirect_target("http://start.example/", "ftp://start.example/x", resolver=r)
    assert network.safe_redirect_target("http://start.example/a/", "../b", resolver=r) == \
        "http://start.example/b"


def _mock_transport(routes):
    def handler(request: httpx.Request):
        host = request.headers.get("host")
        key = (host, request.url.path)
        if key not in routes:
            return httpx.Response(404)
        return routes[key](request)
    return httpx.MockTransport(handler)


def test_http_inspection_connects_to_pinned_ip_and_blocks_private_redirect():
    seen = []

    def first(req):
        seen.append(str(req.url))
        return httpx.Response(302, headers={"location": "http://internal.example/secret"})

    transport = _mock_transport({("start.example", "/"): first})
    r = resolver_from({"start.example": ["93.184.215.14"], "internal.example": ["192.168.1.10"]})
    res = network.inspect_http("http://start.example/", resolver=r, transport=transport)
    assert seen == ["http://93.184.215.14/"]  # connection pinned to the validated IP
    assert res["status"] == "blocked"
    assert len(res["redirect_chain"]) == 1


def test_http_inspection_redirect_limit():
    def loop(req):
        return httpx.Response(302, headers={"location": "/"})
    transport = _mock_transport({("loop.example", "/"): loop})
    r = resolver_from({"loop.example": ["93.184.215.14"]})
    res = network.inspect_http("http://loop.example/", resolver=r, transport=transport)
    assert res["status"] == "too_many_redirects"


def test_http_inspection_follows_safe_redirect_and_parses_html_without_rendering():
    html = ("<html><title>Sign in</title><form action='https://collector.example/steal'>"
            "<input type='password'></form><script>alert(1)</script></html>")

    def a(req):
        return httpx.Response(301, headers={"location": "https://b-site.net/login"})

    def b(req):
        return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

    transport = _mock_transport({("a-site.com", "/"): a, ("b-site.net", "/login"): b})
    r = resolver_from({"a-site.com": ["93.184.215.14"], "b-site.net": ["93.184.215.15"]})
    res = network.inspect_http("http://a-site.com/", resolver=r, transport=transport)
    assert res["status"] == "completed"
    assert res["redirect_count"] == 1
    assert res["cross_domain_redirect"] is True
    assert res["html"]["password_inputs"] == 1
    assert res["html"]["external_form_actions"] == ["https://collector.example/steal"]
    assert res["final_domain"] == "b-site.net"
    assert res["html"]["title"] == "Sign in"


def test_http_response_size_limited(monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "max_response_bytes", 1000)
    big = "<html>" + "A" * 50_000 + "</html>"
    transport = _mock_transport({("big.example", "/"): lambda req: httpx.Response(
        200, headers={"content-type": "text/html"}, text=big)})
    r = resolver_from({"big.example": ["93.184.215.14"]})
    res = network.inspect_http("http://big.example/", resolver=r, transport=transport)
    assert res["bytes_inspected"] <= 1000


def test_unresolvable_host_reported_unreachable_not_clean():
    r = resolver_from({})
    res = network.inspect_http("http://gone.example/", resolver=r,
                               transport=httpx.MockTransport(lambda req: httpx.Response(200)))
    assert res["status"] == "unreachable"


def test_tls_not_applicable_for_http_and_blocked_for_private():
    assert network.analyze_tls("example.com", 80, "http")["status"] == "not_applicable"
    r = resolver_from({"priv.example": ["10.0.0.1"]})
    assert network.analyze_tls("priv.example", 443, "https", resolver=r)["status"] == "blocked"
