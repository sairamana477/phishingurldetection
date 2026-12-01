"""DNS, RDAP and threat-intelligence layers with mocked external responses."""
import json
from types import SimpleNamespace

import dns.exception
import dns.resolver
import httpx

from app.config import get_settings
from app.detection import rdap, threat_intel
from app.detection.dns_analysis import analyze_dns


class FakeRR:
    def __init__(self, text=None, target=None, preference=None, exchange=None):
        self._t, self.target, self.preference, self.exchange = text, target, preference, exchange

    def to_text(self):
        return self._t


class FakeResolver:
    def __init__(self, answers=None, nx=False, timeout=False):
        self.answers, self.nx, self.timeout = answers or {}, nx, timeout

    def resolve(self, qname, rtype, raise_on_no_answer=False):
        if self.timeout:
            raise dns.exception.Timeout()
        if self.nx:
            raise dns.resolver.NXDOMAIN()
        rrs = self.answers.get(rtype)
        if not rrs:
            return SimpleNamespace(rrset=None)
        return _Answer(rrs)


class _Answer:
    def __init__(self, rrs):
        self.rrset = _RRSet(rrs)


class _RRSet(list):
    ttl = 300


def test_dns_completed_records():
    r = FakeResolver({"A": [FakeRR("93.184.215.14")], "MX": [FakeRR(preference=10, exchange="mx.example.com.")],
                      "NS": [FakeRR(target="ns1.example.com.")], "CNAME": []})
    res = analyze_dns("www.example.com", "example.com", resolver=r)
    assert res["status"] == "completed"
    assert res["resolved_ips"] == ["93.184.215.14"]
    assert res["records"]["MX"] == ["10 mx.example.com"]
    assert res["records"]["NS"] == ["ns1.example.com"]
    assert res["has_mx"] is True


def test_dns_nxdomain():
    res = analyze_dns("nope.example", "nope.example", resolver=FakeResolver(nx=True))
    assert res["status"] == "nxdomain"


def test_dns_timeout_is_unavailable_not_clean():
    res = analyze_dns("slow.example", "slow.example", resolver=FakeResolver(timeout=True))
    assert res["status"] == "unavailable"


def test_dns_private_resolution_flagged():
    res = analyze_dns("x.example", "x.example", resolver=FakeResolver({"A": [FakeRR("10.0.0.7")]}))
    assert res["non_public_ips"] == ["10.0.0.7"]


def test_dns_skipped_for_ip_literal():
    assert analyze_dns("8.8.8.8")["status"] == "skipped"


RDAP_SAMPLE = {
    "ldhName": "EXAMPLE.COM",
    "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"}],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
    "status": ["client delete prohibited"],
}


def test_rdap_parse():
    p = rdap.parse_rdap_response(RDAP_SAMPLE)
    assert p["domain"] == "example.com"
    assert p["registrar"] == "Example Registrar"
    assert p["domain_age_days"] > 365 * 25
    assert p["nameservers"] == ["a.iana-servers.net"]


def test_rdap_lookup_with_mocked_bootstrap(monkeypatch, tmp_path):
    monkeypatch.setattr(rdap, "_bootstrap", None)
    monkeypatch.setattr(rdap, "_cache_file", lambda: tmp_path / "boot.json")

    def handler(req):
        if req.url.host == "data.iana.org":
            return httpx.Response(200, json={"services": [[["com"], ["https://rdap.test/"]]]})
        if req.url.path == "/domain/example.com":
            return httpx.Response(200, json=RDAP_SAMPLE)
        return httpx.Response(404)

    c = httpx.Client(transport=httpx.MockTransport(handler))
    res = rdap.lookup_rdap("example.com", "com", client=c)
    assert res["status"] == "completed" and res["registrar"] == "Example Registrar"
    assert rdap.lookup_rdap("missing.com", "com", client=c)["status"] == "not_found"
    assert rdap.lookup_rdap("example.zzz", "zzz", client=c)["status"] == "unsupported_tld"


def test_rdap_unavailable_when_bootstrap_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(rdap, "_bootstrap", None)
    monkeypatch.setattr(rdap, "_cache_file", lambda: tmp_path / "none.json")
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    assert rdap.lookup_rdap("example.com", "com", client=c)["status"] == "unavailable"


def test_gsb_not_configured():
    assert threat_intel.check_google_safe_browsing("https://x.example/")["status"] == "not_configured"


def test_gsb_match_and_no_match(monkeypatch):
    monkeypatch.setattr(get_settings(), "google_safe_browsing_api_key", "dummy")

    def handler(req):
        body = json.loads(req.content)
        url = body["threatInfo"]["threatEntries"][0]["url"]
        if "bad" in url:
            return httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})
        return httpx.Response(200, json={})

    c = httpx.Client(transport=httpx.MockTransport(handler))
    m = threat_intel.check_google_safe_browsing("https://bad.example/", client=c)
    assert m["status"] == "match" and m["threat_types"] == ["SOCIAL_ENGINEERING"]
    assert threat_intel.check_google_safe_browsing("https://ok.example/", client=c)["status"] == "no_match"
    err = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    assert threat_intel.check_google_safe_browsing("https://ok.example/", client=err)["status"] == "unavailable"


def test_phishtank_verified_match_only():
    def handler(req):
        if b"unverified" in req.content:
            return httpx.Response(200, json={"results": {"in_database": True, "verified": False, "valid": False}})
        if b"verified" in req.content:
            return httpx.Response(200, json={"results": {"in_database": True, "verified": True, "valid": True,
                                                         "phish_id": 1}})
        return httpx.Response(200, json={"results": {"in_database": False}})

    c = httpx.Client(transport=httpx.MockTransport(handler))
    assert threat_intel.check_phishtank("http://verified.example/", client=c)["status"] == "match"
    assert threat_intel.check_phishtank("http://unverified.example/", client=c)["status"] == "no_match"
    rl = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(509)))
    assert threat_intel.check_phishtank("http://x.example/", client=rl)["status"] == "unavailable"


def test_openphish_feed_matching():
    feed = threat_intel.OpenPhishFeed()
    feed.load_lines(["https://evil.example/login/", "http://shared-host.example/kit/index.html"])
    feed._loaded_at = 10 ** 12  # treat as fresh
    r = feed.check("https://evil.example/login")
    assert r["status"] == "match"
    r2 = feed.check("http://shared-host.example/other")
    assert r2["status"] == "no_match" and r2["host_listed"] is True
