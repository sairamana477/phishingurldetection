"""Decision engine: controlled layer inputs -> expected classification."""
from app.detection import decision as dec
from app.detection.features import extract_features, lexical_warnings

DNS_OK = {"status": "completed", "resolved_ips": ["93.184.215.14"], "non_public_ips": [], "has_mx": True,
          "nameserver_count": 2}
DNS_NX = {"status": "nxdomain"}
RDAP_OLD = {"status": "completed", "domain_age_days": 5000}
RDAP_NEW = {"status": "completed", "domain_age_days": 3}
TLS_OK = {"status": "completed", "certificate_valid": True, "certificate_age_days": 90, "issuer_org": "CA"}
HTTP_OK = {"status": "completed", "final_status_code": 200, "html": {}}
TI_CLEAN = [{"source": "phishtank", "status": "no_match"}, {"source": "openphish", "status": "no_match"}]
TI_DOWN = [{"source": "phishtank", "status": "unavailable"}, {"source": "openphish", "status": "unavailable"}]


def ml(p, uncertain=False, available=True):
    if not available:
        return {"available": False, "reason": "no model"}
    return {"available": True, "phishing_score": p, "confidence": max(p, 1 - p), "algorithm_label": "RF",
            "prediction": "PHISHING" if p >= 0.5 else "LEGITIMATE",
            "uncertainty": {"is_uncertain": uncertain, "probability_band": uncertain}}


def run(url, mlres, dns=DNS_OK, rdap=RDAP_OLD, tls=TLS_OK, http=HTTP_OK, ti=TI_CLEAN):
    f, ind = extract_features(url)
    layers = [dec.lexical_layer(f, ind, lexical_warnings(f, ind)), dec.dns_layer(dns), dec.domain_layer(rdap),
              dec.tls_layer(tls), dec.http_layer(http), dec.threat_intel_layer(ti), dec.ml_layer(mlres)]
    d = dec.decide(layers, mlres, dns)
    expl, warnings = dec.build_explanation(d, layers, mlres, lexical_warnings(f, ind), ti)
    return d, layers, expl


def test_threat_intel_match_overrides_ml():
    d, _, expl = run("https://www.example.com/", ml(0.05),
                     ti=[{"source": "google_safe_browsing", "status": "match"}])
    assert d["classification"] == "PHISHING"
    assert "R1" in d["rules_fired"][0]


def test_confident_low_risk_is_legitimate():
    d, _, expl = run("https://www.example.com/docs/guide", ml(0.05))
    assert d["classification"] == "LEGITIMATE"
    assert "not a guarantee" in expl["summary"]


def test_nxdomain_never_legitimate():
    d, _, _ = run("https://www.example.com/docs", ml(0.05), dns=DNS_NX)
    assert d["classification"] != "LEGITIMATE"


def test_unavailable_threat_intel_not_counted_as_clean():
    d, layers, expl = run("https://www.example.com/docs", ml(0.05), ti=TI_DOWN)
    ti_layer = next(l for l in layers if l["layer"] == "threat_intel")
    assert ti_layer["status"] == "unavailable" and ti_layer["score"] is None
    assert "threat_intel" in expl["unavailable_layers"]


def test_threat_intel_no_match_contributes_no_score():
    _, layers, _ = run("https://www.example.com/", ml(0.05))
    assert next(l for l in layers if l["layer"] == "threat_intel")["score"] is None


def test_high_risk_confident_model_is_phishing():
    d, _, _ = run("http://paypal.secure-login.xyz/signin.php", ml(0.95), rdap=RDAP_NEW)
    assert d["classification"] == "PHISHING"


def test_high_risk_uncertain_model_is_suspicious():
    d, _, _ = run("http://paypal.secure-login.xyz/signin.php", ml(0.68, uncertain=True), rdap=RDAP_NEW)
    assert d["classification"] == "SUSPICIOUS"


def test_no_model_never_legitimate():
    d, _, expl = run("https://www.example.com/", ml(0, available=False))
    assert d["classification"] == "UNKNOWN"
    assert "No trained ML model" in expl["summary"]
    d2, _, _ = run("http://192.0.2.1/paypal/login.php?redirect=http://x", ml(0, available=False),
                   rdap={"status": "skipped"})
    assert d2["classification"] in ("SUSPICIOUS", "UNKNOWN")


def test_uncertain_low_risk_is_unknown():
    d, _, _ = run("https://en.example.org/wiki/Page", ml(0.55, uncertain=True))
    assert d["classification"] == "UNKNOWN"


def test_https_alone_does_not_make_legitimate():
    tls_layer = dec.tls_layer(TLS_OK)
    assert tls_layer["verdict"] != "legitimate" and tls_layer["score"] > 0


def test_invalid_certificate_is_strong_warning():
    d, _, _ = run("https://www.example.com/", ml(0.05),
                  tls={"status": "completed", "certificate_valid": False, "verification_error": "self signed",
                       "self_signed": True})
    assert d["classification"] != "LEGITIMATE"
    assert "tls" in d["strong_warning_layers"]


def test_policy_recorded():
    d, _, _ = run("https://www.example.com/", ml(0.1))
    assert set(d["policy"]) >= {"weight_ml", "risk_phishing_threshold", "layer_weights"}


def test_external_form_scored_only_with_password_field():
    newsletter = dec.http_layer({"status": "completed", "final_status_code": 200,
                                 "html": {"password_inputs": 0, "external_form_actions": ["https://news.example.net/s"]}})
    harvest = dec.http_layer({"status": "completed", "final_status_code": 200,
                              "html": {"password_inputs": 1, "external_form_actions": ["https://collector.example.net/x"]}})
    assert newsletter["score"] < 0.3 and newsletter["verdict"] == "neutral"
    assert harvest["score"] >= 0.6 and harvest["verdict"] == "suspicious"
