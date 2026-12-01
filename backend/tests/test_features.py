import math

from app.detection.features import (
    FEATURE_NAMES,
    char_model_input,
    extract_features,
    feature_vector,
    lexical_warnings,
    registered_domain,
    shannon_entropy,
)


def test_feature_schema_complete_and_ordered():
    f, _ = extract_features("https://www.example.com/a?b=c")
    assert list(f.keys()) == FEATURE_NAMES
    assert len(feature_vector(f)) == len(FEATURE_NAMES)


def test_basic_lengths_and_counts():
    url = "https://sub.example.co.uk/path/to/page?a=1&b=2"
    f, ind = extract_features(url)
    assert f["url_length"] == len(url)
    assert f["hostname_length"] == len("sub.example.co.uk")
    assert ind["registered_domain"] == "example.co.uk"
    assert f["domain_length"] == len("example.co.uk")
    assert f["path_length"] == len("/path/to/page")
    assert f["query_length"] == len("a=1&b=2")
    assert f["num_query_params"] == 2
    assert f["num_subdomains"] == 1
    assert f["num_path_segments"] == 3
    assert f["uses_https"] == 1
    assert f["tld_length"] == 2


def test_www_not_counted_as_subdomain():
    assert extract_features("https://www.example.com/")[0]["num_subdomains"] == 0


def test_phishing_indicators():
    f, ind = extract_features("http://paypal.com.secure-verify.xyz/webscr/login.php?redirect=http://x.com")
    assert f["brand_outside_domain"] == 1 and "paypal" in ind["brands_outside_domain"]
    assert f["suspicious_tld"] == 1
    assert f["num_suspicious_keywords"] >= 2
    assert f["uses_https"] == 0
    assert f["num_suspicious_patterns"] >= 2


def test_brand_in_own_domain_not_flagged():
    f, _ = extract_features("https://www.paypal.com/signin")
    assert f["brand_outside_domain"] == 0


def test_ip_at_shortener_punycode_port_encoding():
    assert extract_features("http://203.0.113.5/login")[0]["has_ip_host"] == 1
    assert extract_features("http://good.com@evil.com/")[0]["has_at_symbol"] == 1
    assert extract_features("https://bit.ly/abc123")[0]["is_shortener"] == 1
    assert extract_features("https://xn--pypal-4ve.com/")[0]["has_punycode"] == 1
    assert extract_features("http://example.com:8080/")[0]["has_port"] == 1
    assert extract_features("http://example.com/%61%62%63")[0]["num_encoded_chars"] == 3


def test_entropy():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert math.isclose(shannon_entropy("ab"), 1.0)
    f, _ = extract_features("https://example.com/")
    assert f["hostname_entropy"] > 0


def test_deterministic_for_training_and_inference():
    u = "https://login.example-bank.top/verify?id=123"
    assert extract_features(u) == extract_features(u)


def test_registered_domain_and_char_input():
    assert registered_domain("https://a.b.example.co.uk/x") == "example.co.uk"
    assert registered_domain("203.0.113.9") == "203.0.113.9"
    assert char_model_input("HTTPS://www.Example.com/A") == "example.com/a"


def test_lexical_warnings_human_readable():
    f, ind = extract_features("http://192.0.2.1/paypal/login")
    w = lexical_warnings(f, ind)
    assert any("IP address" in x for x in w)
    assert any("HTTPS" in x for x in w)
