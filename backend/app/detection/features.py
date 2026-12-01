"""Lexical URL feature extraction.

This module is the *single source of truth* for the feature schema used both
when training models (app/ml/training.py) and when scanning live URLs
(app/detection/pipeline.py). Changing a feature requires bumping
FEATURE_SCHEMA_VERSION and retraining; the inference code refuses to use a
model whose schema version differs.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

from app.detection.url_validation import parse_ip_literal

FEATURE_SCHEMA_VERSION = "1.0"

# Ordered feature list; the model input vector follows this exact order.
FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_hyphens_hostname",
    "num_subdomains",
    "num_digits",
    "num_digits_hostname",
    "digit_ratio",
    "letter_ratio",
    "num_special_chars",
    "num_query_params",
    "num_path_segments",
    "has_ip_host",
    "uses_https",
    "has_at_symbol",
    "has_double_slash_in_path",
    "num_suspicious_keywords",
    "brand_outside_domain",
    "is_shortener",
    "suspicious_tld",
    "has_punycode",
    "num_encoded_chars",
    "has_port",
    "tld_length",
    "longest_token_length",
    "num_suspicious_patterns",
    "url_entropy",
    "hostname_entropy",
    "path_entropy",
]

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "url_length": "Total URL length",
    "hostname_length": "Hostname length",
    "domain_length": "Registered domain length",
    "path_length": "Path length",
    "query_length": "Query string length",
    "num_dots": "Number of dots",
    "num_hyphens": "Number of hyphens",
    "num_hyphens_hostname": "Hyphens in hostname",
    "num_subdomains": "Number of subdomain levels",
    "num_digits": "Number of digits",
    "num_digits_hostname": "Digits in hostname",
    "digit_ratio": "Digit-to-length ratio",
    "letter_ratio": "Letter-to-length ratio",
    "num_special_chars": "Special characters",
    "num_query_params": "Query parameters",
    "num_path_segments": "Path segments",
    "has_ip_host": "IP address used as hostname",
    "uses_https": "HTTPS scheme",
    "has_at_symbol": "'@' symbol present",
    "has_double_slash_in_path": "'//' inside path",
    "num_suspicious_keywords": "Suspicious keywords",
    "brand_outside_domain": "Brand name outside registered domain",
    "is_shortener": "URL shortening service",
    "suspicious_tld": "Suspicious top-level domain",
    "has_punycode": "Punycode (IDN) hostname",
    "num_encoded_chars": "Percent-encoded characters",
    "has_port": "Explicit non-default port",
    "tld_length": "TLD length",
    "longest_token_length": "Longest token length",
    "num_suspicious_patterns": "Suspicious URL patterns",
    "url_entropy": "URL character entropy",
    "hostname_entropy": "Hostname character entropy",
    "path_entropy": "Path character entropy",
}

SUSPICIOUS_KEYWORDS = (
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification", "validate",
    "account", "update", "secure", "security", "banking", "confirm", "password", "passwd",
    "webscr", "ebayisapi", "wallet", "suspend", "suspended", "unlock", "locked", "billing",
    "invoice", "payment", "authenticate", "auth", "recover", "recovery", "reactivate",
    "credential", "unusual", "limited", "restore", "support", "helpdesk", "customer",
    "free", "bonus", "gift", "prize", "winner", "claim", "lucky", "airdrop",
)

# Commonly impersonated brands (for 'brand_outside_domain').
BRAND_KEYWORDS = (
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "hotmail", "live",
    "google", "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp", "linkedin",
    "twitter", "ebay", "dropbox", "docusign", "adobe", "chase", "wellsfargo", "bankofamerica",
    "citibank", "hsbc", "barclays", "santander", "dhl", "fedex", "ups", "usps", "steam",
    "binance", "coinbase", "metamask", "blockchain", "yahoo", "aol", "sharepoint", "onedrive",
    "irs", "hmrc", "spotify", "roblox", "discord", "telegram", "visa", "mastercard", "amex",
)

URL_SHORTENERS = frozenset({
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly", "bit.do",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "v.gd", "lnkd.in",
    "qrco.de", "x.co", "tr.im", "cli.gs", "short.io", "bl.ink", "soo.gd", "shorte.st", "mcaf.ee",
    "su.pr", "po.st", "bc.vc", "u.to", "j.mp", "tiny.one", "shrtco.de", "2.gy", "urlz.fr",
    "linktr.ee", "surl.li", "clck.ru", "did.li", "ouo.io", "gg.gg", "yourls.org", "1url.com",
})

# TLDs frequently over-represented in phishing/abuse reports (Spamhaus,
# Interisle Phishing Landscape). Presence is a *weak* signal only.
SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "online", "site", "icu", "buzz", "work",
    "fit", "rest", "cyou", "monster", "sbs", "cfd", "click", "link", "support", "live", "shop",
    "loan", "win", "bid", "men", "kim", "country", "stream", "download", "racing", "review",
    "date", "faith", "party", "science", "trade", "accountant", "cricket", "zip", "mov", "ru",
    "su", "cn", "ws", "pw", "cc", "info", "vip", "lol", "quest", "bar", "beauty", "hair", "skin",
})

REDIRECT_PARAMS = {"url", "redirect", "redirect_url", "redirect_uri", "next", "goto", "dest",
                   "destination", "return", "returnurl", "return_url", "continue", "target", "r", "u"}

_SPECIAL_CHARS = set("@~!$%^&*()+=[]{}|;,'\"<>?#_\\`")
_TOKEN_SPLIT = re.compile(r"[^a-zA-Z0-9]+")
_ENCODED = re.compile(r"%[0-9a-fA-F]{2}")
_LONG_HEX = re.compile(r"[0-9a-fA-F]{24,}")
_RISKY_EXT = re.compile(r"\.(php|asp|aspx|exe|scr|zip|rar|apk|js|cgi)(\b|$)", re.I)
_EMBEDDED_DOMAIN = re.compile(r"[a-z0-9-]+\.(com|net|org|co|io|info|biz)\b", re.I)


@lru_cache(maxsize=1)
def _extractor() -> tldextract.TLDExtract:
    # Offline: use the Public Suffix List snapshot bundled with tldextract.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


@dataclass
class DomainParts:
    subdomain: str
    domain: str
    suffix: str

    @property
    def registered_domain(self) -> str:
        if self.domain and self.suffix:
            return f"{self.domain}.{self.suffix}"
        return self.domain or ""


def split_domain(hostname: str) -> DomainParts:
    if parse_ip_literal(hostname) is not None:
        return DomainParts("", hostname, "")
    ext = _extractor()(hostname)
    return DomainParts(ext.subdomain, ext.domain, ext.suffix)


def registered_domain(url_or_host: str) -> str:
    """Return the registrable domain (eTLD+1) for grouping/leakage control."""
    host = url_or_host
    if "/" in url_or_host or ":" in url_or_host:
        try:
            u = url_or_host if "://" in url_or_host else "http://" + url_or_host
            host = urlsplit(u).hostname or url_or_host
        except ValueError:
            host = url_or_host
    host = host.lower().strip(".")
    parts = split_domain(host)
    return parts.registered_domain or host


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _prepare(url: str) -> tuple[str, object]:
    u = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    return u, urlsplit(u)


def extract_features(url: str) -> tuple[dict[str, float], dict]:
    """Extract the lexical feature vector and human-readable indicators.

    Returns (features, indicators). ``features`` keys follow FEATURE_NAMES.
    Never contacts the network.
    """
    u, parts = _prepare(url)
    try:
        hostname = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        hostname = ""
    try:
        port = parts.port
    except ValueError:
        port = None
    path = parts.path or ""
    query = parts.query or ""
    scheme = (parts.scheme or "").lower()

    is_ip = parse_ip_literal(hostname) is not None if hostname else False
    dp = split_domain(hostname) if hostname else DomainParts("", "", "")
    reg_domain = dp.registered_domain
    tld = dp.suffix.split(".")[-1] if dp.suffix else ""
    subdomain_labels = [s for s in dp.subdomain.split(".") if s] if dp.subdomain else []
    # 'www' is not counted as a meaningful subdomain level
    num_subdomains = len([s for s in subdomain_labels if s != "www"])

    lower_url = u.lower()
    decoded_lower = unquote(lower_url)
    n = max(len(u), 1)
    num_digits = sum(ch.isdigit() for ch in u)
    num_letters = sum(ch.isalpha() for ch in u)

    keywords_found = sorted({k for k in SUSPICIOUS_KEYWORDS if k in decoded_lower})
    # Brand appears somewhere other than the registered domain label itself.
    outside = (dp.subdomain + "/" + path + "?" + query).lower()
    brands_outside = sorted({b for b in BRAND_KEYWORDS
                             if len(b) >= 4 and b in outside and b not in dp.domain.lower()})
    tokens = [t for t in _TOKEN_SPLIT.split(hostname + "/" + path) if t]
    longest_token = max((len(t) for t in tokens), default=0)

    patterns: list[str] = []
    path_query = (path + "?" + query).lower()
    if "http" in path_query or "www." in path_query:
        patterns.append("Embedded 'http'/'www' inside path or query")
    if "//" in path:
        patterns.append("Double slash '//' inside path (possible redirect)")
    if _RISKY_EXT.search(path):
        patterns.append("Script or executable file extension in path")
    if _LONG_HEX.search(path + query):
        patterns.append("Long hexadecimal token (possible tracking/kit identifier)")
    if "~" in u:
        patterns.append("Tilde '~' in URL")
    q_keys = {k.lower() for k, _ in parse_qsl(query, keep_blank_values=True)}
    if q_keys & REDIRECT_PARAMS:
        patterns.append("Open-redirect style query parameter")
    if _EMBEDDED_DOMAIN.search(unquote(path)):
        patterns.append("Domain-like string embedded in path")
    if hostname.count("-") >= 3:
        patterns.append("Hostname contains many hyphens")

    num_query_params = len(parse_qsl(query, keep_blank_values=True))

    features: dict[str, float] = {
        "url_length": len(u),
        "hostname_length": len(hostname),
        "domain_length": len(reg_domain),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": u.count("."),
        "num_hyphens": u.count("-"),
        "num_hyphens_hostname": hostname.count("-"),
        "num_subdomains": num_subdomains,
        "num_digits": num_digits,
        "num_digits_hostname": sum(ch.isdigit() for ch in hostname),
        "digit_ratio": round(num_digits / n, 6),
        "letter_ratio": round(num_letters / n, 6),
        "num_special_chars": sum(ch in _SPECIAL_CHARS for ch in u),
        "num_query_params": num_query_params,
        "num_path_segments": len([s for s in path.split("/") if s]),
        "has_ip_host": int(is_ip),
        "uses_https": int(scheme == "https"),
        "has_at_symbol": int("@" in u),
        "has_double_slash_in_path": int("//" in path),
        "num_suspicious_keywords": len(keywords_found),
        "brand_outside_domain": int(bool(brands_outside)),
        "is_shortener": int(reg_domain in URL_SHORTENERS or hostname in URL_SHORTENERS),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "has_punycode": int("xn--" in hostname),
        "num_encoded_chars": len(_ENCODED.findall(u)),
        "has_port": int(port is not None and port not in (80, 443)),
        "tld_length": len(tld),
        "longest_token_length": longest_token,
        "num_suspicious_patterns": len(patterns),
        "url_entropy": round(shannon_entropy(u), 6),
        "hostname_entropy": round(shannon_entropy(hostname), 6),
        "path_entropy": round(shannon_entropy(path), 6),
    }

    indicators = {
        "hostname": hostname,
        "registered_domain": reg_domain,
        "subdomain": dp.subdomain,
        "tld": dp.suffix,
        "suspicious_keywords": keywords_found,
        "brands_outside_domain": brands_outside,
        "suspicious_patterns": patterns,
    }
    return features, indicators


def char_model_input(url: str) -> str:
    """Text fed to the auxiliary character n-gram model: URL without scheme
    and without a leading 'www.' so the model cannot key on those artefacts."""
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url.strip())
    return re.sub(r"^www\.", "", u, flags=re.I).lower()


def feature_vector(features: dict[str, float]) -> list[float]:
    return [float(features[name]) for name in FEATURE_NAMES]


def lexical_warnings(features: dict[str, float], indicators: dict) -> list[str]:
    """Human-readable lexical warnings used by the heuristic layer and the
    explanation component."""
    w: list[str] = []
    if features["has_ip_host"]:
        w.append("Hostname is a raw IP address instead of a domain name")
    if features["has_at_symbol"]:
        w.append("URL contains '@', which can hide the real destination host")
    if features["is_shortener"]:
        w.append("URL uses a link-shortening service that hides the final destination")
    if features["has_punycode"]:
        w.append("Hostname uses punycode (possible homoglyph / look-alike domain)")
    if indicators.get("brands_outside_domain"):
        w.append("Brand name(s) appear outside the registered domain: "
                 + ", ".join(indicators["brands_outside_domain"]))
    if indicators.get("suspicious_keywords"):
        w.append("Suspicious keywords present: " + ", ".join(indicators["suspicious_keywords"][:8]))
    if features["suspicious_tld"]:
        w.append(f"Top-level domain '.{indicators.get('tld', '')}' is frequently abused")
    if features["num_subdomains"] >= 3:
        w.append(f"Deep subdomain nesting ({int(features['num_subdomains'])} levels)")
    if features["url_length"] >= 100:
        w.append(f"Very long URL ({int(features['url_length'])} characters)")
    if features["has_port"]:
        w.append("URL uses a non-standard port")
    if features["num_encoded_chars"] >= 5:
        w.append("Heavy percent-encoding may be obfuscating the URL")
    for p in indicators.get("suspicious_patterns", []):
        w.append(p)
    if not features["uses_https"]:
        w.append("URL does not use HTTPS")
    return w
