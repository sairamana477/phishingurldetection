"""Multi-layer decision engine.

Each layer produces an independent result {layer, status, verdict, score,
summary, details}. ``score`` is a phishing-risk score in [0, 1] or None when
the layer has no evidence to contribute (e.g. unavailable, not applicable,
or a threat-intel "no match" which is *not* evidence of legitimacy).

Decision strategy (all thresholds/weights configurable in app/config.py):

  1. Any confirmed threat-intelligence match            -> PHISHING
  2. No ML model available:
       heuristic risk >= risk_suspicious_threshold       -> SUSPICIOUS
       otherwise                                         -> UNKNOWN
  3. risk = w_ml * ml_score + w_heuristic * heuristic   (heuristic = weighted
     mean of available non-ML layer scores)
  4. risk >= risk_phishing_threshold:
       ML not uncertain                                  -> PHISHING
       ML uncertain (band / disagreement / OOD)          -> SUSPICIOUS
  5. risk <= risk_legitimate_threshold AND ML score <= ml_legitimate_threshold
     AND ML not uncertain AND DNS confirms the host exists AND no layer
     raised a strong warning                             -> LEGITIMATE
     (otherwise, e.g. domain does not resolve           -> UNKNOWN)
  6. Remaining: risk >= risk_suspicious_threshold, or ML score >=
     ml_phishing_threshold, or ML leans phishing with a strong layer warning
                                                         -> SUSPICIOUS
                otherwise                                -> UNKNOWN
"""
from __future__ import annotations

from app.config import get_settings

STRONG_WARNING_SCORE = 0.6


def _layer(layer, status, verdict, score, summary, details=None, weight=None):
    return {"layer": layer, "status": status, "verdict": verdict,
            "score": None if score is None else round(float(min(max(score, 0.0), 1.0)), 4),
            "summary": summary, "details": details or {}, "weight": weight}


def lexical_layer(features: dict, indicators: dict, warnings: list[str]) -> dict:
    s = get_settings()
    score = 0.0
    hits = []

    def add(cond, pts, label):
        nonlocal score
        if cond:
            score += pts
            hits.append({"signal": label, "points": pts})

    add(features["has_ip_host"], 0.30, "IP address hostname")
    add(features["has_at_symbol"], 0.20, "'@' in URL")
    add(features["is_shortener"], 0.15, "URL shortener")
    add(features["has_punycode"], 0.20, "Punycode hostname")
    add(features["brand_outside_domain"], 0.30, "Brand outside registered domain")
    add(features["num_suspicious_keywords"] > 0, min(0.06 * features["num_suspicious_keywords"], 0.24),
        "Suspicious keywords")
    add(features["suspicious_tld"], 0.10, "Frequently abused TLD")
    add(features["num_subdomains"] >= 3, 0.10, "Deep subdomain nesting")
    add(features["url_length"] >= 100, 0.05, "Very long URL")
    add(features["has_port"], 0.10, "Non-standard port")
    add(features["num_suspicious_patterns"] > 0, min(0.07 * features["num_suspicious_patterns"], 0.21),
        "Suspicious URL patterns")
    add(not features["uses_https"], 0.05, "No HTTPS")
    score = min(score, 1.0)
    verdict = "suspicious" if score >= 0.4 else "neutral"
    summary = (f"{len(hits)} lexical risk signal(s) detected" if hits
               else "No notable lexical risk signals")
    return _layer("lexical", "completed", verdict, score, summary,
                  {"signals": hits, "warnings": warnings, "indicators": indicators},
                  s.layer_weight_lexical)


def dns_layer(dns: dict) -> dict:
    s = get_settings()
    st = dns.get("status")
    w = s.layer_weight_dns
    if st == "skipped":
        return _layer("dns", "skipped", "unknown", None, dns.get("reason", "DNS skipped"), dns, w)
    if st == "unavailable":
        return _layer("dns", "unavailable", "unknown", None,
                      "DNS resolver could not answer; no DNS evidence available", dns, w)
    if st == "nxdomain":
        return _layer("dns", "completed", "suspicious", 0.65,
                      "Domain does not exist (NXDOMAIN): it cannot be verified as a legitimate site "
                      "and may be a taken-down or not-yet-active phishing domain", dns, w)
    if st == "no_records":
        return _layer("dns", "completed", "suspicious", 0.5,
                      "Domain exists but has no A/AAAA address records", dns, w)
    if dns.get("non_public_ips"):
        return _layer("dns", "completed", "suspicious", 0.6,
                      "Domain resolves to private/reserved addresses", dns, w)
    score = 0.15
    notes = []
    if not dns.get("has_mx"):
        score += 0.1
        notes.append("no MX records")
    if dns.get("nameserver_count", 0) == 0:
        score += 0.1
        notes.append("no NS records returned")
    summary = "Domain resolves to public addresses" + (f" ({', '.join(notes)})" if notes else "")
    return _layer("dns", "completed", "neutral", score, summary, dns, w)


def domain_layer(rdap: dict) -> dict:
    s = get_settings()
    w = s.layer_weight_domain
    st = rdap.get("status")
    if st == "completed":
        age = rdap.get("domain_age_days")
        if age is None:
            return _layer("domain", "completed", "unknown", None,
                          "Registration record found but creation date not published", rdap, w)
        if age < 30:
            return _layer("domain", "completed", "suspicious", 0.8,
                          f"Domain registered only {age} days ago (newly registered domain)", rdap, w)
        if age < 180:
            return _layer("domain", "completed", "suspicious", 0.5, f"Domain is young ({age} days old)", rdap, w)
        if age < 365:
            return _layer("domain", "completed", "neutral", 0.3, f"Domain is {age} days old", rdap, w)
        return _layer("domain", "completed", "neutral", 0.1,
                      f"Domain is established ({age // 365} years old); age alone does not prove legitimacy",
                      rdap, w)
    if st == "not_found":
        return _layer("domain", "completed", "suspicious", 0.6,
                      "Registry reports the domain is not registered", rdap, w)
    return _layer("domain", "unavailable" if st in ("unavailable", "unsupported_tld") else "skipped",
                  "unknown", None, rdap.get("reason", "RDAP data unavailable"), rdap, w)


def tls_layer(tls: dict) -> dict:
    s = get_settings()
    w = s.layer_weight_tls
    st = tls.get("status")
    if st == "not_applicable":
        return _layer("tls", "skipped", "unknown", None, "URL uses plain HTTP; no certificate to analyze", tls, w)
    if st in ("skipped",):
        return _layer("tls", "skipped", "unknown", None, tls.get("reason", "TLS skipped"), tls, w)
    if st == "blocked":
        return _layer("tls", "skipped", "unknown", None, tls.get("reason"), tls, w)
    if st in ("unreachable", "error"):
        return _layer("tls", "unavailable", "unknown", None,
                      "TLS endpoint unreachable: " + str(tls.get("reason", ""))[:160], tls, w)
    problems = []
    score = 0.2
    if not tls.get("certificate_valid"):
        problems.append(f"certificate failed verification ({tls.get('verification_error')})")
        score = 0.7
    if tls.get("self_signed"):
        problems.append("self-signed certificate")
        score = max(score, 0.7)
    if tls.get("expired"):
        problems.append("certificate expired")
        score = max(score, 0.7)
    age = tls.get("certificate_age_days")
    if age is not None and age < 7:
        problems.append(f"certificate issued {age} days ago")
        score = max(score, 0.4)
    if problems:
        return _layer("tls", "completed", "suspicious" if score >= 0.6 else "neutral", score,
                      "TLS concerns: " + "; ".join(problems), tls, w)
    return _layer("tls", "completed", "neutral", score,
                  f"Valid certificate issued by {tls.get('issuer_org') or tls.get('issuer_cn')}; "
                  "HTTPS alone does not prove legitimacy", tls, w)


def http_layer(http: dict) -> dict:
    s = get_settings()
    w = s.layer_weight_http
    st = http.get("status")
    if st in ("skipped", "blocked"):
        return _layer("http", "skipped", "unknown", None, http.get("reason", "HTTP inspection skipped"), http, w)
    if st in ("unreachable", "redirect_unreachable", "redirect_invalid"):
        return _layer("http", "unavailable", "unknown", None,
                      "Site could not be fetched: " + str(http.get("reason", ""))[:160], http, w)
    if st == "too_many_redirects":
        return _layer("http", "completed", "suspicious", 0.6, "Excessive redirect chain", http, w)
    score = 0.15
    notes = []
    html = http.get("html") or {}
    if http.get("cross_domain_redirect"):
        score += 0.25
        notes.append(f"redirects to a different domain ({http.get('final_domain')})")
    # External form targets are common on legitimate sites (newsletters, search);
    # they are a credential-harvesting signal only together with a password field.
    if html.get("password_inputs") and html.get("external_form_actions"):
        score += 0.45
        notes.append("page with a password field submits a form to an external domain")
    elif html.get("password_inputs"):
        score += 0.15
        notes.append("page contains a password field")
    elif html.get("external_form_actions"):
        notes.append("form posts to another domain (no password field; not scored)")
    if html.get("meta_refresh"):
        score += 0.1
        notes.append("meta-refresh redirect")
    code = http.get("final_status_code")
    if code and code >= 400:
        notes.append(f"final HTTP status {code}")
    summary = ("HTTP inspection: " + "; ".join(notes)) if notes else \
        f"Page fetched (HTTP {code}) with no notable structural risk signals"
    return _layer("http", "completed", "suspicious" if score >= 0.5 else "neutral", score, summary, http, w)


def threat_intel_layer(results: list[dict]) -> dict:
    matched = [r for r in results if r.get("status") == "match"]
    checked = [r for r in results if r.get("status") in ("match", "no_match")]
    host_listed = [r for r in results if r.get("host_listed") and r.get("status") != "match"]
    if matched:
        srcs = ", ".join(r["source"] for r in matched)
        return _layer("threat_intel", "completed", "phishing", 1.0,
                      f"URL is listed as malicious by: {srcs}", {"results": results})
    if not checked:
        return _layer("threat_intel", "unavailable", "unknown", None,
                      "No threat-intelligence source could be queried", {"results": results})
    if host_listed:
        return _layer("threat_intel", "completed", "suspicious", 0.6,
                      "Hostname appears in a phishing feed (different URL path)", {"results": results})
    return _layer("threat_intel", "completed", "neutral", None,
                  f"No match in {len(checked)} source(s); absence from feeds is not proof of legitimacy",
                  {"results": results})


def ml_layer(ml: dict) -> dict:
    s = get_settings()
    if not ml.get("available"):
        return _layer("ml", "unavailable", "unknown", None,
                      "Machine-learning model unavailable: " + str(ml.get("reason")), {}, s.weight_ml)
    p = ml["phishing_score"]
    if p >= s.ml_phishing_threshold:
        verdict = "phishing"
    elif p <= s.ml_legitimate_threshold:
        verdict = "legitimate"
    else:
        verdict = "suspicious"
    unc = ml.get("uncertainty", {})
    summary = f"{ml['algorithm_label']} phishing score {p:.2f}"
    if unc.get("is_uncertain"):
        reasons = []
        if unc.get("probability_band"):
            reasons.append("score in uncertainty band")
        if unc.get("models_disagree"):
            reasons.append(f"models disagree (score std-dev {unc.get('model_disagreement'):.2f})")
        if unc.get("is_out_of_distribution"):
            reasons.append("URL is unlike the training data (out-of-distribution)")
        summary += "; uncertain: " + ", ".join(reasons)
    return _layer("ml", "completed", verdict, p, summary,
                  {"member_scores": ml.get("member_scores"), "uncertainty": unc}, s.weight_ml)


def decide(layers: list[dict], ml: dict, dns: dict) -> dict:
    s = get_settings()
    by = {l["layer"]: l for l in layers}
    rules: list[str] = []

    heur_layers = [l for l in layers if l["layer"] in ("lexical", "dns", "domain", "tls", "http")
                   and l["score"] is not None]
    wsum = sum(l["weight"] for l in heur_layers)
    heuristic = sum(l["score"] * l["weight"] for l in heur_layers) / wsum if wsum else None
    strong_warnings = [l["layer"] for l in layers if l["layer"] != "ml"
                       and l["score"] is not None and l["score"] >= STRONG_WARNING_SCORE]
    ti = by.get("threat_intel")
    ml_ok = ml.get("available", False)
    p = ml.get("phishing_score") if ml_ok else None
    unc = ml.get("uncertainty", {}) if ml_ok else {}
    uncertain = bool(unc.get("is_uncertain"))

    if ml_ok and heuristic is not None:
        risk = s.weight_ml * p + s.weight_heuristic * heuristic
    elif ml_ok:
        risk = p
    else:
        risk = heuristic
    if ti and ti["verdict"] == "phishing":
        risk = max(risk or 0.0, 1.0)
    # A host-only feed listing (e.g. a shared hosting platform) is not forced into
    # the risk score; it is a strong warning that blocks a LEGITIMATE verdict.

    dns_confirms_host = dns.get("status") == "completed" and not dns.get("non_public_ips")
    is_ip = dns.get("status") == "skipped"

    if ti and ti["verdict"] == "phishing":
        cls = "PHISHING"
        rules.append("R1: confirmed threat-intelligence match overrides other layers")
    elif not ml_ok:
        if heuristic is not None and heuristic >= s.risk_suspicious_threshold:
            cls = "SUSPICIOUS"
            rules.append("R2: ML unavailable; heuristic risk at/above suspicious threshold")
        else:
            cls = "UNKNOWN"
            rules.append("R2: ML unavailable; insufficient evidence for a verdict")
    elif risk >= s.risk_phishing_threshold:
        if uncertain:
            cls = "SUSPICIOUS"
            rules.append("R4: high combined risk but the model is uncertain -> SUSPICIOUS")
        else:
            cls = "PHISHING"
            rules.append("R4: combined risk at/above phishing threshold with a confident model")
    elif (risk <= s.risk_legitimate_threshold and p <= s.ml_legitimate_threshold and not uncertain):
        if (dns_confirms_host or is_ip) and not strong_warnings:
            cls = "LEGITIMATE"
            rules.append("R5: low combined risk, confident model, host resolves, no strong warnings")
        else:
            cls = "UNKNOWN"
            why = "host could not be confirmed via DNS" if not (dns_confirms_host or is_ip) \
                else f"strong warnings from {', '.join(strong_warnings)}"
            rules.append(f"R5: low risk but {why} -> not classified as legitimate")
    elif risk >= s.risk_suspicious_threshold:
        cls = "SUSPICIOUS"
        rules.append("R6: combined risk at/above suspicious threshold")
    elif p >= s.ml_phishing_threshold or (p >= 0.5 and strong_warnings):
        cls = "SUSPICIOUS"
        rules.append("R6: model leans phishing" + (f" with strong warnings from {', '.join(strong_warnings)}"
                                                   if strong_warnings else " confidently"))
    else:
        cls = "UNKNOWN"
        rules.append("R6: low-to-intermediate risk but the evidence is uncertain; no confident verdict")

    return {
        "classification": cls,
        "risk_score": None if risk is None else round(float(risk), 4),
        "heuristic_score": None if heuristic is None else round(float(heuristic), 4),
        "ml_score": p,
        "ml_uncertain": uncertain,
        "strong_warning_layers": strong_warnings,
        "dns_confirms_host": dns_confirms_host,
        "rules_fired": rules,
        "policy": {
            "weight_ml": s.weight_ml, "weight_heuristic": s.weight_heuristic,
            "risk_phishing_threshold": s.risk_phishing_threshold,
            "risk_suspicious_threshold": s.risk_suspicious_threshold,
            "risk_legitimate_threshold": s.risk_legitimate_threshold,
            "ml_phishing_threshold": s.ml_phishing_threshold,
            "ml_legitimate_threshold": s.ml_legitimate_threshold,
            "layer_weights": {"lexical": s.layer_weight_lexical, "dns": s.layer_weight_dns,
                              "domain": s.layer_weight_domain, "tls": s.layer_weight_tls,
                              "http": s.layer_weight_http},
        },
    }


def build_explanation(decision: dict, layers: list[dict], ml: dict, lexical_warn: list[str],
                      ti_results: list[dict]) -> tuple[dict, list[str]]:
    cls = decision["classification"]
    by = {l["layer"]: l for l in layers}
    domain_warnings = [l["summary"] for l in layers
                       if l["layer"] in ("dns", "domain", "tls", "http") and l["verdict"] == "suspicious"]
    unavailable = [l["layer"] for l in layers if l["status"] in ("unavailable",)]
    ti_findings = []
    for r in ti_results:
        st = r.get("status")
        if st == "match":
            ti_findings.append(f"{r['source']}: listed as malicious")
        elif st == "no_match":
            ti_findings.append(f"{r['source']}: no record (not proof of safety)"
                               + (f" - {r['note']}" if r.get("note") else ""))
        else:
            ti_findings.append(f"{r['source']}: {st} ({r.get('reason', '')})")

    parts = []
    if cls == "PHISHING":
        parts.append("This URL was classified as PHISHING.")
    elif cls == "LEGITIMATE":
        parts.append("This URL was classified as LEGITIMATE: the model is confident, the combined risk is "
                     "low and no detection layer raised a strong warning. This is an assessment, not a "
                     "guarantee of safety.")
    elif cls == "SUSPICIOUS":
        parts.append("This URL was classified as SUSPICIOUS: there are risk indicators, but the evidence is "
                     "not conclusive enough for a phishing verdict.")
    else:
        parts.append("This URL was classified as UNKNOWN: the available evidence is insufficient or "
                     "uncertain, so no confident verdict is given.")
    if ml.get("available"):
        parts.append(f"The {ml['algorithm_label']} model gave a phishing score of {ml['phishing_score']:.2f} "
                     f"(model confidence {ml['confidence']:.2f}).")
    else:
        parts.append("No trained ML model was available, so the ML layer did not contribute.")
    if decision.get("ml_uncertain"):
        parts.append("The model's output was flagged as uncertain (" + by["ml"]["summary"].split("uncertain: ")[-1] + ").")
    if ti_results and any(r.get("status") == "match" for r in ti_results):
        parts.append("At least one threat-intelligence source lists this URL as malicious.")
    if domain_warnings:
        parts.append("Domain/infrastructure warnings: " + "; ".join(domain_warnings) + ".")
    if unavailable:
        parts.append("Unavailable layers (not counted as clean): " + ", ".join(unavailable) + ".")

    contribs = ml.get("feature_contributions", []) if ml.get("available") else []
    warnings = list(lexical_warn) + domain_warnings
    explanation = {
        "summary": " ".join(parts),
        "rules_fired": decision["rules_fired"],
        "top_features": contribs,
        "suspicious_characteristics": lexical_warn,
        "domain_warnings": domain_warnings,
        "threat_intel_findings": ti_findings,
        "unavailable_layers": unavailable,
        "confidence_note": ("Model confidence is the classifier's score calibrated on its training data; "
                            "it is not a guaranteed probability that the URL is malicious."),
    }
    return explanation, warnings
