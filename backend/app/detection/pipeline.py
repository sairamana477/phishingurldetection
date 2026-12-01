"""End-to-end scan processing (runs as a FastAPI background task)."""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.detection import decision as dec
from app.detection.dns_analysis import analyze_dns
from app.detection.features import FEATURE_SCHEMA_VERSION, extract_features, lexical_warnings
from app.detection.network import analyze_tls, inspect_http
from app.detection.rdap import lookup_rdap
from app.detection.threat_intel import check_all
from app.detection.url_validation import URLValidationError, normalize_url
from app.ml.registry import registry
from app.models import (
    DetectionLayerResult,
    DomainAnalysis,
    Scan,
    ScanResult,
    ThreatIntelResult,
    UrlFeatures,
    utcnow,
)

log = logging.getLogger("phishguard.pipeline")


def _timed(fn, *args, **kwargs):
    t = time.perf_counter()
    try:
        res = fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - a failing layer must not abort the scan
        log.exception("layer %s failed", getattr(fn, "__name__", fn))
        res = {"status": "error", "reason": f"{exc.__class__.__name__}: {exc}"[:300]}
    return res, int((time.perf_counter() - t) * 1000)


def analyze_url(db: Session, url: str) -> dict:
    """Run all detection layers on ``url``. Pure analysis; no persistence."""
    s = get_settings()
    n = normalize_url(url)
    features, indicators = extract_features(n.normalized)
    lex_warn = lexical_warnings(features, indicators)
    reg_domain = indicators.get("registered_domain") or None
    suffix = indicators.get("tld") or ""

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_dns = pool.submit(_timed, analyze_dns, n.hostname, reg_domain) if s.enable_dns else None
        f_rdap = pool.submit(_timed, lookup_rdap, reg_domain if not n.is_ip_literal else "", suffix)
        f_tls = pool.submit(_timed, analyze_tls, n.hostname, n.effective_port, n.scheme)
        f_http = pool.submit(_timed, inspect_http, n.normalized)
        f_ti = pool.submit(_timed, check_all, n.normalized)
        dns_res, dns_ms = f_dns.result() if f_dns else ({"status": "skipped", "reason": "DNS disabled"}, 0)
        rdap_res, rdap_ms = f_rdap.result()
        tls_res, tls_ms = f_tls.result()
        http_res, http_ms = f_http.result()
        ti_res, ti_ms = f_ti.result()
    if not isinstance(ti_res, list):
        ti_res = [{"source": "all", "status": "error", "reason": ti_res.get("reason")}]

    t = time.perf_counter()
    ml = registry.predict(db, features, n.normalized)
    ml_ms = int((time.perf_counter() - t) * 1000)

    layers = [
        dec.lexical_layer(features, indicators, lex_warn),
        dec.dns_layer(dns_res),
        dec.domain_layer(rdap_res),
        dec.tls_layer(tls_res),
        dec.http_layer(http_res),
        dec.threat_intel_layer(ti_res),
        dec.ml_layer(ml),
    ]
    durations = {"lexical": 0, "dns": dns_ms, "domain": rdap_ms, "tls": tls_ms, "http": http_ms,
                 "threat_intel": ti_ms, "ml": ml_ms}
    for l in layers:
        l["duration_ms"] = durations.get(l["layer"])
    decision = dec.decide(layers, ml, dns_res)
    explanation, warnings = dec.build_explanation(decision, layers, ml, lex_warn, ti_res)
    if n.notes:
        warnings = list(n.notes) + warnings
    return {
        "normalized": n, "features": features, "indicators": indicators, "dns": dns_res,
        "rdap": rdap_res, "tls": tls_res, "http": http_res, "threat_intel": ti_res, "ml": ml,
        "layers": layers, "decision": decision, "explanation": explanation, "warnings": warnings,
    }


def process_scan(scan_id: int) -> None:
    """Background task entry point."""
    db = SessionLocal()
    t0 = time.perf_counter()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "RUNNING"
        scan.started_at = utcnow()
        db.commit()
        try:
            r = analyze_url(db, scan.original_url)
        except URLValidationError as exc:
            raise RuntimeError(f"URL validation failed: {exc}") from exc
        n = r["normalized"]
        ml = r["ml"]
        decision = r["decision"]
        idx = r["indicators"]

        db.add(UrlFeatures(scan_id=scan.id, schema_version=FEATURE_SCHEMA_VERSION,
                           features=r["features"], indicators=idx))
        db.add(DomainAnalysis(
            scan_id=scan.id, hostname=n.hostname, registered_domain=idx.get("registered_domain") or None,
            tld=idx.get("tld") or None,
            dns_status=r["dns"].get("status", "error"), dns=r["dns"],
            rdap_status=r["rdap"].get("status", "error"), rdap=r["rdap"],
            domain_age_days=r["rdap"].get("domain_age_days"),
            tls_status=r["tls"].get("status", "error"), tls=r["tls"],
            http_status=r["http"].get("status", "error"), http=r["http"],
        ))
        for ti in r["threat_intel"]:
            db.add(ThreatIntelResult(scan_id=scan.id, source=ti.get("source", "unknown"),
                                     status=ti.get("status", "error"), matched=ti.get("matched"),
                                     details=ti))
        for l in r["layers"]:
            details = l["details"]
            if l["layer"] in ("dns", "domain", "tls", "http"):
                details = {}  # stored in domain_analyses to avoid duplication
            db.add(DetectionLayerResult(scan_id=scan.id, layer=l["layer"], status=l["status"],
                                        verdict=l["verdict"], score=l["score"], weight=l["weight"],
                                        summary=l["summary"], details=details,
                                        duration_ms=l.get("duration_ms")))
        ml_details = {k: v for k, v in ml.items() if k not in ("uncertainty",)} if ml.get("available") \
            else {"reason": ml.get("reason")}
        db.add(ScanResult(
            scan_id=scan.id, classification=decision["classification"], risk_score=decision["risk_score"],
            ml_available=bool(ml.get("available")),
            ml_prediction=ml.get("prediction"), ml_probability=ml.get("phishing_score"),
            ml_confidence=ml.get("confidence"), ml_details=ml_details,
            uncertainty=ml.get("uncertainty"), explanation=r["explanation"], warnings=r["warnings"],
            decision=decision,
        ))
        scan.classification = decision["classification"]
        scan.risk_score = decision["risk_score"]
        scan.model_version_id = ml.get("model_version_id")
        scan.status = "COMPLETED"
        scan.completed_at = utcnow()
        scan.duration_ms = int((time.perf_counter() - t0) * 1000)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        log.exception("scan %s failed", scan_id)
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan is not None:
            scan.status = "FAILED"
            scan.error_message = f"{exc.__class__.__name__}: {exc}"[:1000]
            scan.completed_at = utcnow()
            scan.duration_ms = int((time.perf_counter() - t0) * 1000)
            db.commit()
    finally:
        db.close()
