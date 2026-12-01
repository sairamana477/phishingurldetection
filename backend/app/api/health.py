from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.detection.features import FEATURE_SCHEMA_VERSION
from app.ml.registry import registry

router = APIRouter(prefix="/api", tags=["Health"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    s = get_settings()
    try:
        db.execute(text("SELECT 1"))
        dialect = db.get_bind().dialect.name
        db_status = {"status": "ok", "dialect": dialect}
    except Exception as exc:  # noqa: BLE001
        db_status = {"status": "error", "error": exc.__class__.__name__}
    try:
        model = registry.status(db) if db_status["status"] == "ok" else {"available": False}
    except Exception:  # noqa: BLE001
        model = {"available": False, "reason": "Model status unavailable"}
    return {
        "status": "ok" if db_status["status"] == "ok" else "degraded",
        "database": db_status,
        "model": model,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "layers": {
            "dns": s.enable_dns, "rdap": s.enable_rdap, "tls": s.enable_tls_analysis,
            "http_inspection": s.enable_http_inspection,
        },
        "threat_intel": {
            "google_safe_browsing": "configured" if s.google_safe_browsing_api_key else "not_configured",
            "phishtank": "enabled" if s.phishtank_enabled else "disabled",
            "openphish": "enabled" if s.openphish_enabled else "disabled",
        },
    }
