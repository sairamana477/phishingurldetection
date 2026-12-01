import csv
import io
from datetime import date

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session, selectinload

from app.core.security import audit, get_current_user
from app.database import get_db
from app.api.scans import filtered_scans_query, get_owned_scan
from app.models import Scan, User
from app.reports import build_scan_pdf, scan_json_bytes
from app.schemas import iso, scan_detail

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/export/csv")
def export_csv(
    request: Request,
    q: str | None = Query(None, max_length=200),
    classification: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    date_from: date | None = None,
    date_to: date | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = filtered_scans_query(user, q, classification, status_filter, date_from, date_to) \
        .options(selectinload(Scan.result), selectinload(Scan.domain_analysis), selectinload(Scan.threat_intel)) \
        .order_by(desc(Scan.created_at))
    scans = db.scalars(stmt).all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["scan_id", "created_at_utc", "completed_at_utc", "status", "original_url", "normalized_url",
                "domain", "classification", "risk_score", "ml_prediction", "ml_phishing_score", "ml_confidence",
                "ml_uncertain", "domain_age_days", "dns_status", "tls_status", "threat_intel_matches",
                "duration_ms", "warnings"])
    for s in scans:
        r = s.result
        da = s.domain_analysis
        matches = ";".join(t.source for t in s.threat_intel if t.status == "match")
        w.writerow([
            s.id, iso(s.created_at), iso(s.completed_at), s.status, s.original_url, s.normalized_url, s.domain,
            s.classification or "", "" if s.risk_score is None else round(s.risk_score, 4),
            (r.ml_prediction if r else "") or "",
            "" if not r or r.ml_probability is None else round(r.ml_probability, 4),
            "" if not r or r.ml_confidence is None else round(r.ml_confidence, 4),
            "" if not r or not r.uncertainty else r.uncertainty.get("is_uncertain"),
            "" if not da or da.domain_age_days is None else da.domain_age_days,
            da.dns_status if da else "", da.tls_status if da else "", matches,
            s.duration_ms if s.duration_ms is not None else "",
            " | ".join((r.warnings or [])[:10]) if r else "",
        ])
    audit(db, "report.csv", request, user.id, "scan", None, {"rows": len(scans)})
    db.commit()
    data = buf.getvalue().encode("utf-8-sig")
    return StreamingResponse(io.BytesIO(data), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="phishguard_scans.csv"'})


@router.get("/{scan_id}/json")
def report_json(scan_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    d = scan_detail(get_owned_scan(db, scan_id, user, full=True))
    return Response(scan_json_bytes(d), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.json"'})


@router.get("/{scan_id}/pdf")
def report_pdf(scan_id: int, request: Request, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    d = scan_detail(get_owned_scan(db, scan_id, user, full=True))
    pdf = build_scan_pdf(d)
    audit(db, "report.pdf", request, user.id, "scan", scan_id)
    db.commit()
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.pdf"'})
