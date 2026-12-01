from datetime import date, datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.core.rate_limit import limiter
from app.core.security import audit, get_current_user
from app.database import get_db
from app.detection.features import registered_domain
from app.detection.pipeline import process_scan
from app.detection.url_validation import URLValidationError, redact_url_for_storage, validate_submission
from app.models import Scan, User
from app.schemas import ScanCreated, ScanRequest, scan_detail, scan_summary

router = APIRouter(prefix="/api", tags=["Scanning"])

CLASSIFICATIONS = {"PHISHING", "LEGITIMATE", "SUSPICIOUS", "UNKNOWN"}
STATUSES = {"PENDING", "RUNNING", "COMPLETED", "FAILED"}
SORTABLE = {"created_at": Scan.created_at, "risk_score": Scan.risk_score, "domain": Scan.domain,
            "classification": Scan.classification, "duration_ms": Scan.duration_ms}


def get_owned_scan(db: Session, scan_id: int, user: User, full: bool = False) -> Scan:
    q = select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id)
    if full:
        q = q.options(selectinload(Scan.result), selectinload(Scan.features),
                      selectinload(Scan.domain_analysis), selectinload(Scan.threat_intel),
                      selectinload(Scan.layers), selectinload(Scan.model_version))
    scan = db.scalar(q)
    if scan is None:  # same response for "missing" and "not yours"
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return scan


@router.post("/scan", response_model=ScanCreated, status_code=status.HTTP_202_ACCEPTED)
def submit_scan(body: ScanRequest, request: Request, background: BackgroundTasks,
                user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = get_settings()
    limiter.check(f"scan:{user.id}", s.scan_rate_limit_per_minute)
    try:
        n = validate_submission(body.url)
    except URLValidationError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
    stored = redact_url_for_storage(n, s.strip_query_in_storage)
    scan = Scan(user_id=user.id, original_url=stored if s.strip_query_in_storage else body.url.strip(),
                normalized_url=stored, domain=registered_domain(n.hostname) or n.hostname, status="PENDING")
    db.add(scan)
    db.flush()
    audit(db, "scan.submit", request, user.id, "scan", scan.id, {"domain": scan.domain})
    db.commit()
    background.add_task(process_scan, scan.id)
    return ScanCreated(scan_id=scan.id, status=scan.status, normalized_url=scan.normalized_url, domain=scan.domain)


@router.get("/scan/{scan_id}")
def get_scan(scan_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return scan_detail(get_owned_scan(db, scan_id, user, full=True))


@router.delete("/scan/{scan_id}")
def delete_scan(scan_id: int, request: Request, user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    scan = get_owned_scan(db, scan_id, user, full=True)
    if scan.status in ("PENDING", "RUNNING"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Scan is still processing; try again when it finishes")
    db.delete(scan)
    audit(db, "scan.delete", request, user.id, "scan", scan_id)
    db.commit()
    return {"detail": "Scan deleted", "id": scan_id}


def filtered_scans_query(user: User, q: str | None, classification: str | None, status_: str | None,
                         date_from: date | None, date_to: date | None):
    stmt = select(Scan).where(Scan.user_id == user.id)
    if q:
        like = f"%{q.strip()[:200]}%"
        stmt = stmt.where(or_(Scan.normalized_url.like(like), Scan.domain.like(like)))
    if classification:
        cl = classification.upper()
        if cl not in CLASSIFICATIONS:
            raise HTTPException(400, f"classification must be one of {sorted(CLASSIFICATIONS)}")
        stmt = stmt.where(Scan.classification == cl)
    if status_:
        st = status_.upper()
        if st not in STATUSES:
            raise HTTPException(400, f"status must be one of {sorted(STATUSES)}")
        stmt = stmt.where(Scan.status == st)
    if date_from:
        stmt = stmt.where(Scan.created_at >= datetime.combine(date_from, datetime.min.time()))
    if date_to:
        stmt = stmt.where(Scan.created_at < datetime.combine(date_to + timedelta(days=1), datetime.min.time()))
    return stmt


@router.get("/scans")
def list_scans(
    q: str | None = Query(None, max_length=200, description="Search URL or domain"),
    classification: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    date_from: date | None = None,
    date_to: date | None = None,
    sort_by: str = "created_at",
    sort_dir: str = Query("desc", pattern="^(asc|desc)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if sort_by not in SORTABLE:
        raise HTTPException(400, f"sort_by must be one of {sorted(SORTABLE)}")
    stmt = filtered_scans_query(user, q, classification, status_filter, date_from, date_to)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    col = SORTABLE[sort_by]
    order = desc(col) if sort_dir == "desc" else asc(col)
    rows = db.scalars(stmt.order_by(order, desc(Scan.id)).offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [scan_summary(s) for s in rows], "total": total, "page": page, "page_size": page_size,
            "pages": max(1, -(-total // page_size))}
