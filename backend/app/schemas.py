"""Pydantic request/response schemas and ORM serializers."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.models import Dataset, ModelVersion, Scan, TrainingRun, User


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() + "Z" if dt else None


# ------------------------------------------------------------------ auth
class RegisterRequest(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=72)
    full_name: str | None = Field(default=None, max_length=128)

    @field_validator("password")
    @classmethod
    def strong_password(cls, v: str) -> str:
        if len(v.encode("utf-8")) > 72:
            raise ValueError("Password must be at most 72 bytes")
        if not any(c.isalpha() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one letter and one digit")
        return v


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=255, description="Username or email")
    password: str = Field(min_length=1, max_length=72)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=72)
    new_password: str = Field(min_length=8, max_length=72)

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, v: str) -> str:
        return RegisterRequest.strong_password(v)


class UserOut(BaseModel):
    id: int
    email: str
    username: str
    full_name: str | None
    created_at: str | None
    last_login_at: str | None

    @classmethod
    def of(cls, u: User) -> "UserOut":
        return cls(id=u.id, email=u.email, username=u.username, full_name=u.full_name,
                   created_at=iso(u.created_at), last_login_at=iso(u.last_login_at))


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: str
    user: UserOut


# ------------------------------------------------------------------ scans
class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class ScanCreated(BaseModel):
    scan_id: int
    status: str
    normalized_url: str
    domain: str


def scan_summary(scan: Scan) -> dict:
    return {
        "id": scan.id,
        "original_url": scan.original_url,
        "normalized_url": scan.normalized_url,
        "domain": scan.domain,
        "status": scan.status,
        "classification": scan.classification,
        "risk_score": scan.risk_score,
        "created_at": iso(scan.created_at),
        "completed_at": iso(scan.completed_at),
        "duration_ms": scan.duration_ms,
        "error_message": scan.error_message,
    }


def scan_detail(scan: Scan) -> dict:
    d = scan_summary(scan)
    d["started_at"] = iso(scan.started_at)
    r = scan.result
    d["result"] = None if r is None else {
        "classification": r.classification,
        "risk_score": r.risk_score,
        "ml_available": r.ml_available,
        "ml_prediction": r.ml_prediction,
        "ml_probability": r.ml_probability,
        "ml_confidence": r.ml_confidence,
        "ml_details": r.ml_details,
        "uncertainty": r.uncertainty,
        "explanation": r.explanation,
        "warnings": r.warnings,
        "decision": r.decision,
    }
    d["model_version"] = None if scan.model_version is None else {
        "id": scan.model_version.id, "version": scan.model_version.version,
        "algorithm": scan.model_version.algorithm,
    }
    f = scan.features
    d["features"] = None if f is None else {"schema_version": f.schema_version, "values": f.features,
                                            "indicators": f.indicators}
    da = scan.domain_analysis
    d["domain_analysis"] = None if da is None else {
        "hostname": da.hostname, "registered_domain": da.registered_domain, "tld": da.tld,
        "domain_age_days": da.domain_age_days,
        "dns_status": da.dns_status, "dns": da.dns,
        "rdap_status": da.rdap_status, "rdap": da.rdap,
        "tls_status": da.tls_status, "tls": da.tls,
        "http_status": da.http_status, "http": da.http,
    }
    d["threat_intel"] = [{"source": t.source, "status": t.status, "matched": t.matched,
                          "details": t.details, "checked_at": iso(t.checked_at)} for t in scan.threat_intel]
    order = ["lexical", "dns", "domain", "tls", "http", "threat_intel", "ml"]
    layers = sorted(scan.layers, key=lambda l: order.index(l.layer) if l.layer in order else 99)
    d["layers"] = [{"layer": l.layer, "status": l.status, "verdict": l.verdict, "score": l.score,
                    "weight": l.weight, "summary": l.summary, "details": l.details,
                    "duration_ms": l.duration_ms} for l in layers]
    return d


# ------------------------------------------------------------------ datasets / models
def dataset_out(ds: Dataset) -> dict:
    return {
        "id": ds.id, "name": ds.name, "description": ds.description,
        "original_filename": ds.original_filename, "uploaded_at": iso(ds.uploaded_at),
        "url_column": ds.url_column, "label_column": ds.label_column, "status": ds.status,
        "row_count": ds.row_count, "valid_row_count": ds.valid_row_count,
        "duplicate_count": ds.duplicate_count, "invalid_url_count": ds.invalid_url_count,
        "invalid_label_count": ds.invalid_label_count, "missing_count": ds.missing_count,
        "label_distribution": ds.label_distribution, "file_sha256": ds.file_sha256,
    }


def model_version_out(mv: ModelVersion) -> dict:
    return {
        "id": mv.id, "version": mv.version, "algorithm": mv.algorithm,
        "training_run_id": mv.training_run_id, "dataset_id": mv.dataset_id,
        "is_active": mv.is_active, "feature_schema_version": mv.feature_schema_version,
        "n_features": len(mv.feature_names or []), "hyperparameters": mv.hyperparameters,
        "train_rows": mv.train_rows, "test_rows": mv.test_rows,
        "training_seconds": mv.training_seconds, "created_at": iso(mv.created_at),
        "global_importance": (mv.global_importance or [])[:15],
    }


def training_run_out(run: TrainingRun) -> dict:
    return {
        "id": run.id, "dataset_id": run.dataset_id, "external_dataset_id": run.external_dataset_id,
        "status": run.status, "created_at": iso(run.created_at), "started_at": iso(run.started_at),
        "completed_at": iso(run.completed_at), "duration_seconds": run.duration_seconds,
        "error_message": run.error_message, "config": run.config, "split_info": run.split_info,
        "log": run.log or [],
    }


class TrainRequest(BaseModel):
    dataset_id: int
    external_dataset_id: int | None = None
    external_max_rows: int = Field(default=20000, ge=100, le=250000)
