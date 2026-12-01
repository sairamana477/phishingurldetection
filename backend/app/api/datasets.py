import hashlib
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.security import audit, get_current_user
from app.database import get_db
from app.ml.dataset_validation import validate_dataset
from app.ml.training import clean_path_for
from app.models import Dataset, TrainingRun, User
from app.schemas import dataset_out, training_run_out

router = APIRouter(prefix="/api/datasets", tags=["Datasets"])


def _save_upload(file: UploadFile, dest: Path, max_bytes: int) -> str:
    sha = hashlib.sha256()
    size = 0
    with dest.open("wb") as out:
        while chunk := file.file.read(1024 * 1024):
            size += len(chunk)
            if size > max_bytes:
                out.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                                    f"File exceeds {max_bytes // (1024 * 1024)} MB limit")
            sha.update(chunk)
            out.write(chunk)
    if size == 0:
        dest.unlink(missing_ok=True)
        raise HTTPException(400, "Uploaded file is empty")
    return sha.hexdigest()


def create_dataset_from_file(db: Session, src_path: Path, *, name: str, original_filename: str,
                             description: str | None, url_column: str | None, label_column: str | None,
                             phishing_value: str | None, legitimate_value: str | None,
                             user_id: int | None, sha256: str) -> Dataset:
    res = validate_dataset(src_path, url_column, label_column, phishing_value, legitimate_value)
    ds = Dataset(
        name=name, description=description, original_filename=original_filename,
        stored_path=str(src_path), uploaded_by=user_id,
        url_column=res.url_column or (url_column or ""), label_column=res.label_column or (label_column or ""),
        status=res.status, row_count=res.row_count, valid_row_count=res.valid_row_count,
        duplicate_count=res.duplicate_count, invalid_url_count=res.invalid_url_count,
        invalid_label_count=res.invalid_label_count, missing_count=res.missing_count,
        label_distribution=res.label_distribution, validation_report=res.report(), file_sha256=sha256,
    )
    db.add(ds)
    db.flush()
    if res.clean is not None and res.status == "VALID":
        res.clean.to_csv(clean_path_for(ds), index=False)
    return ds


@router.post("/upload", status_code=status.HTTP_201_CREATED)
def upload_dataset(
    request: Request,
    file: UploadFile = File(..., description="CSV file with URL and label columns"),
    name: str = Form(..., min_length=1, max_length=128),
    description: str | None = Form(None, max_length=2000),
    url_column: str | None = Form(None, max_length=128),
    label_column: str | None = Form(None, max_length=128),
    phishing_value: str | None = Form(None, max_length=64,
                                      description="Label value meaning phishing (required for numeric labels)"),
    legitimate_value: str | None = Form(None, max_length=64),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    s = get_settings()
    fname = Path(file.filename or "dataset.csv").name
    if not fname.lower().endswith(".csv"):
        raise HTTPException(400, "Only .csv files are accepted")
    dest = s.data_dir / "datasets" / f"{uuid.uuid4().hex}.csv"
    sha = _save_upload(file, dest, s.max_dataset_upload_mb * 1024 * 1024)
    ds = create_dataset_from_file(db, dest, name=name.strip(), original_filename=fname, description=description,
                                  url_column=url_column or None, label_column=label_column or None,
                                  phishing_value=phishing_value or None, legitimate_value=legitimate_value or None,
                                  user_id=user.id, sha256=sha)
    audit(db, "dataset.upload", request, user.id, "dataset", ds.id, {"status": ds.status, "rows": ds.row_count})
    db.commit()
    return dataset_out(ds) | {"validation_report": ds.validation_report}


@router.get("")
def list_datasets(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Dataset).order_by(desc(Dataset.id))).all()
    return {"items": [dataset_out(d) for d in rows]}


@router.get("/{dataset_id}")
def get_dataset(dataset_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ds = db.get(Dataset, dataset_id)
    if ds is None:
        raise HTTPException(404, "Dataset not found")
    runs = db.scalars(select(TrainingRun).where(or_(TrainingRun.dataset_id == ds.id,
                                                     TrainingRun.external_dataset_id == ds.id))
                      .order_by(desc(TrainingRun.id))).all()
    return dataset_out(ds) | {"validation_report": ds.validation_report,
                              "training_runs": [training_run_out(r) | {"log": None} for r in runs]}
