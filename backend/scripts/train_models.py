"""Command-line training workflow.

Examples (run from the backend/ directory with the venv active):

  # Import a CSV as a dataset and train all four models on it
  python -m scripts.train_models --csv ../datasets/raw/mendeley_c2gw7fy2j4/dataset_B_05_2020.csv \
      --name "Mendeley 2020" --url-column url --label-column status

  # Same, plus an external (e.g. later / different-source) evaluation dataset
  python -m scripts.train_models --csv ../datasets/raw/mendeley_c2gw7fy2j4/dataset_B_05_2020.csv \
      --name "Mendeley 2020" --label-column status \
      --external-csv ../datasets/raw/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv \
      --external-name "PhiUSIIL 2024" --external-url-column URL --external-label-column label \
      --external-phishing-value 0 --external-legitimate-value 1

  # Train on a dataset that was already uploaded through the web UI / API
  python -m scripts.train_models --dataset-id 1
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import uuid
from pathlib import Path

from app.api.datasets import create_dataset_from_file
from app.config import get_settings
from app.database import SessionLocal
from app.ml.training import execute_training_run
from app.models import Dataset, ModelEvaluation, TrainingRun


def import_csv(db, path: str, name: str, url_col, label_col, phish_val, legit_val) -> Dataset:
    src = Path(path)
    if not src.exists():
        sys.exit(f"File not found: {src}")
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    existing = db.query(Dataset).filter(Dataset.file_sha256 == sha, Dataset.status == "VALID",
                                        Dataset.label_column == (label_col or Dataset.label_column)).first()
    if existing:
        print(f"Dataset already imported as #{existing.id} ({existing.name}); reusing it")
        return existing
    dest = get_settings().data_dir / "datasets" / f"{uuid.uuid4().hex}.csv"
    shutil.copyfile(src, dest)
    ds = create_dataset_from_file(db, dest, name=name, original_filename=src.name, description=None,
                                  url_column=url_col, label_column=label_col, phishing_value=phish_val,
                                  legitimate_value=legit_val, user_id=None, sha256=sha)
    db.commit()
    rep = ds.validation_report
    print(f"Imported dataset #{ds.id} '{ds.name}': status={ds.status} rows={ds.row_count} "
          f"valid={ds.valid_row_count} duplicates={ds.duplicate_count} invalid_urls={ds.invalid_url_count} "
          f"labels={ds.label_distribution}")
    for e in rep.get("errors", []):
        print("  ERROR:", e)
    for w in rep.get("warnings", []):
        print("  warning:", w)
    if ds.status != "VALID":
        sys.exit("Dataset is not valid; aborting")
    return ds


def main() -> None:
    ap = argparse.ArgumentParser(description="Train phishing detection models")
    ap.add_argument("--dataset-id", type=int)
    ap.add_argument("--csv")
    ap.add_argument("--name", default="Training dataset")
    ap.add_argument("--url-column")
    ap.add_argument("--label-column")
    ap.add_argument("--phishing-value")
    ap.add_argument("--legitimate-value")
    ap.add_argument("--external-dataset-id", type=int)
    ap.add_argument("--external-csv")
    ap.add_argument("--external-name", default="External evaluation dataset")
    ap.add_argument("--external-url-column")
    ap.add_argument("--external-label-column")
    ap.add_argument("--external-phishing-value")
    ap.add_argument("--external-legitimate-value")
    ap.add_argument("--external-max-rows", type=int, default=20000)
    a = ap.parse_args()

    db = SessionLocal()
    try:
        if a.csv:
            ds = import_csv(db, a.csv, a.name, a.url_column, a.label_column, a.phishing_value, a.legitimate_value)
        elif a.dataset_id:
            ds = db.get(Dataset, a.dataset_id)
            if ds is None or ds.status != "VALID":
                sys.exit("Dataset not found or not VALID")
        else:
            sys.exit("Provide --csv or --dataset-id")
        ext_id = a.external_dataset_id
        if a.external_csv:
            ext_id = import_csv(db, a.external_csv, a.external_name, a.external_url_column,
                                a.external_label_column, a.external_phishing_value,
                                a.external_legitimate_value).id
        busy = db.query(TrainingRun).filter(TrainingRun.status.in_(["PENDING", "RUNNING"])).first()
        if busy:
            sys.exit(f"Training run #{busy.id} is already in progress")
        run = TrainingRun(dataset_id=ds.id, external_dataset_id=ext_id, status="PENDING",
                          config={"external_max_rows": a.external_max_rows, "source": "cli"})
        db.add(run)
        db.commit()
        print(f"Starting training run #{run.id}")
        run = execute_training_run(db, run.id)
        for line in run.log or []:
            print(line)
        print(f"Run #{run.id} finished with status {run.status} in {run.duration_seconds}s")
        if run.status != "COMPLETED":
            print(run.error_message)
            sys.exit(1)
        evs = db.query(ModelEvaluation).filter(ModelEvaluation.training_run_id == run.id,
                                               ModelEvaluation.evaluation_type == "domain_split_test").all()
        print("\nDomain-separated hold-out results:")
        for e in evs:
            m = e.metrics
            print(f"  model_version={e.model_version_id:<4} acc={m['accuracy']:.4f} prec={m['precision']:.4f} "
                  f"rec={m['recall']:.4f} f1={m['f1']:.4f} auc={m['roc_auc']:.4f} fpr={m['fpr']:.4f} "
                  f"fnr={m['fnr']:.4f}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
