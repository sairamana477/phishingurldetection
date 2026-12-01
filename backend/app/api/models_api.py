from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import audit, get_current_user
from app.database import SessionLocal, get_db
from app.ml.registry import registry
from app.ml.training import execute_training_run
from app.models import Dataset, ModelEvaluation, ModelVersion, TrainingRun, User
from app.schemas import TrainRequest, model_version_out, training_run_out

router = APIRouter(prefix="/api/models", tags=["Models"])


def _run_training_task(run_id: int) -> None:
    db = SessionLocal()
    try:
        execute_training_run(db, run_id)
    finally:
        db.close()
        registry.invalidate()


@router.post("/train", status_code=status.HTTP_202_ACCEPTED)
def train(body: TrainRequest, request: Request, background: BackgroundTasks,
          user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ds = db.get(Dataset, body.dataset_id)
    if ds is None:
        raise HTTPException(404, "Dataset not found")
    if ds.status != "VALID":
        raise HTTPException(400, "Dataset failed validation and cannot be used for training")
    if body.external_dataset_id is not None:
        ext = db.get(Dataset, body.external_dataset_id)
        if ext is None or ext.status != "VALID":
            raise HTTPException(400, "External evaluation dataset missing or not VALID")
        if ext.id == ds.id:
            raise HTTPException(400, "External dataset must differ from the training dataset")
    busy = db.scalar(select(TrainingRun.id).where(TrainingRun.status.in_(["PENDING", "RUNNING"])))
    if busy:
        raise HTTPException(409, f"Training run #{busy} is already in progress")
    run = TrainingRun(dataset_id=ds.id, external_dataset_id=body.external_dataset_id, status="PENDING",
                      started_by=user.id, config={"external_max_rows": body.external_max_rows})
    db.add(run)
    db.flush()
    audit(db, "model.train", request, user.id, "training_run", run.id, {"dataset_id": ds.id})
    db.commit()
    background.add_task(_run_training_task, run.id)
    return training_run_out(run)


@router.get("")
def list_models(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    versions = db.scalars(select(ModelVersion).order_by(desc(ModelVersion.id))).all()
    runs = db.scalars(select(TrainingRun).order_by(desc(TrainingRun.id)).limit(20)).all()
    test_metrics = {e.model_version_id: e.metrics for e in db.scalars(
        select(ModelEvaluation).where(ModelEvaluation.evaluation_type == "domain_split_test"))}
    return {
        "active": registry.status(db),
        "versions": [model_version_out(v) | {"test_metrics": test_metrics.get(v.id)} for v in versions],
        "training_runs": [training_run_out(r) | {"log": None} for r in runs],
    }


@router.get("/evaluation")
def evaluation(run_id: int | None = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if run_id is None:
        active = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
        run_id = active.training_run_id if active else db.scalar(
            select(TrainingRun.id).where(TrainingRun.status == "COMPLETED").order_by(desc(TrainingRun.id)).limit(1))
    if run_id is None:
        return {"available": False, "reason": "No trained models yet", "evaluations": []}
    evals = db.scalars(select(ModelEvaluation).where(ModelEvaluation.training_run_id == run_id)).all()
    versions = {v.id: v for v in db.scalars(select(ModelVersion).where(ModelVersion.training_run_id == run_id))}
    return {
        "available": True, "training_run_id": run_id,
        "evaluations": [{"id": e.id, "evaluation_type": e.evaluation_type, "n_samples": e.n_samples,
                         "model_version_id": e.model_version_id,
                         "algorithm": versions[e.model_version_id].algorithm if e.model_version_id in versions else None,
                         "metrics": e.metrics, "confusion_matrix": e.confusion_matrix, "notes": e.notes}
                        for e in evals],
    }


@router.get("/training-runs/{run_id}")
def get_training_run(run_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    run = db.get(TrainingRun, run_id)
    if run is None:
        raise HTTPException(404, "Training run not found")
    return training_run_out(run)


@router.post("/{model_id}/activate")
def activate(model_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    mv = db.get(ModelVersion, model_id)
    if mv is None:
        raise HTTPException(404, "Model version not found")
    db.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).update({"is_active": False})
    mv.is_active = True
    audit(db, "model.activate", request, user.id, "model_version", mv.id)
    db.commit()
    registry.invalidate()
    return {"detail": f"Model {mv.version} activated", "active": registry.status(db)}
