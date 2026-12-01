from collections import Counter, defaultdict
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database import get_db
from app.ml.registry import registry
from app.ml.training import ALGORITHM_LABELS, ALGORITHMS
from app.models import (
    Dataset,
    DetectionLayerResult,
    ModelEvaluation,
    ModelVersion,
    Scan,
    ScanResult,
    TrainingRun,
    User,
    utcnow,
)
from app.schemas import dataset_out, model_version_out, scan_summary, training_run_out

router = APIRouter(prefix="/api/analytics", tags=["Analytics"])
CLASSES = ["PHISHING", "LEGITIMATE", "SUSPICIOUS", "UNKNOWN"]


@router.get("/overview")
def overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    by_class = dict(db.execute(select(Scan.classification, func.count()).where(
        Scan.user_id == user.id, Scan.status == "COMPLETED").group_by(Scan.classification)).all())
    by_status = dict(db.execute(select(Scan.status, func.count()).where(
        Scan.user_id == user.id).group_by(Scan.status)).all())
    avg_ms = db.scalar(select(func.avg(Scan.duration_ms)).where(Scan.user_id == user.id,
                                                                  Scan.status == "COMPLETED"))
    recent = db.scalars(select(Scan).where(Scan.user_id == user.id)
                        .order_by(desc(Scan.created_at), desc(Scan.id)).limit(8)).all()
    return {
        "total_scans": int(sum(by_status.values())),
        "completed_scans": int(by_status.get("COMPLETED", 0)),
        "failed_scans": int(by_status.get("FAILED", 0)),
        "in_progress_scans": int(by_status.get("PENDING", 0) + by_status.get("RUNNING", 0)),
        "classification_counts": {c: int(by_class.get(c, 0)) for c in CLASSES},
        "average_duration_ms": round(float(avg_ms), 1) if avg_ms is not None else None,
        "recent_scans": [scan_summary(s) for s in recent],
        "model": registry.status(db),
    }


@router.get("/severity")
def severity(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.execute(select(Scan.classification, Scan.risk_score).where(
        Scan.user_id == user.id, Scan.status == "COMPLETED")).all()
    dist = Counter(r[0] for r in rows)
    buckets = [{"range": f"{i / 10:.1f}-{(i + 1) / 10:.1f}", "count": 0} for i in range(10)]
    for _, risk in rows:
        if risk is not None:
            buckets[min(int(risk * 10), 9)]["count"] += 1
    return {
        "distribution": [{"classification": c, "count": int(dist.get(c, 0))} for c in CLASSES],
        "risk_histogram": buckets,
        "total": len(rows),
    }


@router.get("/detection-trends")
def detection_trends(days: int = Query(30, ge=1, le=365), user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    start = (utcnow() - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    rows = db.execute(select(Scan.created_at, Scan.classification).where(
        Scan.user_id == user.id, Scan.status == "COMPLETED", Scan.created_at >= start)).all()
    series: dict[str, dict] = defaultdict(lambda: {c: 0 for c in CLASSES})
    for created, cls in rows:
        series[created.date().isoformat()][cls] += 1
    out = []
    for i in range(days):
        d = (start + timedelta(days=i)).date().isoformat()
        out.append({"date": d, **series.get(d, {c: 0 for c in CLASSES})})
    return {"days": days, "series": out}


def _latest_completed_run(db: Session, run_id: int | None = None) -> TrainingRun | None:
    if run_id is not None:
        run = db.get(TrainingRun, run_id)
        if run is None:
            raise HTTPException(404, "Training run not found")
        return run
    active = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
    if active and active.training_run_id:
        return db.get(TrainingRun, active.training_run_id)
    return db.scalar(select(TrainingRun).where(TrainingRun.status == "COMPLETED")
                     .order_by(desc(TrainingRun.id)).limit(1))


def _evals(db: Session, run_id: int) -> list[ModelEvaluation]:
    return db.scalars(select(ModelEvaluation).where(ModelEvaluation.training_run_id == run_id)).all()


@router.get("/model-performance")
def model_performance(run_id: int | None = None, user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    run = _latest_completed_run(db, run_id)
    if run is None:
        return {"available": False, "reason": "No completed training run. Train models first.", "models": []}
    versions = {mv.id: mv for mv in db.scalars(select(ModelVersion).where(ModelVersion.training_run_id == run.id))}
    models = []
    for ev in _evals(db, run.id):
        if ev.evaluation_type == "domain_split_test" and ev.model_version_id in versions:
            mv = versions[ev.model_version_id]
            models.append({"model_version_id": mv.id, "algorithm": mv.algorithm,
                           "label": ALGORITHM_LABELS[mv.algorithm], "is_active": mv.is_active,
                           "n_samples": ev.n_samples, **ev.metrics, "confusion_matrix": ev.confusion_matrix})
    models.sort(key=lambda m: ALGORITHMS.index(m["algorithm"]))
    return {"available": True, "training_run_id": run.id, "evaluation": "domain_split_test", "models": models}


@router.get("/research-evaluation")
def research_evaluation(run_id: int | None = None, user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    run = _latest_completed_run(db, run_id)
    runtime = _runtime_multilayer_stats(db, user.id)
    multilayer = db.scalars(select(ModelEvaluation).where(ModelEvaluation.evaluation_type == "multilayer")
                            .order_by(desc(ModelEvaluation.id)).limit(5)).all()
    ml_eval = [{"id": e.id, "n_samples": e.n_samples, "metrics": e.metrics, "notes": e.notes,
                "created_at": e.created_at.isoformat() + "Z"} for e in multilayer]
    if run is None:
        return {"available": False, "reason": "No completed training run. Train models first.",
                "runtime_multilayer": runtime, "multilayer_experiments": ml_eval}
    versions = {mv.id: mv for mv in db.scalars(select(ModelVersion).where(ModelVersion.training_run_id == run.id))}
    comparison: dict[str, dict] = {}
    extra: dict[str, list] = defaultdict(list)
    for ev in _evals(db, run.id):
        mv = versions.get(ev.model_version_id)
        if ev.evaluation_type in ("domain_split_test", "random_split_test", "cross_validation", "external_test") and mv:
            entry = comparison.setdefault(mv.algorithm, {"algorithm": mv.algorithm,
                                                         "label": ALGORITHM_LABELS[mv.algorithm],
                                                         "model_version_id": mv.id, "is_active": mv.is_active,
                                                         "version": mv.version})
            entry[ev.evaluation_type] = {"metrics": ev.metrics, "confusion_matrix": ev.confusion_matrix,
                                         "n_samples": ev.n_samples, "notes": ev.notes}
        else:
            extra[ev.evaluation_type].append({"metrics": ev.metrics, "confusion_matrix": ev.confusion_matrix,
                                              "n_samples": ev.n_samples, "notes": ev.notes,
                                              "model_version_id": ev.model_version_id})
    ds = db.get(Dataset, run.dataset_id) if run.dataset_id else None
    ext = db.get(Dataset, run.external_dataset_id) if run.external_dataset_id else None
    return {
        "available": True,
        "training_run": training_run_out(run) | {"log": None},
        "dataset": dataset_out(ds) if ds else None,
        "external_dataset": dataset_out(ext) if ext else None,
        "model_comparison": sorted(comparison.values(), key=lambda m: ALGORITHMS.index(m["algorithm"])),
        "auxiliary_char_model": (extra.get("auxiliary_char_model") or [None])[0],
        "unseen_uncertainty": (extra.get("unseen_uncertainty") or [None])[0],
        "external_uncertainty": (extra.get("external_uncertainty") or [None])[0],
        "explainability": (extra.get("explainability") or [None])[0],
        "multilayer_experiments": ml_eval,
        "runtime_multilayer": runtime,
        "active_model": next((model_version_out(v) for v in versions.values() if v.is_active), None),
    }


def _runtime_multilayer_stats(db: Session, user_id: int) -> dict:
    """Aggregate statistics over the current user's completed scans:
    layer availability and how often non-ML layers changed the ML-only verdict."""
    layer_rows = db.execute(select(DetectionLayerResult.layer, DetectionLayerResult.status,
                                   DetectionLayerResult.verdict, func.count())
                            .join(Scan, Scan.id == DetectionLayerResult.scan_id)
                            .where(Scan.status == "COMPLETED", Scan.user_id == user_id)
                            .group_by(DetectionLayerResult.layer, DetectionLayerResult.status,
                                      DetectionLayerResult.verdict)).all()
    layers: dict[str, dict] = defaultdict(lambda: {"status": Counter(), "verdict": Counter()})
    for layer, st, verdict, n in layer_rows:
        layers[layer]["status"][st] += n
        layers[layer]["verdict"][verdict] += n
    res = db.execute(select(ScanResult.classification, ScanResult.ml_available, ScanResult.ml_probability,
                            ScanResult.uncertainty)
                     .join(Scan, Scan.id == ScanResult.scan_id).where(Scan.user_id == user_id)).all()
    changed = 0
    with_ml = 0
    transitions: Counter = Counter()
    uncertain = 0
    ood = 0
    for cls, avail, p, unc in res:
        if not avail or p is None:
            continue
        with_ml += 1
        ml_only = "PHISHING" if p >= 0.5 else "LEGITIMATE"
        transitions[f"{ml_only}->{cls}"] += 1
        if cls != ml_only:
            changed += 1
        if unc and unc.get("is_uncertain"):
            uncertain += 1
        if unc and unc.get("is_out_of_distribution"):
            ood += 1
    return {
        "completed_scans": len(res),
        "scans_with_ml": with_ml,
        "final_differs_from_ml_only": changed,
        "ml_to_final_transitions": dict(transitions),
        "ml_uncertain_scans": uncertain,
        "ml_out_of_distribution_scans": ood,
        "layers": {k: {"status": dict(v["status"]), "verdict": dict(v["verdict"])} for k, v in layers.items()},
        "note": "Runtime statistics describe scans performed in this installation; they have no "
                "ground-truth labels and are not accuracy measurements.",
    }
