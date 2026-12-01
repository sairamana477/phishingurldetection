"""Model training, serialization, loading and prediction (controlled dataset)."""
from pathlib import Path

import joblib
import numpy as np
from sqlalchemy import select

from app.database import SessionLocal
from app.detection.features import FEATURE_NAMES, extract_features
from app.ml.registry import registry
from app.ml.training import ALGORITHMS, compute_metrics, shapley_attribution
from app.models import ModelEvaluation, ModelVersion, TrainingRun


def test_compute_metrics():
    m, cm = compute_metrics([0, 0, 1, 1], [0, 1, 1, 0], [0.1, 0.6, 0.9, 0.4])
    assert cm == {"tn": 1, "fp": 1, "fn": 1, "tp": 1, "labels": ["legitimate", "phishing"]}
    assert m["accuracy"] == 0.5 and m["fpr"] == 0.5 and m["fnr"] == 0.5
    assert m["roc_auc"] == 0.75


def test_training_run_produces_four_versioned_models(trained_run):
    db = SessionLocal()
    try:
        run = db.get(TrainingRun, trained_run)
        assert run.status == "COMPLETED"
        assert run.split_info["domain_overlap"] == 0
        versions = db.scalars(select(ModelVersion).where(ModelVersion.training_run_id == run.id)).all()
        assert sorted(v.algorithm for v in versions) == sorted(ALGORITHMS)
        assert sum(v.is_active for v in versions) <= 1
        assert len(db.scalars(select(ModelVersion).where(ModelVersion.is_active.is_(True))).all()) == 1
        for v in versions:
            assert Path(v.file_path).exists()
            bundle = joblib.load(v.file_path)
            assert bundle["feature_names"] == FEATURE_NAMES
            assert v.feature_names == FEATURE_NAMES
        types = {e.evaluation_type for e in db.scalars(
            select(ModelEvaluation).where(ModelEvaluation.training_run_id == run.id))}
        assert {"domain_split_test", "cross_validation", "random_split_test", "unseen_uncertainty",
                "explainability", "auxiliary_char_model"} <= types
        ev = db.scalars(select(ModelEvaluation).where(ModelEvaluation.training_run_id == run.id,
                                                      ModelEvaluation.evaluation_type == "domain_split_test")).first()
        for k in ("accuracy", "precision", "recall", "f1", "roc_auc", "fpr", "fnr"):
            assert k in ev.metrics
        assert set(ev.confusion_matrix) >= {"tn", "fp", "fn", "tp"}
        assert (Path(run.artifact_path) / "aux.joblib").exists()
    finally:
        db.close()


def test_registry_prediction_with_uncertainty_and_explanations(trained_run):
    db = SessionLocal()
    try:
        registry.invalidate()
        f, _ = extract_features("http://paypal.secure-login77-verify.xyz/signin.php?acct=1234")
        p = registry.predict(db, f, "http://paypal.secure-login77-verify.xyz/signin.php?acct=1234")
        assert p["available"] is True
        assert 0.0 <= p["phishing_score"] <= 1.0
        assert p["prediction"] in ("PHISHING", "LEGITIMATE")
        assert "is_uncertain" in p["uncertainty"] and "model_disagreement" in p["uncertainty"]
        assert set(p["member_scores"]) >= set(ALGORITHMS) | {"char_ngram_lr"}
        assert isinstance(p["feature_contributions"], list)
    finally:
        db.close()


def test_shapley_additivity(trained_run):
    db = SessionLocal()
    try:
        mv = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
        est = joblib.load(mv.file_path)["model"]
        aux = joblib.load(Path(mv.file_path).parent / "aux.joblib")
        f, _ = extract_features("http://apple.verify-login3.top/login.php?acct=5")
        x = np.array([[f[n] for n in FEATURE_NAMES]])
        phi = shapley_attribution(est, x, aux["medians"], n_perm=8)
        diff = est.predict_proba(x)[0, 1] - est.predict_proba(aux["medians"].reshape(1, -1))[0, 1]
        assert abs(phi.sum() - diff) < 1e-6
    finally:
        db.close()


def test_missing_model_reports_unavailable():
    db = SessionLocal()
    try:
        active = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
        if active:
            active.is_active = False
            db.commit()
        registry.invalidate()
        f, _ = extract_features("https://example.com/")
        p = registry.predict(db, f, "https://example.com/")
        assert p["available"] is False and "No active model" in p["reason"]
        if active:
            active.is_active = True
            db.commit()
            registry.invalidate()
    finally:
        db.close()
