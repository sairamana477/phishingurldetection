"""Loads the active model (plus sibling models from the same training run and
auxiliary artefacts) and produces predictions with uncertainty information.

If no trained model is available, ``predict`` returns ``available=False`` -
the system never fabricates a prediction.
"""
from __future__ import annotations

import threading
from pathlib import Path

import joblib
import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.detection.features import (
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    char_model_input,
    feature_vector,
)
from app.models import ModelVersion
from app.ml.training import ALGORITHM_LABELS, shapley_attribution


class LoadedModels:
    def __init__(self, active: ModelVersion, estimators: dict, aux: dict | None):
        self.active_id = active.id
        self.active_version = active.version
        self.active_algorithm = active.algorithm
        self.estimators = estimators  # algorithm -> estimator (incl. active)
        self.aux = aux


class ModelRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded: LoadedModels | None = None
        self.last_error: str | None = None

    def invalidate(self) -> None:
        with self._lock:
            self._loaded = None

    def _load(self, db: Session) -> LoadedModels | None:
        active = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
        if active is None:
            self.last_error = "No active model. Upload a dataset and train models first."
            return None
        if self._loaded is not None and self._loaded.active_id == active.id:
            return self._loaded
        if active.feature_schema_version != FEATURE_SCHEMA_VERSION:
            self.last_error = (f"Active model uses feature schema v{active.feature_schema_version} but the "
                               f"scanner uses v{FEATURE_SCHEMA_VERSION}; retrain the models.")
            return None
        path = Path(active.file_path)
        if not path.exists():
            self.last_error = f"Model file missing: {path}"
            return None
        bundle = joblib.load(path)
        if list(bundle["feature_names"]) != FEATURE_NAMES:
            self.last_error = "Model feature list does not match current feature extractor; retrain."
            return None
        estimators = {active.algorithm: bundle["model"]}
        aux = None
        if active.training_run_id is not None:
            siblings = db.scalars(select(ModelVersion).where(
                ModelVersion.training_run_id == active.training_run_id,
                ModelVersion.id != active.id)).all()
            for sib in siblings:
                p = Path(sib.file_path)
                if p.exists():
                    estimators[sib.algorithm] = joblib.load(p)["model"]
            aux_path = path.parent / "aux.joblib"
            if aux_path.exists():
                aux = joblib.load(aux_path)
        self._loaded = LoadedModels(active, estimators, aux)
        self.last_error = None
        return self._loaded

    def status(self, db: Session) -> dict:
        with self._lock:
            try:
                lm = self._load(db)
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"Failed to load model: {exc}"
                lm = None
        if lm is None:
            return {"available": False, "reason": self.last_error}
        return {"available": True, "version": lm.active_version, "algorithm": lm.active_algorithm,
                "model_version_id": lm.active_id, "ensemble_members": sorted(lm.estimators),
                "uncertainty_artifacts": lm.aux is not None}

    def predict(self, db: Session, features: dict, url: str) -> dict:
        with self._lock:
            try:
                lm = self._load(db)
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"Failed to load model: {exc}"
                lm = None
        if lm is None:
            return {"available": False, "reason": self.last_error}

        s = get_settings()
        x = np.array([feature_vector(features)], dtype=float)
        active_est = lm.estimators[lm.active_algorithm]
        p = float(active_est.predict_proba(x)[0, 1])
        member_probs = {alg: float(est.predict_proba(x)[0, 1]) for alg, est in lm.estimators.items()}

        out: dict = {
            "available": True,
            "model_version_id": lm.active_id,
            "model_version": lm.active_version,
            "algorithm": lm.active_algorithm,
            "algorithm_label": ALGORITHM_LABELS.get(lm.active_algorithm, lm.active_algorithm),
            "phishing_score": round(p, 6),
            "prediction": "PHISHING" if p >= 0.5 else "LEGITIMATE",
            "confidence": round(max(p, 1 - p), 6),
            "member_scores": {k: round(v, 6) for k, v in member_probs.items()},
        }

        aux = lm.aux
        uncertainty: dict = {"probability_band": s.ml_legitimate_threshold < p < s.ml_phishing_threshold}
        entropy = -sum(q * np.log2(q) for q in (p, 1 - p) if q > 0)
        uncertainty["predictive_entropy"] = round(float(entropy), 6)
        if aux is not None:
            p_char = float(aux["char_model"].predict_proba([char_model_input(url)])[0, 1])
            member_probs["char_ngram_lr"] = p_char
            out["member_scores"]["char_ngram_lr"] = round(p_char, 6)
            iso_score = float(aux["iso"].decision_function(aux["scaler"].transform(x))[0])
            oor = [FEATURE_NAMES[i] for i in np.where((x[0] < aux["q_low"]) | (x[0] > aux["q_high"]))[0]]
            uncertainty.update(
                isolation_forest_score=round(iso_score, 6),
                ood_threshold=round(float(aux["ood_threshold"]), 6),
                out_of_range_features=oor,
                is_out_of_distribution=bool(iso_score < aux["ood_threshold"]
                                            or len(oor) >= s.ood_out_of_range_features),
            )
            medians = aux["medians"]
            attr = shapley_attribution(active_est, x, medians, n_perm=24, seed=0)[0]
            order = np.argsort(np.abs(attr))[::-1]
            contributions = []
            for i in order[:10]:
                if abs(attr[i]) < 1e-4:
                    continue
                contributions.append({
                    "feature": FEATURE_NAMES[i],
                    "description": FEATURE_DESCRIPTIONS[FEATURE_NAMES[i]],
                    "value": float(x[0, i]),
                    "typical_value": float(medians[i]),
                    "contribution": round(float(attr[i]), 6),
                    "direction": "towards_phishing" if attr[i] > 0 else "towards_legitimate",
                })
            out["feature_contributions"] = contributions
            out["attribution_method"] = ("Sampled Shapley values of the active model's phishing score "
                                         "relative to a baseline URL with training-median feature values")
            out["baseline_score"] = round(float(active_est.predict_proba(medians.reshape(1, -1))[0, 1]), 6)
        else:
            uncertainty.update(is_out_of_distribution=None,
                               note="Auxiliary uncertainty artefacts not available for this model")
            out["feature_contributions"] = []

        vals = list(member_probs.values())
        spread = float(np.std(vals)) if len(vals) > 1 else 0.0
        votes_phish = sum(v >= 0.5 for v in vals)
        uncertainty.update(
            model_disagreement=round(float(spread), 6),
            disagreement_threshold=s.uncertainty_disagreement_threshold,
            models_disagree=bool(spread >= s.uncertainty_disagreement_threshold),
            ensemble_votes={"phishing": int(votes_phish), "legitimate": int(len(vals) - votes_phish)},
        )
        uncertainty["is_uncertain"] = bool(
            uncertainty["probability_band"] or uncertainty["models_disagree"]
            or uncertainty.get("is_out_of_distribution")
        )
        out["uncertainty"] = uncertainty
        return out


registry = ModelRegistry()
