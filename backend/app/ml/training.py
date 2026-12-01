"""Model training, evaluation and serialization.

Experimental protocol (see README "Research methodology"):
1. Validated, de-duplicated dataset (dataset_validation.py).
2. Lexical features via app.detection.features (same code as live scans).
3. Domain-separated hold-out split: StratifiedGroupKFold grouped by
   registered domain, so no registrable domain appears in both train and
   test (prevents leakage from near-duplicate URLs of the same site).
4. Cross-validation on the training portion (also domain-grouped) – used
   for *model selection* so the test set is not used to pick the model.
5. Hold-out metrics: accuracy, precision, recall, F1, ROC-AUC, confusion
   matrix, FPR, FNR (positive class = phishing).
6. A conventional random URL-level split is evaluated as a comparison to
   quantify how optimistic leakage-prone evaluation is.
7. Unseen-URL experiment: uncertainty / disagreement / OOD abstention
   evaluated on the domain-separated test set and (optionally) on an
   external dataset restricted to domains never seen in training.
8. Explainability: native + permutation importance and a deletion-based
   fidelity test of per-URL attributions.
"""
from __future__ import annotations

import json
import warnings
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_validate, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC, LinearSVC
from sklearn.tree import DecisionTreeClassifier
from sqlalchemy.orm import Session

from app.config import get_settings
from app.detection.features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    char_model_input,
    extract_features,
    feature_vector,
    registered_domain,
)
from app.models import Dataset, ModelEvaluation, ModelVersion, TrainingRun, utcnow

# scipy>=1.15 emits a harmless deprecation warning from sklearn's lbfgs call
warnings.filterwarnings("ignore", message="Unknown solver options: iprint")

ALGORITHMS = ["random_forest", "decision_tree", "logistic_regression", "svm"]
ALGORITHM_LABELS = {
    "random_forest": "Random Forest",
    "decision_tree": "Decision Tree",
    "logistic_regression": "Logistic Regression",
    "svm": "Support Vector Machine",
    "char_ngram_lr": "Char n-gram Logistic Regression (auxiliary)",
}


# --------------------------------------------------------------------------- helpers
def clean_path_for(dataset: Dataset) -> Path:
    p = Path(dataset.stored_path)
    return p.with_name(p.stem + ".clean.csv")


def compute_metrics(y_true, y_pred, y_prob=None) -> tuple[dict, dict]:
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "fpr": float(fp / (fp + tn)) if (fp + tn) else None,
        "fnr": float(fn / (fn + tp)) if (fn + tp) else None,
        "roc_auc": None,
    }
    if y_prob is not None and len(set(y_true.tolist())) == 2:
        metrics["roc_auc"] = float(roc_auc_score(y_true, y_prob))
    cm = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
          "labels": ["legitimate", "phishing"]}
    return metrics, cm


def build_estimator(algorithm: str, n_train: int):
    s = get_settings()
    rs = s.random_state
    if algorithm == "random_forest":
        est = RandomForestClassifier(n_estimators=200, min_samples_leaf=1, n_jobs=2,
                                     class_weight="balanced", random_state=rs)
        params = {"n_estimators": 200, "min_samples_leaf": 1, "class_weight": "balanced"}
    elif algorithm == "decision_tree":
        est = DecisionTreeClassifier(max_depth=14, min_samples_leaf=4, class_weight="balanced",
                                     random_state=rs)
        params = {"max_depth": 14, "min_samples_leaf": 4, "class_weight": "balanced"}
    elif algorithm == "logistic_regression":
        est = Pipeline([("scaler", StandardScaler()),
                        ("clf", LogisticRegression(max_iter=3000, C=1.0, class_weight="balanced"))])
        params = {"C": 1.0, "scaler": "standard", "class_weight": "balanced"}
    elif algorithm == "svm":
        if n_train <= s.svm_rbf_max_rows:
            est = Pipeline([("scaler", StandardScaler()),
                            ("clf", SVC(kernel="rbf", C=2.0, gamma="scale", probability=True,
                                        class_weight="balanced", random_state=rs))])
            params = {"kernel": "rbf", "C": 2.0, "gamma": "scale", "probability": "platt"}
        else:
            est = Pipeline([("scaler", StandardScaler()),
                            ("clf", CalibratedClassifierCV(
                                LinearSVC(C=0.5, class_weight="balanced", dual="auto",
                                          random_state=rs, max_iter=5000), cv=3))])
            params = {"kernel": "linear", "C": 0.5, "probability": "calibrated (sigmoid, cv=3)",
                      "note": f"Linear SVM used because n_train > {s.svm_rbf_max_rows}"}
    else:
        raise ValueError(f"Unknown algorithm {algorithm}")
    return est, params


def build_char_model():
    return Pipeline([
        ("hash", HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2 ** 18,
                                   alternate_sign=False, lowercase=True, norm=None)),
        ("tfidf", TfidfTransformer(sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=2000, C=4.0, solver="liblinear", class_weight="balanced")),
    ])


def native_importance(est, algorithm: str) -> list[dict] | None:
    model = est.named_steps["clf"] if isinstance(est, Pipeline) else est
    vals = None
    if hasattr(model, "feature_importances_"):
        vals = model.feature_importances_
    elif hasattr(model, "coef_"):
        vals = np.abs(model.coef_[0])
    if vals is None:
        return None
    total = float(np.sum(vals)) or 1.0
    order = np.argsort(vals)[::-1]
    return [{"feature": FEATURE_NAMES[i], "importance": round(float(vals[i]) / total, 6)} for i in order]


def shapley_attribution(est, X: np.ndarray, baseline: np.ndarray, n_perm: int = 24,
                        seed: int = 0) -> np.ndarray:
    """Sampled Shapley values (Strumbelj & Kononenko, 2014) of the model's
    phishing score relative to a single baseline (training medians).

    For each sampled feature ordering, features are switched from the baseline
    value to the URL's value one at a time and the change in score is credited
    to that feature. Antithetic (reversed) orderings reduce variance. The
    attributions of a URL sum to p(x) - p(baseline). Positive => towards
    phishing.
    """
    n, d = X.shape
    rng = np.random.default_rng(seed)
    half = max(1, n_perm // 2)
    phi = np.zeros((n, d))
    for r in range(n):
        perms = []
        for _ in range(half):
            p = rng.permutation(d)
            perms.extend([p, p[::-1]])
        rows = np.empty((len(perms), d + 1, d))
        for k, perm in enumerate(perms):
            z = baseline.astype(float).copy()
            rows[k, 0] = z
            for step, j in enumerate(perm, start=1):
                z[j] = X[r, j]
                rows[k, step] = z
        P = est.predict_proba(rows.reshape(-1, d))[:, 1].reshape(len(perms), d + 1)
        diffs = np.diff(P, axis=1)
        for k, perm in enumerate(perms):
            phi[r, perm] += diffs[k]
        phi[r] /= len(perms)
    return phi


def uncertainty_flags(p_active: np.ndarray, p_all: np.ndarray, iso_scores: np.ndarray,
                      n_out_of_range: np.ndarray, ood_threshold: float) -> dict[str, np.ndarray]:
    s = get_settings()
    spread = p_all.std(axis=1)  # disagreement = std-dev of member scores
    band = (p_active > s.ml_legitimate_threshold) & (p_active < s.ml_phishing_threshold)
    disagree = spread >= s.uncertainty_disagreement_threshold
    ood = (iso_scores < ood_threshold) | (n_out_of_range >= s.ood_out_of_range_features)
    return {"band": band, "disagree": disagree, "ood": ood, "uncertain": band | disagree | ood,
            "spread": spread}


def evaluate_uncertainty(y: np.ndarray, p_active: np.ndarray, flags: dict) -> dict:
    out = _evaluate_uncertainty(y, p_active, flags)
    # Risk-coverage sweep over the disagreement threshold (reporting only; the
    # configured threshold is not tuned on this data).
    pred = (p_active >= 0.5).astype(int)
    errors = pred != y
    sweep = []
    for t in (0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 1.01):
        unc = flags["band"] | flags["ood"] | (flags["spread"] >= t)
        dec = ~unc
        sweep.append({
            "disagreement_threshold": t if t <= 1 else None,
            "coverage": float(dec.mean()),
            "selective_accuracy": float((~errors[dec]).mean()) if dec.any() else None,
            "error_capture_rate": float((errors & unc).sum() / errors.sum()) if errors.any() else None,
        })
    out["risk_coverage_sweep"] = sweep
    return out


def _evaluate_uncertainty(y: np.ndarray, p_active: np.ndarray, flags: dict) -> dict:
    """Selective-prediction evaluation of the abstention mechanism."""
    pred = (p_active >= 0.5).astype(int)
    correct = pred == y
    unc = flags["uncertain"]
    decided = ~unc
    n = len(y)
    errors = ~correct
    out = {
        "n": int(n),
        "baseline_accuracy": float(correct.mean()) if n else None,
        "coverage": float(decided.mean()) if n else None,
        "abstention_rate": float(unc.mean()) if n else None,
        "selective_accuracy": float(correct[decided].mean()) if decided.any() else None,
        "accuracy_on_abstained": float(correct[unc].mean()) if unc.any() else None,
        "total_errors": int(errors.sum()),
        "errors_flagged_uncertain": int((errors & unc).sum()),
        "error_capture_rate": float((errors & unc).sum() / errors.sum()) if errors.any() else None,
        "correct_flagged_uncertain": int((correct & unc).sum()),
        "flag_reasons": {
            "probability_band": int(flags["band"].sum()),
            "model_disagreement": int(flags["disagree"].sum()),
            "out_of_distribution": int(flags["ood"].sum()),
        },
        "ood_rate": float(flags["ood"].mean()) if n else None,
        "abstained_as_suspicious": int((unc & (p_active >= 0.5)).sum()),
        "abstained_as_unknown": int((unc & (p_active < 0.5)).sum()),
        "phishing_missed_without_abstention": int(((pred == 0) & (y == 1)).sum()),
        "phishing_missed_after_abstention": int(((pred == 0) & (y == 1) & decided).sum()),
    }
    if decided.any():
        m, cm = compute_metrics(y[decided], pred[decided], p_active[decided])
        out["selective_metrics"] = m
        out["selective_confusion_matrix"] = cm
    return out


def featurize(urls: list[str]) -> np.ndarray:
    return np.array([feature_vector(extract_features(u)[0]) for u in urls], dtype=float)


# --------------------------------------------------------------------------- main entry
class TrainingLogger:
    def __init__(self, db: Session, run: TrainingRun):
        self.db, self.run, self.lines = db, run, []

    def __call__(self, msg: str) -> None:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self.lines.append(f"[{stamp}] {msg}")
        self.run.log = list(self.lines)
        self.db.commit()


def execute_training_run(db: Session, run_id: int) -> TrainingRun:
    run = db.get(TrainingRun, run_id)
    if run is None:
        raise ValueError(f"Training run {run_id} not found")
    log = TrainingLogger(db, run)
    run.status = "RUNNING"
    run.started_at = utcnow()
    db.commit()
    t0 = time.perf_counter()
    try:
        _train(db, run, log)
        run.status = "COMPLETED"
        log("Training run completed")
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        run = db.get(TrainingRun, run_id)
        run.status = "FAILED"
        run.error_message = f"{exc.__class__.__name__}: {exc}"
        lines = list(run.log or []) + [traceback.format_exc()[-2000:]]
        run.log = lines
    run.completed_at = utcnow()
    run.duration_seconds = round(time.perf_counter() - t0, 2)
    db.commit()
    return run


def _train(db: Session, run: TrainingRun, log: TrainingLogger) -> None:
    s = get_settings()
    rs = s.random_state
    dataset = db.get(Dataset, run.dataset_id)
    if dataset is None or dataset.status != "VALID":
        raise ValueError("Training dataset missing or not VALID")
    df = pd.read_csv(clean_path_for(dataset), dtype={"url": str, "label": int})
    log(f"Loaded dataset #{dataset.id} '{dataset.name}' with {len(df)} validated unique URLs")
    if len(df) > s.training_max_rows:
        df, _ = train_test_split(df, train_size=s.training_max_rows, stratify=df["label"], random_state=rs)
        df = df.reset_index(drop=True)
        log(f"Stratified down-sample to {len(df)} rows (TRAINING_MAX_ROWS)")

    urls = df["url"].tolist()
    y = df["label"].to_numpy()
    t = time.perf_counter()
    X = featurize(urls)
    groups = np.array([registered_domain(u) for u in urls])
    log(f"Extracted {X.shape[1]} lexical features (schema v{FEATURE_SCHEMA_VERSION}) "
        f"in {time.perf_counter() - t:.1f}s; {len(set(groups))} distinct registered domains")

    # ---- domain-separated split
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=rs)
    train_idx, test_idx = next(sgkf.split(X, y, groups))
    overlap = set(groups[train_idx]) & set(groups[test_idx])
    assert not overlap, "domain leakage between train and test"
    X_tr, X_te, y_tr, y_te = X[train_idx], X[test_idx], y[train_idx], y[test_idx]
    g_tr = groups[train_idx]
    urls_tr = [urls[i] for i in train_idx]
    urls_te = [urls[i] for i in test_idx]
    split_info = {
        "strategy": "StratifiedGroupKFold(n_splits=5) grouped by registered domain; fold 1 held out",
        "train_rows": int(len(train_idx)), "test_rows": int(len(test_idx)),
        "train_label_distribution": {"phishing": int(y_tr.sum()), "legitimate": int((y_tr == 0).sum())},
        "test_label_distribution": {"phishing": int(y_te.sum()), "legitimate": int((y_te == 0).sum())},
        "train_domains": int(len(set(g_tr))), "test_domains": int(len(set(groups[test_idx]))),
        "domain_overlap": 0,
        "cv_folds": s.cv_folds,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "n_features": len(FEATURE_NAMES),
    }
    run.split_info = split_info
    db.commit()
    log(f"Domain-separated split: train={len(train_idx)} test={len(test_idx)} (0 shared domains)")

    run_dir = s.models_dir / f"run_{run.id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    run.artifact_path = str(run_dir)

    # ---- auxiliary artefacts for uncertainty / OOD / attribution
    scaler = StandardScaler().fit(X_tr)
    iso = IsolationForest(n_estimators=200, contamination="auto", random_state=rs, n_jobs=2)
    iso.fit(scaler.transform(X_tr))
    iso_train = iso.decision_function(scaler.transform(X_tr))
    ood_threshold = float(np.quantile(iso_train, 0.01))
    q_low = np.quantile(X_tr, 0.001, axis=0)
    q_high = np.quantile(X_tr, 0.999, axis=0)
    medians = np.median(X_tr, axis=0)

    def out_of_range(Xm):
        return ((Xm < q_low) | (Xm > q_high)).sum(axis=1)

    log("Training auxiliary character n-gram model")
    char_model = build_char_model()
    char_model.fit([char_model_input(u) for u in urls_tr], y_tr)
    p_char_te = char_model.predict_proba([char_model_input(u) for u in urls_te])[:, 1]
    m_char, cm_char = compute_metrics(y_te, (p_char_te >= 0.5).astype(int), p_char_te)

    aux = {
        "schema_version": FEATURE_SCHEMA_VERSION, "feature_names": FEATURE_NAMES,
        "scaler": scaler, "iso": iso, "ood_threshold": ood_threshold,
        "q_low": q_low, "q_high": q_high, "medians": medians, "char_model": char_model,
    }
    joblib.dump(aux, run_dir / "aux.joblib", compress=3)
    db.add(ModelEvaluation(training_run_id=run.id, evaluation_type="auxiliary_char_model",
                           n_samples=int(len(y_te)), metrics=m_char, confusion_matrix=cm_char,
                           notes="Character 3-5-gram TF-IDF + logistic regression on URL text "
                                 "(scheme removed); used for disagreement-based uncertainty."))
    db.commit()

    # ---- train the four models
    cv = StratifiedGroupKFold(n_splits=s.cv_folds, shuffle=True, random_state=rs)
    scoring = ["accuracy", "precision", "recall", "f1", "roc_auc"]
    versions: dict[str, ModelVersion] = {}
    estimators: dict[str, object] = {}
    cv_f1: dict[str, float] = {}
    probs_te: dict[str, np.ndarray] = {}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")

    for alg in ALGORITHMS:
        log(f"[{alg}] cross-validating ({s.cv_folds}-fold, domain-grouped)")
        est, params = build_estimator(alg, len(y_tr))
        cvres = cross_validate(est, X_tr, y_tr, groups=g_tr, cv=cv, scoring=scoring, n_jobs=1)
        cv_metrics = {k: {"mean": float(np.mean(cvres[f"test_{k}"])), "std": float(np.std(cvres[f"test_{k}"]))}
                      for k in scoring}
        cv_f1[alg] = cv_metrics["f1"]["mean"]
        log(f"[{alg}] CV F1={cv_metrics['f1']['mean']:.4f}±{cv_metrics['f1']['std']:.4f}; fitting on train")
        t = time.perf_counter()
        est, params = build_estimator(alg, len(y_tr))
        est.fit(X_tr, y_tr)
        fit_s = time.perf_counter() - t
        p_te = est.predict_proba(X_te)[:, 1]
        probs_te[alg] = p_te
        m, cm = compute_metrics(y_te, (p_te >= 0.5).astype(int), p_te)
        log(f"[{alg}] hold-out F1={m['f1']:.4f} acc={m['accuracy']:.4f} AUC={m['roc_auc']:.4f} "
            f"FPR={m['fpr']:.4f} FNR={m['fnr']:.4f}")

        path = run_dir / f"{alg}.joblib"
        joblib.dump({"model": est, "algorithm": alg, "feature_names": FEATURE_NAMES,
                     "schema_version": FEATURE_SCHEMA_VERSION, "trained_at": stamp}, path, compress=3)
        mv = ModelVersion(
            version=f"{alg}-r{run.id}-{stamp}", algorithm=alg, training_run_id=run.id,
            dataset_id=dataset.id, file_path=str(path), is_active=False,
            feature_schema_version=FEATURE_SCHEMA_VERSION, feature_names=FEATURE_NAMES,
            hyperparameters=params, train_rows=int(len(y_tr)), test_rows=int(len(y_te)),
            training_seconds=round(fit_s, 2), global_importance=native_importance(est, alg),
        )
        db.add(mv)
        db.flush()
        db.add(ModelEvaluation(model_version_id=mv.id, training_run_id=run.id,
                               evaluation_type="domain_split_test", n_samples=int(len(y_te)),
                               metrics=m, confusion_matrix=cm,
                               notes="Hold-out set with no registered domain shared with training"))
        db.add(ModelEvaluation(model_version_id=mv.id, training_run_id=run.id,
                               evaluation_type="cross_validation", n_samples=int(len(y_tr)),
                               metrics=cv_metrics,
                               notes=f"{s.cv_folds}-fold StratifiedGroupKFold on training portion"))
        db.commit()
        versions[alg], estimators[alg] = mv, est

    # ---- conventional random split (leakage-prone comparison)
    log("Random URL-level split comparison (leakage-prone baseline)")
    tr_r, te_r = train_test_split(np.arange(len(y)), test_size=0.2, stratify=y, random_state=rs)
    shared = len(set(groups[tr_r]) & set(groups[te_r]))
    for alg in ALGORITHMS:
        est_r, _ = build_estimator(alg, len(tr_r))
        est_r.fit(X[tr_r], y[tr_r])
        p = est_r.predict_proba(X[te_r])[:, 1]
        m, cm = compute_metrics(y[te_r], (p >= 0.5).astype(int), p)
        db.add(ModelEvaluation(model_version_id=versions[alg].id, training_run_id=run.id,
                               evaluation_type="random_split_test", n_samples=int(len(te_r)),
                               metrics=m, confusion_matrix=cm,
                               notes=f"Random 80/20 URL split; {shared} registered domains shared "
                                     f"between train and test"))
    db.commit()

    # ---- select active model by CV F1 (test set not used for selection)
    best = max(cv_f1, key=cv_f1.get)
    db.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).update({"is_active": False})
    versions[best].is_active = True
    db.commit()
    log(f"Active model selected by mean CV F1: {best} ({cv_f1[best]:.4f})")
    best_est = estimators[best]

    # ---- unseen URL / uncertainty evaluation on domain-separated test
    p_all_te = np.column_stack([probs_te[a] for a in ALGORITHMS] + [p_char_te])
    iso_te = iso.decision_function(scaler.transform(X_te))
    flags = uncertainty_flags(probs_te[best], p_all_te, iso_te, out_of_range(X_te), ood_threshold)
    unc = evaluate_uncertainty(y_te, probs_te[best], flags)
    unc["active_model"] = best
    unc["train_ood_rate_by_construction"] = 0.01
    db.add(ModelEvaluation(model_version_id=versions[best].id, training_run_id=run.id,
                           evaluation_type="unseen_uncertainty", n_samples=int(len(y_te)),
                           metrics=unc, confusion_matrix=unc.get("selective_confusion_matrix"),
                           notes="Abstention (SUSPICIOUS/UNKNOWN) via probability band, model "
                                 "disagreement and OOD on domain-separated (unseen-domain) test set"))
    db.commit()
    log(f"Uncertainty eval: coverage={unc['coverage']:.3f} selective_acc={unc['selective_accuracy']:.4f} "
        f"error_capture={unc['error_capture_rate']}")

    # ---- explainability evaluation
    log("Explainability: permutation importance and deletion fidelity")
    rng = np.random.default_rng(rs)
    sub = rng.choice(len(y_te), size=min(800, len(y_te)), replace=False)
    perm: dict[str, list] = {}
    for alg in ALGORITHMS:
        pi = permutation_importance(estimators[alg], X_te[sub], y_te[sub], scoring="f1",
                                    n_repeats=3, random_state=rs, n_jobs=1)
        order = np.argsort(pi.importances_mean)[::-1]
        perm[alg] = [{"feature": FEATURE_NAMES[i], "importance": round(float(pi.importances_mean[i]), 6),
                      "std": round(float(pi.importances_std[i]), 6)} for i in order]
    top10 = {a: {d["feature"] for d in perm[a][:10]} for a in ALGORITHMS}
    agreement = {}
    for i, a in enumerate(ALGORITHMS):
        for b in ALGORITHMS[i + 1:]:
            agreement[f"{a}|{b}"] = round(len(top10[a] & top10[b]) / len(top10[a] | top10[b]), 4)

    fsub = rng.choice(len(y_te), size=min(150, len(y_te)), replace=False)
    Xf = X_te[fsub]
    attr = shapley_attribution(best_est, Xf, medians, n_perm=12, seed=rs)
    base = best_est.predict_proba(Xf)[:, 1]
    k = 3
    drops_top, drops_rand = [], []
    tops, rands, dirs = [], [], []
    for r in range(len(Xf)):
        direction = 1 if base[r] >= 0.5 else -1
        order = np.argsort(direction * attr[r])[::-1][:k]
        x_top = Xf[r].copy()
        x_top[order] = medians[order]
        rand = rng.choice(len(FEATURE_NAMES), size=k, replace=False)
        x_rand = Xf[r].copy()
        x_rand[rand] = medians[rand]
        tops.append(x_top)
        rands.append(x_rand)
        dirs.append(direction)
    p_top = best_est.predict_proba(np.vstack(tops))[:, 1]
    p_rand = best_est.predict_proba(np.vstack(rands))[:, 1]
    dirs = np.array(dirs)
    drops_top = list(dirs * (base - p_top))
    drops_rand = list(dirs * (base - p_rand))
    fidelity = {
        "active_model": best,
        "method": "Sampled Shapley attribution (baseline = training medians); deletion test "
                  "replaces the top-k attributed features vs k random features with their medians",
        "k": k, "n_samples": int(len(Xf)),
        "mean_confidence_drop_top_k": float(np.mean(drops_top)),
        "mean_confidence_drop_random_k": float(np.mean(drops_rand)),
        "fraction_top_k_drop_exceeds_random": float(np.mean(np.array(drops_top) > np.array(drops_rand))),
        "permutation_importance": perm,
        "top10_jaccard_agreement": agreement,
        "native_importance": {a: versions[a].global_importance for a in ALGORITHMS},
    }
    db.add(ModelEvaluation(model_version_id=versions[best].id, training_run_id=run.id,
                           evaluation_type="explainability", n_samples=int(len(sub)),
                           metrics=fidelity,
                           notes="Permutation importance (F1, 3 repeats) per model + deletion fidelity"))
    db.commit()

    # ---- optional external / temporal evaluation
    if run.external_dataset_id:
        ext = db.get(Dataset, run.external_dataset_id)
        if ext is not None and ext.status == "VALID":
            _external_eval(db, run, ext, estimators, versions, best, char_model, scaler, iso,
                           ood_threshold, out_of_range, set(groups), log)

    summary = {
        "run_id": run.id, "dataset": dataset.name, "active_model": best, "cv_f1": cv_f1,
        "split": split_info,
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def _external_eval(db, run, ext, estimators, versions, best, char_model, scaler, iso,
                   ood_threshold, out_of_range, train_domains, log) -> None:
    s = get_settings()
    df = pd.read_csv(clean_path_for(ext), dtype={"url": str, "label": int})
    df["domain"] = [registered_domain(u) for u in df["url"]]
    before = len(df)
    df = df[~df["domain"].isin(train_domains)]
    removed = before - len(df)
    cap = (run.config or {}).get("external_max_rows", 20000)
    if len(df) > cap:
        df, _ = train_test_split(df, train_size=cap, stratify=df["label"], random_state=s.random_state)
    log(f"External evaluation on dataset #{ext.id} '{ext.name}': {len(df)} URLs "
        f"({removed} removed because their domain appeared in the training dataset)")
    urls = df["url"].tolist()
    y = df["label"].to_numpy()
    X = featurize(urls)
    probs = {}
    for alg in ALGORITHMS:
        p = estimators[alg].predict_proba(X)[:, 1]
        probs[alg] = p
        m, cm = compute_metrics(y, (p >= 0.5).astype(int), p)
        db.add(ModelEvaluation(model_version_id=versions[alg].id, training_run_id=run.id,
                               evaluation_type="external_test", n_samples=int(len(y)), metrics=m,
                               confusion_matrix=cm,
                               notes=f"External dataset #{ext.id} '{ext.name}', unseen domains only"))
    p_char = char_model.predict_proba([char_model_input(u) for u in urls])[:, 1]
    p_all = np.column_stack([probs[a] for a in ALGORITHMS] + [p_char])
    flags = uncertainty_flags(probs[best], p_all, iso.decision_function(scaler.transform(X)),
                              out_of_range(X), ood_threshold)
    unc = evaluate_uncertainty(y, probs[best], flags)
    unc.update(active_model=best, external_dataset=ext.name, removed_overlapping_domains=int(removed))
    db.add(ModelEvaluation(model_version_id=versions[best].id, training_run_id=run.id,
                           evaluation_type="external_uncertainty", n_samples=int(len(y)),
                           metrics=unc, confusion_matrix=unc.get("selective_confusion_matrix"),
                           notes="Uncertainty/abstention on external dataset (unseen domains)"))
    db.commit()
    log(f"External eval done: active-model F1="
        f"{compute_metrics(y, (probs[best] >= 0.5).astype(int))[0]['f1']:.4f}, "
        f"coverage={unc['coverage']:.3f}")
