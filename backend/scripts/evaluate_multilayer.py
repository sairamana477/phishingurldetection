"""Offline multi-layer evaluation (Research Contribution 1).

Runs the full scanner pipeline on a stratified sample of *labelled* URLs from
the active model's domain-separated test split (domains never seen in
training) and compares:

  ml_only                 - active model at threshold 0.5, every URL decided
  ml_with_abstention      - ML-only, abstaining when the model is uncertain
  multilayer_strict       - final classification; SUSPICIOUS/UNKNOWN = abstain
  multilayer_binary       - PHISHING/SUSPICIOUS => phishing, else legitimate

By default only *passive* layers are used (lexical, DNS, RDAP, threat
intelligence, ML); TLS handshakes and HTTP fetches to (possibly live)
phishing sites are disabled unless --active is given.

IMPORTANT CAVEAT: public phishing URLs are short-lived. Phishing URLs from an
older dataset are mostly offline (NXDOMAIN / unregistered), which makes the
DNS/RDAP layers look far more effective than they would be against *live*
phishing. Results are stored with this caveat and must be interpreted
accordingly.

Usage (from backend/):  python -m scripts.evaluate_multilayer --sample 200
"""
from __future__ import annotations

import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold, train_test_split

from app.config import get_settings
from app.database import SessionLocal
from app.detection.features import registered_domain
from app.detection.pipeline import analyze_url
from app.ml.training import clean_path_for, compute_metrics
from app.models import Dataset, ModelEvaluation, ModelVersion, TrainingRun


def _metrics(y, pred, decided):
    y, pred, decided = np.asarray(y), np.asarray(pred), np.asarray(decided, dtype=bool)
    if not decided.any():
        return {"coverage": 0.0}
    m, cm = compute_metrics(y[decided], pred[decided])
    m.pop("roc_auc", None)
    return {"coverage": float(decided.mean()), "n_decided": int(decided.sum()), **m, "confusion_matrix": cm}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=200, help="number of labelled test URLs (stratified)")
    ap.add_argument("--active", action="store_true", help="also run TLS + HTTP inspection (contacts the sites)")
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()

    s = get_settings()
    if not a.active:
        s.enable_http_inspection = False
        s.enable_tls_analysis = False

    db = SessionLocal()
    active = db.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).first()
    if active is None or active.training_run_id is None:
        sys.exit("No active model from a training run; train models first.")
    run = db.get(TrainingRun, active.training_run_id)
    ds = db.get(Dataset, run.dataset_id)
    df = pd.read_csv(clean_path_for(ds), dtype={"url": str, "label": int})
    if len(df) > s.training_max_rows:
        df, _ = train_test_split(df, train_size=s.training_max_rows, stratify=df["label"],
                                 random_state=s.random_state)
        df = df.reset_index(drop=True)
    groups = np.array([registered_domain(u) for u in df["url"]])
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=s.random_state)
    # Same split as training: features don't affect StratifiedGroupKFold, only y and groups.
    _, test_idx = next(sgkf.split(np.zeros(len(df)), df["label"].to_numpy(), groups))
    test = df.iloc[test_idx]
    n = min(a.sample, len(test))
    sample, _ = (test, None) if n == len(test) else train_test_split(
        test, train_size=n, stratify=test["label"], random_state=s.random_state)
    urls, y = sample["url"].tolist(), sample["label"].to_numpy()
    print(f"Evaluating {len(urls)} URLs from run #{run.id} test split (active={active.version}); "
          f"active layers: {'yes' if a.active else 'no (passive only)'}")

    def work(u):
        local = SessionLocal()
        try:
            r = analyze_url(local, u)
            return {"cls": r["decision"]["classification"], "p": r["ml"].get("phishing_score"),
                    "unc": bool(r["ml"].get("uncertainty", {}).get("is_uncertain")),
                    "layers": {l["layer"]: l["status"] for l in r["layers"]}}
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)}
        finally:
            local.close()

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        results = list(pool.map(work, urls))
    errors = sum("error" in r for r in results)
    ok = [i for i, r in enumerate(results) if "error" not in r and r["p"] is not None]
    y_ok = y[ok]
    R = [results[i] for i in ok]
    p = np.array([r["p"] for r in R])
    cls = [r["cls"] for r in R]
    unc = np.array([r["unc"] for r in R])
    ml_pred = (p >= 0.5).astype(int)
    configs = {
        "ml_only": _metrics(y_ok, ml_pred, np.ones(len(R), bool)),
        "ml_with_abstention": _metrics(y_ok, ml_pred, ~unc),
        "multilayer_strict": _metrics(y_ok, np.array([c == "PHISHING" for c in cls], int),
                                      np.array([c in ("PHISHING", "LEGITIMATE") for c in cls])),
        "multilayer_binary": _metrics(y_ok, np.array([c in ("PHISHING", "SUSPICIOUS") for c in cls], int),
                                      np.ones(len(R), bool)),
    }
    layer_names = ["dns", "domain", "tls", "http", "threat_intel"]
    availability = {ln: float(np.mean([r["layers"].get(ln) == "completed" for r in R])) for ln in layer_names}
    by_label = {}
    for lab, name in ((1, "phishing"), (0, "legitimate")):
        idx = [i for i in range(len(R)) if y_ok[i] == lab]
        by_label[name] = {c: int(sum(cls[i] == c for i in idx))
                          for c in ("PHISHING", "SUSPICIOUS", "UNKNOWN", "LEGITIMATE")}
    metrics = {
        "configurations": configs,
        "layer_availability": availability,
        "final_classification_by_true_label": by_label,
        "passive_only": not a.active,
        "errors": errors,
        "duration_seconds": round(time.time() - t0, 1),
        "caveat": ("Sample drawn from a historical dataset: many phishing URLs are no longer online, so "
                   "DNS/RDAP evidence (NXDOMAIN / unregistered) is over-represented compared with live "
                   "phishing. These numbers do not demonstrate that multi-layer detection improves accuracy "
                   "on current threats."),
    }
    db.add(ModelEvaluation(model_version_id=active.id, training_run_id=run.id, evaluation_type="multilayer",
                           n_samples=len(R), metrics=metrics,
                           notes=f"Full pipeline on a stratified sample of the run #{run.id} domain-separated "
                                 f"test split ({'passive layers only' if not a.active else 'all layers'})"))
    db.commit()
    db.close()
    for k, v in configs.items():
        print(f"  {k:22s} coverage={v['coverage']:.3f} acc={v.get('accuracy', float('nan')):.4f} "
              f"prec={v.get('precision', float('nan')):.4f} rec={v.get('recall', float('nan')):.4f} "
              f"f1={v.get('f1', float('nan')):.4f} fpr={v.get('fpr') or 0:.4f} fnr={v.get('fnr') or 0:.4f}")
    print("  layer availability:", availability)
    print("  final classes by true label:", by_label)
    print(f"  errors={errors} duration={metrics['duration_seconds']}s")


if __name__ == "__main__":
    main()
