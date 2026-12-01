"""CSV dataset validation, label normalization and de-duplication.

Label convention used internally: 1 = phishing, 0 = legitimate.

String labels are mapped automatically using the documented vocabularies
below. Purely numeric labels (0/1) are *ambiguous* across public datasets
(e.g. PhiUSIIL uses 1 = legitimate) so they require an explicit
``phishing_value`` when uploading.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from app.detection.url_validation import URLValidationError, normalize_url

PHISHING_LABELS = {"phishing", "phish", "malicious", "bad", "fraud", "scam", "spam",
                   "defacement", "malware", "suspicious", "unsafe", "attack"}
LEGITIMATE_LABELS = {"legitimate", "legit", "benign", "good", "safe", "clean", "normal", "trusted"}

URL_COLUMN_CANDIDATES = ["url", "urls", "link", "uri", "website", "domain", "address"]
LABEL_COLUMN_CANDIDATES = ["label", "status", "class", "type", "result", "target", "phishing",
                           "is_phishing", "category"]

MIN_ROWS_PER_CLASS = 50


@dataclass
class ValidationResult:
    status: str  # VALID | INVALID
    url_column: str | None
    label_column: str | None
    row_count: int = 0
    valid_row_count: int = 0
    missing_count: int = 0
    invalid_url_count: int = 0
    invalid_label_count: int = 0
    duplicate_count: int = 0
    conflicting_label_count: int = 0
    label_distribution: dict = field(default_factory=dict)
    raw_label_values: dict = field(default_factory=dict)
    label_mapping: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    invalid_url_examples: list[str] = field(default_factory=list)
    clean: pd.DataFrame | None = None

    def report(self) -> dict:
        return {
            "status": self.status,
            "url_column": self.url_column,
            "label_column": self.label_column,
            "row_count": self.row_count,
            "valid_row_count": self.valid_row_count,
            "missing_count": self.missing_count,
            "invalid_url_count": self.invalid_url_count,
            "invalid_label_count": self.invalid_label_count,
            "duplicate_count": self.duplicate_count,
            "conflicting_label_count": self.conflicting_label_count,
            "label_distribution": self.label_distribution,
            "raw_label_values": self.raw_label_values,
            "label_mapping": self.label_mapping,
            "errors": self.errors,
            "warnings": self.warnings,
            "invalid_url_examples": self.invalid_url_examples,
        }


def _pick_column(columns: list[str], requested: str | None, candidates: list[str]) -> str | None:
    if requested:
        for c in columns:
            if c == requested or c.strip().lower() == requested.strip().lower():
                return c
        return None
    lower = {c.strip().lower(): c for c in columns}
    for cand in candidates:
        if cand in lower:
            return lower[cand]
    return None


def _dedupe_key(url: str) -> str:
    try:
        n = normalize_url(url)
    except URLValidationError:
        return url.strip().lower()
    # scheme-insensitive, trailing-slash-insensitive identity
    key = n.normalized.split("://", 1)[1]
    return key[:-1] if key.endswith("/") and key.count("/") == 1 else key


def build_label_mapper(raw_values: list[str], phishing_value: str | None,
                       legitimate_value: str | None) -> tuple[dict[str, int], list[str]]:
    errors: list[str] = []
    mapping: dict[str, int] = {}
    vals = [v for v in raw_values]
    if phishing_value is not None and phishing_value != "":
        pv = str(phishing_value).strip().lower()
        lv = str(legitimate_value).strip().lower() if legitimate_value not in (None, "") else None
        for v in vals:
            if v == pv:
                mapping[v] = 1
            elif lv is None or v == lv:
                mapping[v] = 0
        if pv not in vals:
            errors.append(f"phishing_value '{phishing_value}' does not occur in the label column")
        return mapping, errors

    numeric = all(v.replace(".", "", 1).lstrip("-").isdigit() for v in vals)
    if numeric:
        errors.append(
            "Label column is numeric; numeric labels are ambiguous between datasets "
            "(e.g. PhiUSIIL uses 1=legitimate). Specify phishing_value (and optionally "
            "legitimate_value) when uploading."
        )
        return mapping, errors
    for v in vals:
        if v in PHISHING_LABELS:
            mapping[v] = 1
        elif v in LEGITIMATE_LABELS:
            mapping[v] = 0
    return mapping, errors


def validate_dataset(path: Path, url_column: str | None = None, label_column: str | None = None,
                     phishing_value: str | None = None, legitimate_value: str | None = None,
                     max_rows: int | None = None) -> ValidationResult:
    try:
        header = pd.read_csv(path, nrows=0, encoding="utf-8-sig")
    except Exception as exc:  # noqa: BLE001
        return ValidationResult("INVALID", None, None, errors=[f"Could not parse CSV: {exc}"])
    columns = list(header.columns)
    ucol = _pick_column(columns, url_column, URL_COLUMN_CANDIDATES)
    lcol = _pick_column(columns, label_column, LABEL_COLUMN_CANDIDATES)
    res = ValidationResult("INVALID", ucol, lcol)
    if ucol is None:
        res.errors.append(f"URL column not found (requested={url_column!r}, available={columns[:30]})")
    if lcol is None:
        res.errors.append(f"Label column not found (requested={label_column!r}, available={columns[:30]})")
    if res.errors:
        return res

    df = pd.read_csv(path, usecols=[ucol, lcol], dtype=str, encoding="utf-8-sig",
                     keep_default_na=True, nrows=max_rows)
    df.columns = ["url", "raw_label"]
    res.row_count = len(df)

    missing_mask = df["url"].isna() | df["raw_label"].isna() | (df["url"].str.strip() == "")
    res.missing_count = int(missing_mask.sum())
    df = df[~missing_mask].copy()
    df["url"] = df["url"].str.strip()
    df["raw_label"] = df["raw_label"].str.strip().str.lower()

    counts = df["raw_label"].value_counts()
    res.raw_label_values = {str(k): int(v) for k, v in counts.head(20).items()}
    mapping, map_errors = build_label_mapper(list(counts.index), phishing_value, legitimate_value)
    res.errors.extend(map_errors)
    res.label_mapping = {k: ("phishing" if v == 1 else "legitimate") for k, v in mapping.items()}
    if map_errors:
        return res

    df["label"] = df["raw_label"].map(mapping)
    bad_label = df["label"].isna()
    res.invalid_label_count = int(bad_label.sum())
    if res.invalid_label_count:
        unmapped = sorted(set(df.loc[bad_label, "raw_label"]))[:10]
        res.warnings.append(f"{res.invalid_label_count} rows have unrecognized labels and were excluded: {unmapped}")
    df = df[~bad_label].copy()
    df["label"] = df["label"].astype(int)

    valid_mask = []
    for u in df["url"]:
        try:
            normalize_url(u)
            valid_mask.append(True)
        except URLValidationError:
            valid_mask.append(False)
            if len(res.invalid_url_examples) < 10:
                res.invalid_url_examples.append(u[:200])
    valid_series = pd.Series(valid_mask, index=df.index)
    res.invalid_url_count = int((~valid_series).sum())
    df = df[valid_series].copy()

    df["key"] = [_dedupe_key(u) for u in df["url"]]
    label_per_key = df.groupby("key")["label"].nunique()
    conflicting = set(label_per_key[label_per_key > 1].index)
    res.conflicting_label_count = int(df["key"].isin(conflicting).sum())
    if conflicting:
        res.warnings.append(f"{len(conflicting)} URLs appear with both labels and were removed entirely")
    df = df[~df["key"].isin(conflicting)]
    before = len(df)
    df = df.drop_duplicates(subset="key", keep="first")
    res.duplicate_count = before - len(df)

    res.valid_row_count = len(df)
    dist = df["label"].value_counts().to_dict()
    res.label_distribution = {"phishing": int(dist.get(1, 0)), "legitimate": int(dist.get(0, 0))}

    if res.label_distribution["phishing"] < MIN_ROWS_PER_CLASS or \
            res.label_distribution["legitimate"] < MIN_ROWS_PER_CLASS:
        res.errors.append(
            f"Each class needs at least {MIN_ROWS_PER_CLASS} valid unique URLs for training "
            f"(got {res.label_distribution})"
        )
    else:
        total = res.valid_row_count
        minority = min(res.label_distribution.values()) / total
        if minority < 0.2:
            res.warnings.append(f"Class imbalance: minority class is {minority:.1%} of rows; "
                                "class weighting is applied during training")
    res.clean = df[["url", "label"]].reset_index(drop=True)
    res.status = "INVALID" if res.errors else "VALID"
    return res
