"""Application configuration loaded from environment variables / .env file."""
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"), env_file_encoding="utf-8", extra="ignore"
    )

    # --- Core ---
    app_name: str = "PhishGuard - Real-Time Phishing URL Detection"
    environment: str = "development"
    database_url: str = "mysql+pymysql://phishguard:phishguard@127.0.0.1:3306/phishguard?charset=utf8mb4"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Auth ---
    jwt_secret_key: str = "CHANGE_ME_IN_ENV"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 120

    # --- Rate limiting ---
    scan_rate_limit_per_minute: int = 10
    auth_rate_limit_per_minute: int = 10

    # --- Storage ---
    data_dir: Path = BACKEND_DIR / "data"
    models_dir: Path = BACKEND_DIR / "ml_models"
    max_dataset_upload_mb: int = 100

    # --- Network analysis ---
    network_timeout_seconds: float = 5.0
    dns_timeout_seconds: float = 4.0
    max_redirects: int = 5
    max_response_bytes: int = 512 * 1024
    enable_http_inspection: bool = True
    enable_tls_analysis: bool = True
    enable_rdap: bool = True
    enable_dns: bool = True

    # --- Threat intelligence ---
    google_safe_browsing_api_key: str = ""
    phishtank_enabled: bool = True
    phishtank_app_key: str = ""
    openphish_enabled: bool = True
    openphish_feed_url: str = "https://openphish.com/feed.txt"
    openphish_refresh_minutes: int = 360

    # --- Decision engine (see app/detection/decision.py) ---
    ml_phishing_threshold: float = 0.70  # ML score at/above => ML says phishing
    ml_legitimate_threshold: float = 0.30  # ML score at/below => ML says legitimate
    risk_phishing_threshold: float = 0.60  # combined risk at/above => PHISHING
    risk_legitimate_threshold: float = 0.30  # combined risk at/below => may be LEGITIMATE
    risk_suspicious_threshold: float = 0.45  # between => SUSPICIOUS (else UNKNOWN)
    weight_ml: float = 0.60
    weight_heuristic: float = 0.40
    uncertainty_disagreement_threshold: float = 0.20  # std-dev of member model scores (chosen on an
    # internal validation split of the training data, see README)
    ood_out_of_range_features: int = 3  # >= this many features outside train p0.1-p99.9 => OOD
    # Per-layer weights inside the heuristic (non-ML) score
    layer_weight_lexical: float = 0.40
    layer_weight_dns: float = 0.15
    layer_weight_domain: float = 0.20
    layer_weight_tls: float = 0.10
    layer_weight_http: float = 0.15

    # --- Training ---
    training_max_rows: int = 120000
    svm_rbf_max_rows: int = 15000
    cv_folds: int = 3
    random_state: int = 42

    # Store only scheme+host+path for URLs carrying query strings (privacy)
    strip_query_in_storage: bool = False

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    (s.data_dir / "datasets").mkdir(parents=True, exist_ok=True)
    (s.data_dir / "cache").mkdir(parents=True, exist_ok=True)
    s.models_dir.mkdir(parents=True, exist_ok=True)
    return s
