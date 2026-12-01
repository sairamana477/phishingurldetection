"""Test configuration.

By default tests run against a temporary SQLite database so they are fully
isolated. To run the same tests against MySQL set PHISHGUARD_TEST_DB, e.g.

    PHISHGUARD_TEST_DB=mysql+pymysql://user:pass@127.0.0.1:3306/phishguard_test pytest

All network-facing analysis layers are replaced with controlled fakes; no test
performs real requests to external (let alone malicious) websites.
"""
import os
import random
import sys
import tempfile
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="phishguard_tests_"))
os.environ["DATABASE_URL"] = os.environ.get("PHISHGUARD_TEST_DB", f"sqlite:///{_tmp / 'test.db'}")
os.environ["DATA_DIR"] = str(_tmp / "data")
os.environ["MODELS_DIR"] = str(_tmp / "models")
os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-pytest-only-0123456789"
os.environ["SCAN_RATE_LIMIT_PER_MINUTE"] = "1000"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "1000"
os.environ["GOOGLE_SAFE_BROWSING_API_KEY"] = ""
os.environ["CV_FOLDS"] = "3"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402,F401
from app.core.rate_limit import limiter  # noqa: E402
from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.ml.registry import registry  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _schema():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture(autouse=True)
def _reset_limiter():
    limiter.reset()
    yield
    limiter.reset()


# ----------------------------------------------------------------- network fakes
def fake_dns(hostname, registered_domain=None, resolver=None):
    if "nonexistent" in hostname:
        return {"status": "nxdomain", "records": {}, "resolved_ips": [], "non_public_ips": [],
                "has_mx": False, "nameserver_count": 0, "errors": {}}
    return {"status": "completed", "records": {"A": ["93.184.215.14"], "MX": ["10 mx.example.net"],
                                                "NS": ["ns1.example.net"]},
            "resolved_ips": ["93.184.215.14"], "non_public_ips": [], "has_mx": True,
            "nameserver_count": 1, "errors": {}}


def fake_rdap(domain, tld, client=None):
    return {"status": "completed", "domain_age_days": 4000, "registration_date": "2014-01-01T00:00:00+00:00",
            "registrar": "Test Registrar"}


def fake_tls(hostname, port, scheme, resolver=None):
    if scheme != "https":
        return {"status": "not_applicable", "reason": "URL does not use HTTPS"}
    return {"status": "completed", "certificate_valid": True, "self_signed": False, "expired": False,
            "certificate_age_days": 60, "issuer_org": "Test CA"}


def fake_http(url, resolver=None, transport=None):
    return {"status": "completed", "final_url": url, "final_status_code": 200, "redirect_count": 0,
            "redirect_chain": [{"url": url, "status_code": 200}], "cross_domain_redirect": False,
            "html": {"password_inputs": 0, "external_form_actions": []}}


def fake_ti(url):
    if "listed-phish" in url:
        return [{"source": "openphish", "status": "match", "matched": True}]
    return [{"source": "google_safe_browsing", "status": "not_configured", "reason": "no key"},
            {"source": "phishtank", "status": "no_match", "matched": False},
            {"source": "openphish", "status": "no_match", "matched": False}]


@pytest.fixture(autouse=True)
def offline_layers(monkeypatch):
    import app.detection.pipeline as p
    monkeypatch.setattr(p, "analyze_dns", fake_dns)
    monkeypatch.setattr(p, "lookup_rdap", fake_rdap)
    monkeypatch.setattr(p, "analyze_tls", fake_tls)
    monkeypatch.setattr(p, "inspect_http", fake_http)
    monkeypatch.setattr(p, "check_all", fake_ti)
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _register_and_login(client, username):
    r = client.post("/api/auth/register", json={"email": f"{username}@example.org", "username": username,
                                                 "password": "Passw0rd!x", "full_name": username.title()})
    assert r.status_code in (201, 409), r.text
    r = client.post("/api/auth/login", json={"username": username, "password": "Passw0rd!x"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def auth_headers(client):
    return _register_and_login(client, "alice")


@pytest.fixture
def other_headers(client):
    return _register_and_login(client, "mallory")


# ----------------------------------------------------------------- controlled dataset
WORDS = ["news", "article", "docs", "guide", "products", "about", "blog", "research", "help", "store",
         "garden", "travel", "music", "science", "history", "recipes", "sports", "weather", "career"]
BRANDS = ["paypal", "apple", "amazon", "netflix", "microsoft"]


def make_controlled_dataset(path: Path, n_per_class: int = 300, seed: int = 1) -> Path:
    """Programmatically generated URLs used ONLY to exercise training code
    paths in tests. They are not research data and produce no reported metrics."""
    rng = random.Random(seed)
    rows = ["url,label"]
    for i in range(n_per_class):
        w1, w2 = rng.choice(WORDS), rng.choice(WORDS)
        rows.append(f"https://www.{w1}{i}site.com/{w2}/{rng.choice(WORDS)}-{rng.randint(1, 999)},legitimate")
    for i in range(n_per_class):
        b = rng.choice(BRANDS)
        tld = rng.choice(["xyz", "top", "tk", "info", "online"])
        rows.append(f"http://{b}.secure-login{i}-verify.{tld}/{rng.choice(['signin', 'login', 'verify'])}"
                    f".php?acct={rng.randint(10000, 99999)}&session={rng.getrandbits(64):x},phishing")
    path.write_text("\n".join(rows), encoding="utf-8")
    return path


@pytest.fixture(scope="session")
def controlled_csv(tmp_path_factory):
    return make_controlled_dataset(tmp_path_factory.mktemp("ds") / "controlled.csv")


@pytest.fixture(scope="session")
def trained_run(controlled_csv):
    """Train once per session on the controlled dataset (through the real
    training code) and return the run id."""
    from app.api.datasets import create_dataset_from_file
    from app.database import SessionLocal
    from app.ml.training import execute_training_run
    from app.models import TrainingRun
    import hashlib, shutil, uuid
    from app.config import get_settings

    db = SessionLocal()
    try:
        dest = get_settings().data_dir / "datasets" / f"{uuid.uuid4().hex}.csv"
        shutil.copyfile(controlled_csv, dest)
        ds = create_dataset_from_file(db, dest, name="controlled", original_filename="controlled.csv",
                                      description=None, url_column=None, label_column=None,
                                      phishing_value=None, legitimate_value=None, user_id=None,
                                      sha256=hashlib.sha256(dest.read_bytes()).hexdigest())
        db.commit()
        run = TrainingRun(dataset_id=ds.id, status="PENDING", config={})
        db.add(run)
        db.commit()
        run = execute_training_run(db, run.id)
        assert run.status == "COMPLETED", run.error_message
        registry.invalidate()
        return run.id
    finally:
        db.close()
