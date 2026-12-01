"""API endpoint tests: auth, scanning, isolation, persistence, analytics, datasets, models, reports."""
import time

from sqlalchemy import select

from app.core.rate_limit import limiter
from app.database import SessionLocal
from app.models import AuditLog, DetectionLayerResult, Scan, ScanResult, ThreatIntelResult, UrlFeatures


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["database"]["status"] == "ok"
    assert "google_safe_browsing" in body["threat_intel"]
    assert "api_key" not in str(body).lower()


def test_register_validation_and_duplicates(client):
    r = client.post("/api/auth/register", json={"email": "bad", "username": "x", "password": "short"})
    assert r.status_code == 422
    r = client.post("/api/auth/register", json={"email": "dup@example.org", "username": "dupuser",
                                                 "password": "Passw0rd!x"})
    assert r.status_code == 201
    assert "hashed_password" not in r.text
    r = client.post("/api/auth/register", json={"email": "dup@example.org", "username": "dupuser2",
                                                 "password": "Passw0rd!x"})
    assert r.status_code == 409


def test_login_failure_and_me(client, auth_headers):
    assert client.post("/api/auth/login", json={"username": "alice", "password": "wrong"}).status_code == 401
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
    r = client.get("/api/auth/me", headers=auth_headers)
    assert r.status_code == 200 and r.json()["username"] == "alice"


def test_password_hashed_in_db(client, auth_headers):
    from app.models import User
    db = SessionLocal()
    try:
        u = db.scalar(select(User).where(User.username == "alice"))
        assert u.hashed_password.startswith("$2b$") and "Passw0rd" not in u.hashed_password
    finally:
        db.close()


def test_logout_revokes_token(client):
    from tests.conftest import _register_and_login
    h = _register_and_login(client, "bob")
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401


def test_change_password(client):
    from tests.conftest import _register_and_login
    h = _register_and_login(client, "carol")
    r = client.post("/api/auth/change-password", headers=h,
                    json={"current_password": "wrong", "new_password": "N3wPassword!"})
    assert r.status_code == 400
    r = client.post("/api/auth/change-password", headers=h,
                    json={"current_password": "Passw0rd!x", "new_password": "N3wPassword!"})
    assert r.status_code == 200
    assert client.post("/api/auth/login", json={"username": "carol", "password": "N3wPassword!"}).status_code == 200


def test_scan_requires_auth_and_validates(client, auth_headers):
    assert client.post("/api/scan", json={"url": "https://example.com"}).status_code == 401
    for bad in ["ftp://x.com", "http://127.0.0.1/", "http://169.254.169.254/", "not a url", "http://localhost"]:
        r = client.post("/api/scan", json={"url": bad}, headers=auth_headers)
        assert r.status_code == 400, bad


def _wait(client, headers, scan_id):
    for _ in range(50):
        r = client.get(f"/api/scan/{scan_id}", headers=headers)
        if r.json()["status"] in ("COMPLETED", "FAILED"):
            return r.json()
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_scan_end_to_end_persistence_and_isolation(client, auth_headers, other_headers, trained_run):
    r = client.post("/api/scan", json={"url": "https://www.example.com/docs/guide"}, headers=auth_headers)
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    d = _wait(client, auth_headers, sid)
    assert d["status"] == "COMPLETED", d.get("error_message")
    assert d["classification"] in ("PHISHING", "LEGITIMATE", "SUSPICIOUS", "UNKNOWN")
    assert d["duration_ms"] is not None and d["started_at"] and d["completed_at"]
    assert {l["layer"] for l in d["layers"]} == {"lexical", "dns", "domain", "tls", "http", "threat_intel", "ml"}
    assert d["result"]["explanation"]["summary"]
    assert d["result"]["ml_available"] is True
    assert d["features"]["values"]["uses_https"] == 1
    assert d["domain_analysis"]["dns_status"] == "completed"

    db = SessionLocal()
    try:
        assert db.get(Scan, sid).classification == d["classification"]
        assert db.scalar(select(ScanResult).where(ScanResult.scan_id == sid)) is not None
        assert db.scalar(select(UrlFeatures).where(UrlFeatures.scan_id == sid)) is not None
        assert len(db.scalars(select(DetectionLayerResult).where(DetectionLayerResult.scan_id == sid)).all()) == 7
        assert len(db.scalars(select(ThreatIntelResult).where(ThreatIntelResult.scan_id == sid)).all()) == 3
        assert db.scalar(select(AuditLog).where(AuditLog.action == "scan.submit")) is not None
    finally:
        db.close()

    # another user cannot read, delete or report on this scan
    assert client.get(f"/api/scan/{sid}", headers=other_headers).status_code == 404
    assert client.delete(f"/api/scan/{sid}", headers=other_headers).status_code == 404
    assert client.get(f"/api/reports/{sid}/pdf", headers=other_headers).status_code == 404
    assert client.get(f"/api/reports/{sid}/json", headers=other_headers).status_code == 404
    assert all(s["id"] != sid for s in client.get("/api/scans", headers=other_headers).json()["items"])

    # reports
    j = client.get(f"/api/reports/{sid}/json", headers=auth_headers)
    assert j.status_code == 200 and j.json()["id"] == sid
    p = client.get(f"/api/reports/{sid}/pdf", headers=auth_headers)
    assert p.status_code == 200 and p.content.startswith(b"%PDF")
    c = client.get("/api/reports/export/csv", headers=auth_headers)
    assert c.status_code == 200 and "scan_id" in c.text and str(sid) in c.text


def test_threat_intel_match_flows_to_phishing(client, auth_headers):
    r = client.post("/api/scan", json={"url": "http://listed-phish.example.net/login"}, headers=auth_headers)
    d = _wait(client, auth_headers, r.json()["scan_id"])
    assert d["classification"] == "PHISHING"
    assert any(t["status"] == "match" for t in d["threat_intel"])


def test_nxdomain_not_legitimate(client, auth_headers, trained_run):
    r = client.post("/api/scan", json={"url": "https://www.nonexistent-domain-test.com/docs"}, headers=auth_headers)
    d = _wait(client, auth_headers, r.json()["scan_id"])
    assert d["classification"] != "LEGITIMATE"


def test_failed_scan_recorded(client, auth_headers, monkeypatch):
    import app.detection.pipeline as p

    def boom(db, url):
        raise RuntimeError("simulated failure")
    monkeypatch.setattr(p, "analyze_url", boom)
    r = client.post("/api/scan", json={"url": "https://example.org/"}, headers=auth_headers)
    d = _wait(client, auth_headers, r.json()["scan_id"])
    assert d["status"] == "FAILED" and "simulated failure" in d["error_message"]


def test_scan_list_filters_sort_pagination_and_delete(client, auth_headers):
    for u in ["https://www.alpha-site.com/a", "https://www.beta-site.com/b", "https://www.gamma-site.com/c"]:
        _wait(client, auth_headers, client.post("/api/scan", json={"url": u}, headers=auth_headers).json()["scan_id"])
    r = client.get("/api/scans", params={"q": "beta-site", "page_size": 5}, headers=auth_headers).json()
    assert r["total"] >= 1 and all("beta-site" in s["normalized_url"] for s in r["items"])
    r = client.get("/api/scans", params={"page_size": 2, "page": 1, "sort_by": "domain", "sort_dir": "asc"},
                   headers=auth_headers).json()
    assert len(r["items"]) == 2 and r["pages"] >= 2
    assert r["items"][0]["domain"] <= r["items"][1]["domain"]
    r = client.get("/api/scans", params={"classification": "PHISHING"}, headers=auth_headers).json()
    assert all(s["classification"] == "PHISHING" for s in r["items"])
    assert client.get("/api/scans", params={"classification": "BOGUS"}, headers=auth_headers).status_code == 400
    assert client.get("/api/scans", params={"sort_by": "password"}, headers=auth_headers).status_code == 400
    r = client.get("/api/scans", params={"date_from": "2000-01-01", "date_to": "2000-01-02"},
                   headers=auth_headers).json()
    assert r["total"] == 0
    sid = client.get("/api/scans", headers=auth_headers).json()["items"][0]["id"]
    assert client.delete(f"/api/scan/{sid}", headers=auth_headers).status_code == 200
    assert client.get(f"/api/scan/{sid}", headers=auth_headers).status_code == 404


def test_analytics(client, auth_headers, trained_run):
    o = client.get("/api/analytics/overview", headers=auth_headers).json()
    assert o["total_scans"] >= 1 and set(o["classification_counts"]) == {"PHISHING", "LEGITIMATE",
                                                                          "SUSPICIOUS", "UNKNOWN"}
    s = client.get("/api/analytics/severity", headers=auth_headers).json()
    assert len(s["risk_histogram"]) == 10
    t = client.get("/api/analytics/detection-trends", params={"days": 7}, headers=auth_headers).json()
    assert len(t["series"]) == 7
    m = client.get("/api/analytics/model-performance", headers=auth_headers).json()
    assert m["available"] and len(m["models"]) == 4
    re = client.get("/api/analytics/research-evaluation", headers=auth_headers).json()
    assert re["available"] and len(re["model_comparison"]) == 4
    assert re["unseen_uncertainty"]["metrics"]["coverage"] is not None
    assert re["explainability"]["metrics"]["permutation_importance"]


def test_dataset_upload_and_training_via_api(client, auth_headers, controlled_csv):
    with open(controlled_csv, "rb") as fh:
        r = client.post("/api/datasets/upload", headers=auth_headers,
                        files={"file": ("controlled.csv", fh, "text/csv")}, data={"name": "API controlled"})
    assert r.status_code == 201, r.text
    ds = r.json()
    assert ds["status"] == "VALID" and ds["valid_row_count"] == 600
    assert client.get(f"/api/datasets/{ds['id']}", headers=auth_headers).json()["validation_report"]
    assert any(d["id"] == ds["id"] for d in client.get("/api/datasets", headers=auth_headers).json()["items"])
    bad = client.post("/api/datasets/upload", headers=auth_headers,
                      files={"file": ("x.txt", b"hello", "text/plain")}, data={"name": "bad"})
    assert bad.status_code == 400

    r = client.post("/api/models/train", headers=auth_headers, json={"dataset_id": ds["id"]})
    assert r.status_code == 202
    run_id = r.json()["id"]
    run = client.get(f"/api/models/training-runs/{run_id}", headers=auth_headers).json()
    assert run["status"] == "COMPLETED", run["error_message"]
    models = client.get("/api/models", headers=auth_headers).json()
    assert models["active"]["available"] is True
    ev = client.get("/api/models/evaluation", headers=auth_headers).json()
    assert ev["available"] and ev["training_run_id"] == run_id
    vid = next(v["id"] for v in models["versions"] if v["training_run_id"] == run_id and not v["is_active"])
    a = client.post(f"/api/models/{vid}/activate", headers=auth_headers)
    assert a.status_code == 200 and a.json()["active"]["model_version_id"] == vid


def test_scan_rate_limit(client, auth_headers, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "scan_rate_limit_per_minute", 2)
    limiter.reset()
    codes = [client.post("/api/scan", json={"url": "https://example.com/"}, headers=auth_headers).status_code
             for _ in range(3)]
    assert codes[:2] == [202, 202] and codes[2] == 429


def test_auth_rate_limit(client, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "auth_rate_limit_per_minute", 3)
    limiter.reset()
    codes = [client.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(4)]
    assert codes[-1] == 429
