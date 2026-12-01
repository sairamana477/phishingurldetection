"""Threat-intelligence lookups.

Each check returns a dict with ``status`` in:
  match | no_match | unavailable | not_configured | error | disabled
``no_match`` only means *this source* has no record of the URL; it is never
treated as evidence of legitimacy by the decision engine.
"""
from __future__ import annotations

import threading
import time
from urllib.parse import urlsplit

import httpx

from app.config import get_settings

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
PHISHTANK_ENDPOINT = "https://checkurl.phishtank.com/checkurl/"


def _client() -> httpx.Client:
    s = get_settings()
    return httpx.Client(timeout=s.network_timeout_seconds, follow_redirects=False,
                        headers={"User-Agent": "phishtank/phishguard-research"})


def check_google_safe_browsing(url: str, client: httpx.Client | None = None) -> dict:
    s = get_settings()
    if not s.google_safe_browsing_api_key:
        return {"source": "google_safe_browsing", "status": "not_configured",
                "reason": "GOOGLE_SAFE_BROWSING_API_KEY is not set"}
    body = {
        "client": {"clientId": "phishguard-research", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    own = client is None
    client = client or _client()
    start = time.perf_counter()
    try:
        resp = client.post(GSB_ENDPOINT, params={"key": s.google_safe_browsing_api_key}, json=body)
        if resp.status_code != 200:
            return {"source": "google_safe_browsing", "status": "unavailable",
                    "reason": f"HTTP {resp.status_code}"}
        data = resp.json()
        matches = data.get("matches", [])
        return {
            "source": "google_safe_browsing",
            "status": "match" if matches else "no_match",
            "matched": bool(matches),
            "threat_types": sorted({m.get("threatType") for m in matches if m.get("threatType")}),
            "duration_ms": int((time.perf_counter() - start) * 1000),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"source": "google_safe_browsing", "status": "unavailable",
                "reason": exc.__class__.__name__}
    finally:
        if own:
            client.close()


def check_phishtank(url: str, client: httpx.Client | None = None) -> dict:
    s = get_settings()
    if not s.phishtank_enabled:
        return {"source": "phishtank", "status": "disabled", "reason": "PHISHTANK_ENABLED=false"}
    data = {"url": url, "format": "json"}
    if s.phishtank_app_key:
        data["app_key"] = s.phishtank_app_key
    own = client is None
    client = client or _client()
    start = time.perf_counter()
    try:
        resp = client.post(PHISHTANK_ENDPOINT, data=data)
        if resp.status_code != 200:
            return {"source": "phishtank", "status": "unavailable",
                    "reason": f"HTTP {resp.status_code}" + (" (rate limited)" if resp.status_code in (429, 509) else "")}
        payload = resp.json()
        res = payload.get("results", {})
        in_db = bool(res.get("in_database"))
        verified = bool(res.get("verified"))
        valid = bool(res.get("valid"))
        matched = in_db and verified and valid
        return {
            "source": "phishtank",
            "status": "match" if matched else "no_match",
            "matched": matched,
            "in_database": in_db,
            "verified": verified,
            "valid": valid,
            "phish_id": res.get("phish_id"),
            "duration_ms": int((time.perf_counter() - start) * 1000),
            **({"note": "Listed but not verified as an active phish"} if in_db and not matched else {}),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"source": "phishtank", "status": "unavailable", "reason": exc.__class__.__name__}
    finally:
        if own:
            client.close()


class OpenPhishFeed:
    """Locally cached copy of the OpenPhish community feed (public, free for
    non-commercial use). Refreshed at most every ``openphish_refresh_minutes``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._urls: set[str] = set()
        self._hosts: set[str] = set()
        self._loaded_at = 0.0
        self._last_error: str | None = None
        self._failed_at = 0.0  # negative cache: avoid re-downloading on every scan after a failure

    @staticmethod
    def _key(url: str) -> str:
        p = urlsplit(url.strip() if "://" in url else "http://" + url.strip())
        host = (p.hostname or "").lower()
        path = (p.path or "/").rstrip("/") or "/"
        return host + path + (("?" + p.query) if p.query else "")

    def _cache_file(self):
        return get_settings().data_dir / "cache" / "openphish_feed.txt"

    def load_lines(self, lines: list[str]) -> None:
        urls, hosts = set(), set()
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            urls.add(self._key(line))
            try:
                h = urlsplit(line if "://" in line else "http://" + line).hostname
                if h:
                    hosts.add(h.lower())
            except ValueError:
                continue
        self._urls, self._hosts = urls, hosts
        self._loaded_at = time.time()

    def ensure_loaded(self, client: httpx.Client | None = None) -> bool:
        s = get_settings()
        ttl = s.openphish_refresh_minutes * 60
        with self._lock:
            if self._urls and time.time() - self._loaded_at < ttl:
                return True
            cf = self._cache_file()
            if not cf.exists() and time.time() - self._failed_at < 600:
                return False
            if cf.exists() and time.time() - cf.stat().st_mtime < ttl:
                self.load_lines(cf.read_text(encoding="utf-8", errors="ignore").splitlines())
                self._loaded_at = cf.stat().st_mtime
                return True
            own = client is None
            # The feed URL is fixed configuration (not user input), so following a
            # small number of HTTPS redirects for it does not create an SSRF risk.
            client = client or httpx.Client(timeout=s.network_timeout_seconds, follow_redirects=True,
                                            max_redirects=3)
            try:
                resp = client.get(s.openphish_feed_url)
                resp.raise_for_status()
                text = resp.text
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                url_lines = [ln for ln in lines if ln.lower().startswith(("http://", "https://"))]
                if not lines or len(url_lines) < 0.9 * len(lines):
                    raise ValueError(f"endpoint returned non-feed content ({resp.headers.get('content-type')}, "
                                     f"final URL {resp.url})")
                cf.write_text(text, encoding="utf-8")
                self.load_lines(lines)
                self._last_error = None
                return True
            except (httpx.HTTPError, ValueError) as exc:
                if isinstance(exc, httpx.HTTPStatusError):
                    self._last_error = f"HTTP {exc.response.status_code} from {exc.request.url}"
                elif isinstance(exc, ValueError):
                    self._last_error = str(exc)[:200]
                else:
                    self._last_error = exc.__class__.__name__
                self._failed_at = time.time()
                if cf.exists():  # stale cache is better than nothing; feed_age_minutes shows staleness
                    self.load_lines(cf.read_text(encoding="utf-8", errors="ignore").splitlines())
                    self._loaded_at = cf.stat().st_mtime
                    return True
                return False
            finally:
                if own:
                    client.close()

    def check(self, url: str, client: httpx.Client | None = None) -> dict:
        s = get_settings()
        if not s.openphish_enabled:
            return {"source": "openphish", "status": "disabled", "reason": "OPENPHISH_ENABLED=false"}
        if not self.ensure_loaded(client):
            return {"source": "openphish", "status": "unavailable",
                    "reason": f"Feed could not be downloaded ({self._last_error})"}
        key = self._key(url)
        host = (urlsplit(url).hostname or "").lower()
        url_match = key in self._urls
        host_match = host in self._hosts
        feed_age_min = int((time.time() - self._loaded_at) / 60)
        return {
            "source": "openphish",
            "status": "match" if url_match else "no_match",
            "matched": url_match,
            "host_listed": host_match,
            "feed_size": len(self._urls),
            "feed_age_minutes": feed_age_min,
            **({"note": "Hostname appears in the feed with a different URL path"}
               if host_match and not url_match else {}),
        }


openphish_feed = OpenPhishFeed()


def check_all(url: str) -> list[dict]:
    results = []
    for fn in (check_google_safe_browsing, check_phishtank, openphish_feed.check):
        try:
            results.append(fn(url))
        except Exception as exc:  # noqa: BLE001 - one source must never break a scan
            results.append({"source": getattr(fn, "__name__", "unknown"), "status": "error",
                            "reason": exc.__class__.__name__})
    return results
