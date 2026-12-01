"""RDAP domain registration lookup (via the IANA RDAP bootstrap registry)."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone

import httpx

from app.config import get_settings

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_BOOTSTRAP_TTL = 24 * 3600
_lock = threading.Lock()
_bootstrap: dict | None = None
_bootstrap_loaded_at = 0.0


def _cache_file():
    return get_settings().data_dir / "cache" / "rdap_bootstrap.json"


def _load_bootstrap(client: httpx.Client) -> dict[str, list[str]]:
    """Return mapping tld -> list of RDAP base URLs (cached on disk for 24h)."""
    global _bootstrap, _bootstrap_loaded_at
    with _lock:
        now = time.time()
        if _bootstrap is not None and now - _bootstrap_loaded_at < _BOOTSTRAP_TTL:
            return _bootstrap
        cf = _cache_file()
        raw = None
        if cf.exists() and now - cf.stat().st_mtime < _BOOTSTRAP_TTL:
            raw = json.loads(cf.read_text(encoding="utf-8"))
        else:
            try:
                resp = client.get(IANA_BOOTSTRAP_URL)
                resp.raise_for_status()
                raw = resp.json()
                cf.write_text(json.dumps(raw), encoding="utf-8")
            except (httpx.HTTPError, ValueError):
                if cf.exists():
                    raw = json.loads(cf.read_text(encoding="utf-8"))
                else:
                    raise
        mapping: dict[str, list[str]] = {}
        for entry in raw.get("services", []):
            tlds, urls = entry[0], entry[1]
            https_urls = [u for u in urls if u.startswith("https://")] or urls
            for t in tlds:
                mapping[t.lower()] = https_urls
        _bootstrap = mapping
        _bootstrap_loaded_at = now
        return mapping


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        v = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def parse_rdap_response(data: dict) -> dict:
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
    registered = _parse_date(events.get("registration"))
    expires = _parse_date(events.get("expiration"))
    updated = _parse_date(events.get("last changed") or events.get("last update of RDAP database"))
    registrar = None
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and item and item[0] == "fn":
                        registrar = item[3]
            registrar = registrar or ent.get("handle")
    now = datetime.now(timezone.utc)
    age_days = (now - registered).days if registered else None
    if age_days is not None and age_days < 0:
        age_days = None  # inconsistent data: do not report
    return {
        "domain": data.get("ldhName", "").lower() or None,
        "registration_date": registered.isoformat() if registered else None,
        "expiration_date": expires.isoformat() if expires else None,
        "last_changed": updated.isoformat() if updated else None,
        "domain_age_days": age_days,
        "days_until_expiry": (expires - now).days if expires else None,
        "registrar": registrar,
        "status": data.get("status", []),
        "nameservers": [ns.get("ldhName", "").lower() for ns in data.get("nameservers", []) or []
                        if isinstance(ns, dict)],
    }


def lookup_rdap(registered_domain: str, tld: str, client: httpx.Client | None = None) -> dict:
    """Return {status, ...}. status in completed|not_found|unsupported_tld|unavailable|skipped."""
    start = time.perf_counter()
    s = get_settings()
    if not s.enable_rdap:
        return {"status": "skipped", "reason": "RDAP disabled in configuration"}
    if not registered_domain or not tld:
        return {"status": "skipped", "reason": "No registrable domain (IP address or unknown suffix)"}
    own = client is None
    client = client or httpx.Client(timeout=s.network_timeout_seconds, follow_redirects=True,
                                    max_redirects=3,
                                    headers={"Accept": "application/rdap+json",
                                             "User-Agent": "PhishGuard-Research-Scanner/1.0"})
    try:
        try:
            mapping = _load_bootstrap(client)
        except (httpx.HTTPError, ValueError) as exc:
            return {"status": "unavailable", "reason": f"RDAP bootstrap unavailable: {exc.__class__.__name__}"}
        top = tld.split(".")[-1].lower()
        bases = mapping.get(tld.lower()) or mapping.get(top)
        if not bases:
            return {"status": "unsupported_tld",
                    "reason": f"No RDAP service registered with IANA for '.{top}'"}
        last_err = None
        for base in bases:
            url = base.rstrip("/") + "/domain/" + registered_domain
            try:
                resp = client.get(url)
            except httpx.HTTPError as exc:
                last_err = exc.__class__.__name__
                continue
            if resp.status_code == 404:
                return {"status": "not_found", "server": base,
                        "reason": "Registry reports the domain is not registered",
                        "duration_ms": int((time.perf_counter() - start) * 1000)}
            if resp.status_code != 200:
                last_err = f"HTTP {resp.status_code}"
                continue
            try:
                parsed = parse_rdap_response(resp.json())
            except ValueError:
                last_err = "Invalid JSON"
                continue
            parsed.update(status="completed", server=base,
                          duration_ms=int((time.perf_counter() - start) * 1000))
            return parsed
        return {"status": "unavailable", "reason": f"RDAP query failed: {last_err}",
                "duration_ms": int((time.perf_counter() - start) * 1000)}
    finally:
        if own:
            client.close()
