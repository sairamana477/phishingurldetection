"""SSRF-safe active network inspection: TLS certificate and HTTP redirect chain.

Safety properties:
* Destination hostnames are resolved once and *every* address must be public
  (``resolve_public_addresses``); the connection is then made directly to the
  validated IP (DNS pinning) so a second, different DNS answer cannot redirect
  the connection to an internal address (DNS rebinding).
* Redirects are never followed automatically; each Location is re-validated.
* Response bodies are streamed and truncated to ``max_response_bytes``; HTML
  is only scanned with regular expressions - no rendering, no script execution.
"""
from __future__ import annotations

import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from app.config import get_settings
from app.detection.features import registered_domain
from app.detection.url_validation import (
    SSRFBlockedError,
    URLValidationError,
    normalize_url,
    resolve_public_addresses,
)

USER_AGENT = "Mozilla/5.0 (compatible; PhishGuard-Research-Scanner/1.0)"


def _name_attr(name: x509.Name, oid) -> str | None:
    try:
        attrs = name.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else None
    except Exception:  # noqa: BLE001
        return None


def parse_certificate(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "subject_cn": _name_attr(cert.subject, NameOID.COMMON_NAME),
        "subject_org": _name_attr(cert.subject, NameOID.ORGANIZATION_NAME),
        "issuer_cn": _name_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "certificate_age_days": (now - nb).days,
        "days_until_expiry": (na - now).days,
        "expired": now > na,
        "not_yet_valid": now < nb,
        "self_signed": cert.issuer == cert.subject,
        "san_count": len(sans),
        "san_sample": sans[:15],
        "serial_number": format(cert.serial_number, "x"),
        "signature_algorithm": getattr(cert.signature_hash_algorithm, "name", None),
    }


def analyze_tls(hostname: str, port: int, scheme: str, resolver=None) -> dict:
    """Retrieve and analyze the server certificate (no HTTP request is sent)."""
    s = get_settings()
    start = time.perf_counter()
    if not s.enable_tls_analysis:
        return {"status": "skipped", "reason": "TLS analysis disabled in configuration"}
    if scheme != "https":
        return {"status": "not_applicable", "reason": "URL does not use HTTPS"}
    try:
        ips = resolve_public_addresses(hostname, port, resolver=resolver)
    except SSRFBlockedError as exc:
        return {"status": "blocked", "reason": str(exc)}
    except URLValidationError as exc:
        return {"status": "unreachable", "reason": str(exc)}

    ip = ips[0]
    result: dict = {"connected_ip": ip}
    verify_error = None
    der = None
    tls_version = cipher = None
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=s.network_timeout_seconds) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
                    der = tls.getpeercert(binary_form=True)
                    tls_version = tls.version()
                    c = tls.cipher()
                    cipher = c[0] if c else None
            break
        except ssl.SSLCertVerificationError as exc:
            verify_error = exc.verify_message or str(exc)
            continue
        except (ssl.SSLError, OSError) as exc:
            return {"status": "unreachable", "connected_ip": ip,
                    "reason": f"TLS connection failed: {exc.__class__.__name__}: {exc}"[:300],
                    "duration_ms": int((time.perf_counter() - start) * 1000)}
    if der is None:
        return {"status": "unreachable", "connected_ip": ip, "reason": "No certificate received"}
    try:
        result.update(parse_certificate(der))
    except ValueError as exc:
        return {"status": "error", "reason": f"Could not parse certificate: {exc}"}
    result.update(
        status="completed",
        certificate_valid=verify_error is None,
        verification_error=verify_error,
        tls_version=tls_version,
        cipher=cipher,
        duration_ms=int((time.perf_counter() - start) * 1000),
    )
    return result


_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
_FORM_ACTION = re.compile(r"<form[^>]*action\s*=\s*[\"']([^\"']*)[\"']", re.I)
_META_REFRESH = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh[^>]*content\s*=\s*[\"']([^\"']*)", re.I)
_IFRAME = re.compile(r"<iframe\b", re.I)


def _inspect_html(body: str, page_url: str) -> dict:
    title_m = _TITLE.search(body)
    page_domain = registered_domain(page_url)
    external_actions = []
    for action in _FORM_ACTION.findall(body):
        if action.startswith(("http://", "https://", "//")):
            target = urljoin(page_url, action)
            if registered_domain(target) != page_domain:
                external_actions.append(target[:200])
    meta = _META_REFRESH.search(body)
    return {
        "title": re.sub(r"\s+", " ", title_m.group(1)).strip()[:200] if title_m else None,
        "password_inputs": len(_PASSWORD_INPUT.findall(body)),
        "forms": len(_FORM_ACTION.findall(body)),
        "external_form_actions": external_actions[:5],
        "meta_refresh": meta.group(1)[:200] if meta else None,
        "iframes": len(_IFRAME.findall(body)),
    }


def inspect_http(url: str, resolver=None, transport: httpx.BaseTransport | None = None) -> dict:
    """Fetch the URL with strict SSRF controls and record the redirect chain."""
    s = get_settings()
    start = time.perf_counter()
    if not s.enable_http_inspection:
        return {"status": "skipped", "reason": "HTTP inspection disabled in configuration"}

    chain: list[dict] = []
    current = url
    client = httpx.Client(
        timeout=httpx.Timeout(s.network_timeout_seconds),
        follow_redirects=False,
        transport=transport,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"},
    )
    try:
        for hop in range(s.max_redirects + 1):
            try:
                n = normalize_url(current, allow_scheme_inference=False)
                ips = resolve_public_addresses(n.hostname, n.effective_port, resolver=resolver)
            except SSRFBlockedError as exc:
                return {"status": "blocked", "reason": str(exc), "redirect_chain": chain,
                        "duration_ms": int((time.perf_counter() - start) * 1000)}
            except URLValidationError as exc:
                status = "unreachable" if hop == 0 else "redirect_invalid"
                return {"status": status, "reason": str(exc), "redirect_chain": chain,
                        "duration_ms": int((time.perf_counter() - start) * 1000)}

            ip = ips[0]
            host_for_url = f"[{ip}]" if ":" in ip else ip
            port_part = f":{n.port}" if n.port else ""
            target = f"{n.scheme}://{host_for_url}{port_part}{n.path}" + (f"?{n.query}" if n.query else "")
            host_header = n.hostname + port_part
            extensions = {"sni_hostname": n.hostname} if n.scheme == "https" else {}
            try:
                req = client.build_request("GET", target, headers={"Host": host_header},
                                           extensions=extensions)
                resp = client.send(req, stream=True)
            except httpx.HTTPError as exc:
                return {"status": "unreachable" if hop == 0 else "redirect_unreachable",
                        "reason": f"{exc.__class__.__name__}: {exc}"[:300],
                        "redirect_chain": chain,
                        "duration_ms": int((time.perf_counter() - start) * 1000)}
            try:
                entry = {"url": n.normalized, "status_code": resp.status_code, "ip": ip}
                chain.append(entry)
                if resp.is_redirect and "location" in resp.headers:
                    if hop >= s.max_redirects:
                        return {"status": "too_many_redirects", "redirect_chain": chain,
                                "reason": f"Exceeded {s.max_redirects} redirects",
                                "duration_ms": int((time.perf_counter() - start) * 1000)}
                    current = urljoin(n.normalized, resp.headers["location"])
                    continue

                ctype = resp.headers.get("content-type", "")
                body_info: dict = {}
                received = 0
                if "html" in ctype.lower():
                    buf = bytearray()
                    for chunk in resp.iter_bytes():
                        buf.extend(chunk)
                        received = len(buf)
                        if received >= s.max_response_bytes:
                            break
                    text = bytes(buf[: s.max_response_bytes]).decode(resp.encoding or "utf-8", "replace")
                    body_info = _inspect_html(text, n.normalized)
                final_domain = registered_domain(n.normalized)
                origin_domain = registered_domain(url)
                return {
                    "status": "completed",
                    "final_url": n.normalized,
                    "final_status_code": resp.status_code,
                    "redirect_count": len(chain) - 1,
                    "redirect_chain": chain,
                    "cross_domain_redirect": final_domain != origin_domain,
                    "final_domain": final_domain,
                    "content_type": ctype[:100],
                    "bytes_inspected": min(received, s.max_response_bytes),
                    "server": resp.headers.get("server", "")[:100] or None,
                    "html": body_info or None,
                    "duration_ms": int((time.perf_counter() - start) * 1000),
                }
            finally:
                resp.close()
        return {"status": "too_many_redirects", "redirect_chain": chain}
    finally:
        client.close()


def safe_redirect_target(base_url: str, location: str, resolver=None) -> str:
    """Validate a redirect destination (used by tests and the inspector)."""
    target = urljoin(base_url, location)
    n = normalize_url(target, allow_scheme_inference=False)
    resolve_public_addresses(n.hostname, n.effective_port, resolver=resolver)
    return n.normalized


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()
