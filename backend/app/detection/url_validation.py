"""URL validation, normalization and SSRF protection.

All outbound network activity performed by the scanner must go through
``resolve_public_addresses`` so that only globally-routable IP addresses are
contacted. Connections are then *pinned* to the validated IP (see
``network.py``) to defeat DNS rebinding between validation and connection.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import idna

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}

# Hostnames that must never be contacted (cloud metadata / local names).
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
    "kubernetes.default",
    "kubernetes.default.svc",
}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")

# Explicit metadata addresses (also covered by link-local / private checks).
BLOCKED_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
    ipaddress.ip_address("fd00:ec2::254"),
}

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class URLValidationError(ValueError):
    """Raised when a submitted URL is malformed or not allowed."""


class SSRFBlockedError(URLValidationError):
    """Raised when a URL targets a non-public / forbidden destination."""


@dataclass
class NormalizedURL:
    original: str
    normalized: str
    scheme: str
    hostname: str  # ASCII / punycode form
    hostname_unicode: str
    port: int | None
    path: str
    query: str
    has_userinfo: bool
    scheme_inferred: bool
    is_ip_literal: bool
    notes: list[str] = field(default_factory=list)

    @property
    def effective_port(self) -> int:
        return self.port or (443 if self.scheme == "https" else 80)


def parse_ip_literal(host: str) -> ipaddress._BaseAddress | None:
    """Return an IP address if ``host`` is any IP notation (incl. legacy forms
    such as ``2130706433`` or ``0x7f.1`` that ``inet_aton`` accepts)."""
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fx.]+", h) and any(c.isdigit() for c in h):
        try:
            packed = socket.inet_aton(h)
            return ipaddress.ip_address(packed)
        except OSError:
            return None
    return None


def is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None or ip.teredo is not None:
            return False
    if ip in BLOCKED_IPS:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def check_hostname_allowed(hostname: str) -> None:
    h = hostname.lower().rstrip(".")
    if h in BLOCKED_HOSTNAMES or h.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Hostname '{hostname}' is a local or metadata hostname and is not allowed")
    ip = parse_ip_literal(h)
    if ip is not None and not is_public_ip(ip):
        raise SSRFBlockedError(f"Address {ip} is private, loopback, link-local or reserved and is not allowed")
    if ip is None and "." not in h:
        raise URLValidationError("Hostname must be a fully-qualified domain name")


def _encode_host(host: str) -> tuple[str, str]:
    """Return (ascii_host, unicode_host)."""
    host = host.lower().rstrip(".")
    if not host:
        raise URLValidationError("URL has no hostname")
    if parse_ip_literal(host) is not None:
        return host, host
    try:
        ascii_host = idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise URLValidationError(f"Invalid internationalized hostname: {exc}") from exc
    try:
        unicode_host = idna.decode(ascii_host)
    except idna.IDNAError:
        unicode_host = ascii_host
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or any(not _HOST_LABEL.match(lbl) for lbl in labels):
        raise URLValidationError("Hostname contains invalid characters or labels")
    return ascii_host, unicode_host


def normalize_url(raw: str, *, allow_scheme_inference: bool = True) -> NormalizedURL:
    """Validate and normalize a URL without contacting the network."""
    if raw is None:
        raise URLValidationError("URL is required")
    original = raw
    url = raw.strip()
    if not url:
        raise URLValidationError("URL is empty")
    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters")
    if _CONTROL_CHARS.search(url) or " " in url:
        raise URLValidationError("URL contains whitespace or control characters")

    notes: list[str] = []
    scheme_inferred = False
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url) and not re.match(r"^[^:/]+:\d+", url):
            raise URLValidationError("Only http and https URLs are supported")
        if not allow_scheme_inference:
            raise URLValidationError("URL must start with http:// or https://")
        url = "http://" + url
        scheme_inferred = True
        notes.append("No scheme supplied; http:// was assumed for analysis")

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("Only http and https URLs are supported")

    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise URLValidationError(f"Invalid host or port: {exc}") from exc
    if not hostname:
        raise URLValidationError("URL has no hostname")
    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("Invalid port")

    ascii_host, unicode_host = _encode_host(hostname)
    ip = parse_ip_literal(ascii_host)
    is_ip = ip is not None
    if is_ip:
        ascii_host = str(ip)
        unicode_host = ascii_host

    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    has_userinfo = "@" in (parts.netloc or "")
    if has_userinfo:
        notes.append("URL contains embedded user-info ('@' in authority); it is ignored for network access")

    host_for_netloc = f"[{ascii_host}]" if is_ip and ":" in ascii_host else ascii_host
    netloc = host_for_netloc + (f":{port}" if port else "")
    path = parts.path or "/"
    query = parts.query
    normalized = urlunsplit((scheme, netloc, path, query, ""))

    return NormalizedURL(
        original=original,
        normalized=normalized,
        scheme=scheme,
        hostname=ascii_host,
        hostname_unicode=unicode_host,
        port=port,
        path=path,
        query=query,
        has_userinfo=has_userinfo,
        scheme_inferred=scheme_inferred,
        is_ip_literal=is_ip,
        notes=notes,
    )


def validate_submission(raw: str) -> NormalizedURL:
    """Full validation for a URL submitted for scanning (syntax + SSRF rules
    that can be checked without DNS)."""
    n = normalize_url(raw)
    check_hostname_allowed(n.hostname)
    return n


def redact_url_for_storage(n: NormalizedURL, strip_query: bool) -> str:
    """Optionally drop query strings (which may carry tokens/PII) before storage."""
    if not strip_query or not n.query:
        return n.normalized
    netloc = n.hostname + (f":{n.port}" if n.port else "")
    return urlunsplit((n.scheme, netloc, n.path, "", ""))


def resolve_public_addresses(hostname: str, port: int = 443, resolver=None) -> list[str]:
    """Resolve ``hostname`` and ensure *every* resolved address is public.

    Raises SSRFBlockedError if any address is non-public (defends against
    split-horizon / rebinding style answers), URLValidationError if the name
    does not resolve. Returns the list of validated IP strings.
    """
    check_hostname_allowed(hostname)
    ip = parse_ip_literal(hostname)
    if ip is not None:
        return [str(ip)]
    if resolver is None:
        resolver = _system_resolve
    addrs = resolver(hostname, port)
    if not addrs:
        raise URLValidationError(f"Hostname '{hostname}' did not resolve")
    validated: list[str] = []
    for a in addrs:
        ip_obj = ipaddress.ip_address(a)
        if not is_public_ip(ip_obj):
            raise SSRFBlockedError(
                f"Hostname '{hostname}' resolves to non-public address {a}; network inspection blocked"
            )
        if str(ip_obj) not in validated:
            validated.append(str(ip_obj))
    return validated


def _system_resolve(hostname: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise URLValidationError(f"Hostname '{hostname}' did not resolve: {exc}") from exc
    return [info[4][0] for info in infos]
