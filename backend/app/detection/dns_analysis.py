"""DNS analysis using dnspython (A, AAAA, CNAME, MX, NS)."""
from __future__ import annotations

import ipaddress
import time

import dns.exception
import dns.resolver

from app.config import get_settings
from app.detection.url_validation import is_public_ip, parse_ip_literal

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS")


def _make_resolver() -> dns.resolver.Resolver:
    s = get_settings()
    r = dns.resolver.Resolver()
    r.timeout = s.dns_timeout_seconds
    r.lifetime = s.dns_timeout_seconds
    return r


def analyze_dns(hostname: str, registered_domain: str | None = None, resolver=None) -> dict:
    """Query DNS records. Returns a dict with ``status`` in
    {completed, nxdomain, no_records, unavailable, skipped} and the records.

    ``unavailable`` means the resolver could not answer (timeout / network);
    it is *not* evidence about the domain.
    """
    start = time.perf_counter()
    if parse_ip_literal(hostname) is not None:
        return {"status": "skipped", "reason": "Hostname is an IP literal; DNS lookup not applicable",
                "records": {}, "duration_ms": 0}

    resolver = resolver or _make_resolver()
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    nxdomain = False
    answered_any = False

    for rtype in RECORD_TYPES:
        # MX / NS are properties of the registered domain, not the host.
        qname = registered_domain if rtype in ("MX", "NS") and registered_domain else hostname
        try:
            ans = resolver.resolve(qname, rtype, raise_on_no_answer=False)
            answered_any = True
            if ans.rrset is None:
                records[rtype] = []
                continue
            vals = []
            for rr in ans.rrset:
                if rtype == "MX":
                    vals.append(f"{rr.preference} {str(rr.exchange).rstrip('.')}")
                elif rtype in ("CNAME", "NS"):
                    vals.append(str(rr.target).rstrip("."))
                else:
                    vals.append(rr.to_text())
            records[rtype] = vals
            if rtype in ("A", "AAAA") and ans.rrset is not None:
                records.setdefault("ttl", [])
                records["ttl"].append(f"{rtype}:{ans.rrset.ttl}")
        except dns.resolver.NXDOMAIN:
            if rtype in ("A", "AAAA", "CNAME"):
                nxdomain = True
            records[rtype] = []
            answered_any = True
        except dns.resolver.NoNameservers as exc:
            errors[rtype] = f"No nameservers could answer: {exc.__class__.__name__}"
        except dns.exception.Timeout:
            errors[rtype] = "Timeout"
        except dns.exception.DNSException as exc:
            errors[rtype] = exc.__class__.__name__

    ips = records.get("A", []) + records.get("AAAA", [])
    non_public = [ip for ip in ips if not is_public_ip(ipaddress.ip_address(ip))]
    duration = int((time.perf_counter() - start) * 1000)

    if not answered_any:
        status = "unavailable"
    elif nxdomain and not ips:
        status = "nxdomain"
    elif not ips:
        status = "no_records"
    else:
        status = "completed"

    return {
        "status": status,
        "records": {k: v for k, v in records.items()},
        "resolved_ips": ips,
        "non_public_ips": non_public,
        "has_mx": bool(records.get("MX")),
        "nameserver_count": len(records.get("NS", [])),
        "cname_chain": records.get("CNAME", []),
        "errors": errors,
        "duration_ms": duration,
    }
