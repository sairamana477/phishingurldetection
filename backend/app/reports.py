"""PDF report generation with ReportLab (from stored database data only)."""
from __future__ import annotations

import io
import json
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.detection.features import FEATURE_DESCRIPTIONS

CLASS_COLORS = {"PHISHING": "#c62828", "LEGITIMATE": "#2e7d32", "SUSPICIOUS": "#ef6c00", "UNKNOWN": "#546e7a"}


def _p(text, style):
    return Paragraph(escape(str(text if text is not None else "-")), style)


def _table(rows, col_widths, header=True):
    t = Table(rows, colWidths=col_widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#b0bec5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d1b2a")),
                  ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(style))
    return t


def build_scan_pdf(d: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm,
                            title=f"PhishGuard scan report #{d['id']}")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=8.5, leading=11)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, textColor=colors.HexColor("#0d1b2a"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=11, textColor=colors.HexColor("#0277bd"),
                        spaceBefore=8, spaceAfter=4)
    W = doc.width
    r = d.get("result") or {}
    cls = d.get("classification") or "N/A"
    story = [Paragraph("PhishGuard - URL Scan Report", h1)]
    story.append(Paragraph(
        f'<font color="{CLASS_COLORS.get(cls, "#000")}"><b>Final classification: {escape(cls)}</b></font>', ss["Heading2"]))

    ml = r.get("ml_details") or {}
    summary_rows = [
        ["Scan ID", str(d["id"])],
        ["Original URL", _p(d["original_url"], small)],
        ["Normalized URL", _p(d["normalized_url"], small)],
        ["Domain", d.get("domain")],
        ["Status", d.get("status")],
        ["Risk score (combined)", "-" if r.get("risk_score") is None else f"{r['risk_score']:.3f}"],
        ["Model prediction", r.get("ml_prediction") or "ML model unavailable"],
        ["Model phishing score", "-" if r.get("ml_probability") is None else f"{r['ml_probability']:.3f}"],
        ["Model confidence", "-" if r.get("ml_confidence") is None else f"{r['ml_confidence']:.3f}"],
        ["Model version", (d.get("model_version") or {}).get("version") or ml.get("model_version") or "-"],
        ["Scan timestamp (UTC)", d.get("created_at")],
        ["Execution duration", f"{d['duration_ms']} ms" if d.get("duration_ms") is not None else "-"],
    ]
    story.append(_table(summary_rows, [45 * mm, W - 45 * mm], header=False))

    expl = r.get("explanation") or {}
    story.append(Paragraph("Explanation", h2))
    story.append(_p(expl.get("summary"), body))
    if expl.get("rules_fired"):
        story.append(Spacer(1, 3))
        story.append(_p("Decision rules: " + " | ".join(expl["rules_fired"]), small))
    story.append(_p(expl.get("confidence_note"), small))

    story.append(Paragraph("Detection layers", h2))
    rows = [["Layer", "Status", "Verdict", "Score", "Summary"]]
    for l in d.get("layers", []):
        rows.append([l["layer"], l["status"], l["verdict"], "-" if l["score"] is None else f"{l['score']:.2f}",
                     _p(l.get("summary"), small)])
    story.append(_table(rows, [22 * mm, 22 * mm, 20 * mm, 14 * mm, W - 78 * mm]))

    if expl.get("top_features"):
        story.append(Paragraph("Most influential features (model attribution)", h2))
        rows = [["Feature", "Value", "Typical", "Contribution", "Direction"]]
        for f in expl["top_features"][:10]:
            rows.append([_p(f.get("description"), small), f"{f['value']:.3g}", f"{f['typical_value']:.3g}",
                         f"{f['contribution']:+.3f}", f["direction"].replace("_", " ")])
        story.append(_table(rows, [60 * mm, 20 * mm, 20 * mm, 25 * mm, W - 125 * mm]))

    warnings = r.get("warnings") or []
    story.append(Paragraph("Warnings", h2))
    if warnings:
        for w in warnings:
            story.append(_p("- " + w, body))
    else:
        story.append(_p("No warnings recorded.", body))

    da = d.get("domain_analysis") or {}
    story.append(Paragraph("DNS and domain analysis", h2))
    dns = da.get("dns") or {}
    rdap = da.get("rdap") or {}
    tls = da.get("tls") or {}
    http = da.get("http") or {}
    recs = dns.get("records") or {}
    rows = [
        ["Hostname", da.get("hostname")],
        ["Registered domain", da.get("registered_domain")],
        ["DNS status", da.get("dns_status")],
        ["A / AAAA", _p(", ".join((recs.get("A") or []) + (recs.get("AAAA") or [])) or "-", small)],
        ["CNAME", _p(", ".join(recs.get("CNAME") or []) or "-", small)],
        ["MX", _p(", ".join(recs.get("MX") or []) or "-", small)],
        ["NS", _p(", ".join(recs.get("NS") or []) or "-", small)],
        ["RDAP status", da.get("rdap_status")],
        ["Registration date", rdap.get("registration_date") or "-"],
        ["Domain age (days)", "-" if da.get("domain_age_days") is None else str(da["domain_age_days"])],
        ["Registrar", _p(rdap.get("registrar") or "-", small)],
        ["TLS status", da.get("tls_status")],
        ["Certificate issuer", _p(tls.get("issuer_org") or tls.get("issuer_cn") or "-", small)],
        ["Certificate valid", "-" if tls.get("certificate_valid") is None else str(tls["certificate_valid"])],
        ["Certificate age (days)", "-" if tls.get("certificate_age_days") is None else str(tls["certificate_age_days"])],
        ["HTTP inspection", da.get("http_status")],
        ["Final URL", _p(http.get("final_url") or "-", small)],
        ["Redirects", "-" if http.get("redirect_count") is None else str(http["redirect_count"])],
    ]
    story.append(_table(rows, [45 * mm, W - 45 * mm], header=False))

    story.append(Paragraph("Threat intelligence", h2))
    rows = [["Source", "Status", "Details"]]
    for t in d.get("threat_intel", []):
        det = t.get("details") or {}
        info = det.get("reason") or det.get("note") or (
            f"threat types: {', '.join(det.get('threat_types', []))}" if det.get("threat_types") else "")
        rows.append([t["source"], t["status"], _p(info or "-", small)])
    story.append(_table(rows, [45 * mm, 30 * mm, W - 75 * mm]))
    story.append(_p("A 'no_match' result means the source has no record; it is not proof of legitimacy. "
                    "'unavailable' / 'not_configured' sources were not counted as clean.", small))

    feats = (d.get("features") or {}).get("values") or {}
    if feats:
        story.append(Paragraph("Extracted URL features", h2))
        items = list(feats.items())
        rows = [["Feature", "Value", "Feature", "Value"]]
        half = (len(items) + 1) // 2
        for i in range(half):
            a = items[i]
            b = items[i + half] if i + half < len(items) else ("", "")
            rows.append([_p(FEATURE_DESCRIPTIONS.get(a[0], a[0]), small), f"{a[1]:.4g}" if a[1] != "" else "",
                         _p(FEATURE_DESCRIPTIONS.get(b[0], b[0]), small), f"{b[1]:.4g}" if b[1] != "" else ""])
        story.append(_table(rows, [W * 0.35, W * 0.15, W * 0.35, W * 0.15]))

    story.append(Spacer(1, 8))
    story.append(_p("Generated from stored scan data. Classifications are automated assessments with "
                    "documented limitations and should not be the sole basis for security decisions.", small))
    doc.build(story)
    return buf.getvalue()


def scan_json_bytes(d: dict) -> bytes:
    return json.dumps(d, indent=2, default=str).encode("utf-8")
