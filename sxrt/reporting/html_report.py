"""Self-contained, XSS-escaped, CSP-locked HTML report renderer (zero inline JS)."""

from __future__ import annotations

import html
import json
import re
from typing import Any

from sxrt.models import SecurityReport, redact_text

_LEAK_CHECK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)
_SEV_COLOR = {
    "critical": "#991b1b",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#475569",
}


def render_html_report(report: SecurityReport, manifest: dict[str, Any] | None = None) -> tuple[str, list[str]]:
    esc = html.escape
    summary = report.summary()
    rows: list[str] = []
    for idx, f in enumerate(report.findings, 1):
        sev_bg = _SEV_COLOR.get(f.severity, "#475569")
        cwe_cell = esc(f.cwe or "-")
        ev_text = redact_text(json.dumps(f.evidence, sort_keys=True)) if f.evidence else ""
        ev_html = f"<div class='meta'><strong>Evidence (redacted):</strong> <code>{esc(ev_text)}</code></div>" if ev_text else ""
        fp_html = f"<div class='meta'><strong>FP notes:</strong> {esc(redact_text(f.false_positive_notes))}</div>" if f.false_positive_notes else ""
        rows.append(
            "<tr>"
            f"<td>{idx}</td>"
            f"<td><span class='badge' style='background:{sev_bg}'>{esc(f.severity.upper())}</span></td>"
            f"<td><code>{esc(f.status)}</code></td>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td>{cwe_cell}</td>"
            "<td>"
            f"<div class='title'>{esc(redact_text(f.title))}</div>"
            f"<div class='meta'><strong>Target:</strong> <code>{esc(redact_text(f.target))}</code> | <strong>Source:</strong> {esc(f.source_tool)} | <strong>Confidence:</strong> {esc(f.confidence)}</div>"
            f"<div class='desc'>{esc(redact_text(f.description))}</div>"
            f"<div class='meta'><strong>Remediation:</strong> {esc(redact_text(f.remediation))}</div>"
            f"{fp_html}{ev_html}"
            "</td>"
            "</tr>"
        )

    findings_block = (
        "<table><thead><tr><th>#</th><th>Severity</th><th>Status</th><th>Rule</th><th>CWE</th><th>Details</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        if rows
        else "<p class='empty'>No findings reported.</p>"
    )

    lim_block = ""
    if report.limitations:
        items = "".join(f"<li>{esc(redact_text(lim))}</li>" for lim in report.limitations)
        lim_block = f"<section><h2>Limitations</h2><ul>{items}</ul></section>"

    man_block = ""
    if manifest:
        mrows = "".join(
            f"<tr><td><code>{esc(str(a['file']))}</code></td><td>{int(a['bytes'])}</td><td><code>{esc(str(a['sha256']))}</code></td></tr>"
            for a in (manifest.get("artifacts") or [])
        )
        man_block = (
            "<section><h2>Evidence Integrity Manifest (SHA-256)</h2>"
            "<table><thead><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr></thead>"
            f"<tbody>{mrows}</tbody></table></section>"
        )

    cards = "".join(
        f"<div class='card'><div class='num'>{summary[k]}</div><div class='lbl'>{esc(k.upper())}</div></div>"
        for k in ("total", "critical", "high", "medium", "low", "info")
    )

    doc = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>SENTINEL-X Report — {esc(report.tool)}</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;margin:2rem;color:#0f172a;background:#f8fafc;line-height:1.45}"
        "h1,h2{margin:.2rem 0 .6rem} .notice{background:#eff6ff;border-left:4px solid #2563eb;padding:.75rem 1rem;margin:1rem 0}"
        ".cards{display:flex;gap:.75rem;flex-wrap:wrap;margin:1rem 0}"
        ".card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:.6rem 1rem;min-width:90px;text-align:center}"
        ".num{font-size:1.4rem;font-weight:700}.lbl{font-size:.75rem;color:#475569}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #cbd5e1;margin-top:.75rem}"
        "th,td{border:1px solid #e2e8f0;padding:.55rem;vertical-align:top;text-align:left;font-size:.9rem}"
        "th{background:#f1f5f9}.badge{color:#fff;padding:.15rem .45rem;border-radius:4px;font-size:.75rem;font-weight:600}"
        ".title{font-weight:600;margin-bottom:.25rem}.meta{font-size:.82rem;color:#334155;margin-top:.2rem}"
        ".desc{margin-top:.25rem}code{background:#f1f5f9;padding:.05rem .25rem;border-radius:3px;word-break:break-all}"
        ".empty{padding:1rem;background:#fff;border:1px solid #cbd5e1}"
        "</style></head><body>"
        f"<h1>Security Assessment Report — <code>{esc(report.tool)}</code></h1>"
        "<div class='notice'><strong>Mode:</strong> Defensive / offline static analysis &amp; report engineering "
        "(no active exploitation performed). "
        f"<strong>Target:</strong> <code>{esc(redact_text(report.target))}</code> | "
        f"<strong>Version:</strong> <code>{esc(report.version)}</code> | "
        f"<strong>Generated:</strong> <code>{esc(report.finished_at)}</code></div>"
        f"<section><h2>Summary</h2><div class='cards'>{cards}</div></section>"
        f"<section><h2>Findings</h2>{findings_block}</section>"
        f"{lim_block}{man_block}"
        "</body></html>\n"
    )
    leak_hits = [m.group(0)[:12] + "..." for m in _LEAK_CHECK_RE.finditer(doc)]
    return doc, leak_hits
