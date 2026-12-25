"""Formula-injection-safe, redacted CSV exporter for `sxrt` SecurityReport findings."""

from __future__ import annotations

import csv
import io
import json
import re

from sxrt.models import SecurityReport, redact_text

CSV_COLUMNS = (
    "rule_id",
    "severity",
    "status",
    "confidence",
    "cwe",
    "vuln_class",
    "title",
    "target",
    "parameter",
    "detection_method",
    "cvss_vector",
    "source_tool",
    "description",
    "remediation",
    "false_positive_notes",
    "evidence_redacted",
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_LEAK_CHECK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)


def neutralize_csv_cell(value: object) -> str:
    text = redact_text("" if value is None else str(value))
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def render_csv_report(report: SecurityReport) -> tuple[str, list[str]]:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for f in report.findings:
        ev_str = json.dumps(f.evidence, sort_keys=True) if f.evidence else ""
        writer.writerow(
            [
                neutralize_csv_cell(f.rule_id),
                neutralize_csv_cell(f.severity),
                neutralize_csv_cell(f.status),
                neutralize_csv_cell(f.confidence),
                neutralize_csv_cell(f.cwe or ""),
                neutralize_csv_cell(f.vuln_class),
                neutralize_csv_cell(f.title),
                neutralize_csv_cell(f.target),
                neutralize_csv_cell(f.parameter or ""),
                neutralize_csv_cell(f.detection_method),
                neutralize_csv_cell(f.cvss_vector or ""),
                neutralize_csv_cell(f.source_tool),
                neutralize_csv_cell(f.description),
                neutralize_csv_cell(f.remediation),
                neutralize_csv_cell(f.false_positive_notes),
                neutralize_csv_cell(ev_str),
            ]
        )
    rendered = buf.getvalue()
    leaks = [m.group(0)[:12] + "..." for m in _LEAK_CHECK_RE.finditer(rendered)]
    return rendered, leaks
