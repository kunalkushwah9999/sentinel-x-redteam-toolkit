"""Executive summary & honest status-breakdown report builder (Markdown & JSON)."""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from sxrt.analysis.dedup_cwe_cvss import CWE_FAMILIES
from sxrt.models import SecurityReport, redact_text, utc_now_iso

_LEAK_CHECK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)


def build_executive_summary(report: SecurityReport) -> dict[str, Any]:
    sev_counts = report.summary()
    status_counts = Counter(f.status for f in report.findings)
    cwe_counts = Counter(CWE_FAMILIES.get(f.cwe or "", "Other / Unmapped") for f in report.findings)
    source_counts = Counter(f.source_tool for f in report.findings)
    verified_only = status_counts.get("verified", 0)
    needs_review = status_counts.get("potential", 0) + status_counts.get("needs_manual_verification", 0)

    return {
        "generated_at": utc_now_iso(),
        "source_report_tool": report.tool,
        "mode": report.mode,
        "target": redact_text(report.target),
        "severity_summary": sev_counts,
        "status_breakdown": dict(status_counts),
        "verified_count": verified_only,
        "unverified_requiring_review": needs_review,
        "top_cwe_families": dict(cwe_counts.most_common(10)),
        "source_tools": dict(source_counts),
        "remediation_roadmap": [
            {"priority": "Immediate", "scope": "Confirmed `verified` Critical/High findings only", "count": sum(1 for f in report.findings if f.status == "verified" and f.severity in {"critical", "high"})},
            {"priority": "Short-term", "scope": "`lab_verified` and manually reviewed Medium/High items", "count": sum(1 for f in report.findings if f.status in {"lab_verified", "needs_manual_verification"} and f.severity in {"critical", "high", "medium"})},
            {"priority": "Triage Queue", "scope": "Unverified `potential` automated alerts requiring human review", "count": status_counts.get("potential", 0)},
        ],
    }


def render_executive_report(report: SecurityReport, fmt: str = "markdown") -> tuple[str, list[str]]:
    data = build_executive_summary(report)
    if fmt == "json":
        rendered = redact_text(json.dumps(data, indent=2) + "\n")
    else:
        s = data["severity_summary"]
        lines = [
            f"# Executive Security Summary — `{data['source_report_tool']}`",
            "",
            f"> **Mode:** `{data['mode']}` | **Target:** `{data['target']}` | **Generated:** `{data['generated_at']}`",
            "> **Status Honesty Notice:** Only `verified` findings are confirmed; `potential` and `needs_manual_verification` items require human validation.",
            "",
            "## Severity Overview",
            "",
            "| Total | Critical | High | Medium | Low | Info |",
            "|---:|---:|---:|---:|---:|---:|",
            f"| {s['total']} | {s['critical']} | {s['high']} | {s['medium']} | {s['low']} | {s['info']} |",
            "",
            "## Verification Status Breakdown",
            "",
            "| Status | Count |",
            "|---|---:|",
        ]
        for k, v in sorted(data["status_breakdown"].items()):
            lines.append(f"| `{k}` | {v} |")
        if not data["status_breakdown"]:
            lines.append("| *(none)* | 0 |")

        lines.extend(["", "## Remediation Roadmap", "", "| Priority | Scope | Count |", "|---|---|---:|"])
        for row in data["remediation_roadmap"]:
            lines.append(f"| **{row['priority']}** | {row['scope']} | {row['count']} |")

        if data["top_cwe_families"]:
            lines.extend(["", "## Top CWE Families", "", "| Family | Count |", "|---|---:|"])
            for fam, cnt in data["top_cwe_families"].items():
                lines.append(f"| {fam} | {cnt} |")
        lines.append("")
        rendered = redact_text("\n".join(lines) + "\n")

    leaks = [m.group(0)[:12] + "..." for m in _LEAK_CHECK_RE.finditer(rendered)]
    return rendered, leaks
