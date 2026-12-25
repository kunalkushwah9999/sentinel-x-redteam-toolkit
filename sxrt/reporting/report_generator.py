"""Evidence manifest builder (SHA-256) & redacted Markdown vulnerability report generator."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from sxrt.models import SecurityReport, redact_text, utc_now_iso

_LEAK_CHECK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)


def build_evidence_manifest(paths: list[Path]) -> dict[str, Any]:
    entries = []
    for p in paths:
        data = p.read_bytes()
        entries.append(
            {
                "file": p.name,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return {"generated_at": utc_now_iso(), "artifacts": entries}


def render_markdown_report(report: SecurityReport, manifest: dict[str, Any] | None = None) -> tuple[str, list[str]]:
    summary = report.summary()
    lines = [
        f"# Security Assessment Report — `{report.tool}`",
        "",
        "> **Mode:** Defensive / offline static analysis & report engineering (`no active exploitation performed`).",
        f"> **Target:** `{report.target}` | **Version:** `{report.version}` | **Generated:** `{report.finished_at}`",
        "",
        "## Summary",
        "",
        "| Total | Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {summary['total']} | {summary['critical']} | {summary['high']} | {summary['medium']} | {summary['low']} | {summary['info']} |",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines.append("_No findings reported._")
    else:
        for idx, f in enumerate(report.findings, 1):
            cwe = f" (`{f.cwe}`)" if f.cwe else ""
            lines.extend(
                [
                    f"### {idx}. [{f.severity.upper()}] {f.title}{cwe}",
                    "",
                    f"- **Rule:** `{f.rule_id}` | **Status:** `{f.status}` | **Confidence:** `{f.confidence}` | **Source:** `{f.source_tool}`",
                    f"- **Target:** `{f.target}`",
                    f"- **Description:** {f.description}",
                    f"- **Remediation:** {f.remediation}",
                ]
            )
            if f.false_positive_notes:
                lines.append(f"- **False-positive notes:** {f.false_positive_notes}")
            if f.evidence:
                lines.append(f"- **Evidence (redacted):** `{json.dumps(f.evidence, sort_keys=True)}`")
            lines.append("")

    if report.limitations:
        lines.extend(["## Limitations", ""])
        for lim in report.limitations:
            lines.append(f"- {lim}")
        lines.append("")

    if manifest:
        lines.extend(["## Evidence Integrity Manifest (SHA-256)", "", "| File | Bytes | SHA-256 |", "|---|---:|---|"])
        for art in manifest.get("artifacts") or []:
            lines.append(f"| `{art['file']}` | {art['bytes']} | `{art['sha256']}` |")
        lines.append("")

    rendered = redact_text("\n".join(lines) + "\n")
    leak_hits = [m.group(0)[:12] + "..." for m in _LEAK_CHECK_RE.finditer(rendered)]
    return rendered, leak_hits
