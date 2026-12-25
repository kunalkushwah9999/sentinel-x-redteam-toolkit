"""Optional, read-only Gemini triage adapter for existing redacted `sxrt` findings.

Defaults strictly to **offline deterministic local triage** (using `remediation_kb`).
Only sends redacted finding summaries (never raw cookies, auth headers, credentials,
or target HTTP bodies) to the Gemini API when ALL three conditions hold:
1. `send_to_gemini=True` (explicit CLI opt-in `--send-to-gemini`).
2. `GEMINI_API_KEY` environment variable is set (never hardcoded or logged).
3. The outbound JSON payload passes the strict secret-leak gate.

Never invents findings, never runs scans, and never promotes `potential` to `verified`.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any

from sxrt.analysis.dedup_cwe_cvss import SEV_ORDER
from sxrt.models import SecurityReport, redact_text, utc_now_iso
from sxrt.reporting.remediation_kb import REMEDIATION_KB

DEFAULT_GEMINI_MODEL = "gemini-2.0-flash"
_SECRET_LEAK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9_]{30,}\b|\bAIza[0-9A-Za-z_-]{30,}\b)"
)


def build_sanitized_prompt_payload(report: SecurityReport) -> tuple[dict[str, Any], list[str]]:
    raw_blob = json.dumps(
        [
            {"rule_id": f.rule_id, "title": f.title, "target": f.target, "description": f.description}
            for f in report.findings[:50]
        ]
    )
    leaks = [m.group(0)[:12] + "..." for m in _SECRET_LEAK_RE.finditer(raw_blob)]
    items = []
    for f in report.findings[:50]:
        items.append(
            {
                "rule_id": redact_text(f.rule_id),
                "severity": f.severity,
                "status": f.status,
                "confidence": f.confidence,
                "cwe": f.cwe,
                "title": redact_text(f.title)[:180],
                "target": redact_text(f.target)[:180],
                "description": redact_text(f.description)[:300],
            }
        )
    instruction = (
        "You are a defensive application security triage reviewer. "
        "Analyze ONLY the supplied findings JSON. Do NOT invent new vulnerabilities, "
        "do NOT propose offensive exploit payloads, and do NOT upgrade 'potential' findings "
        "to 'verified'. For each item, explain the evidence, possible false positives, "
        "safe verification checklist, and remediation priority."
    )
    payload: dict[str, Any] = {
        "contents": [
            {
                "parts": [
                    {
                        "text": instruction + "\n\nFINDINGS_JSON:\n" + json.dumps(items, indent=2)
                    }
                ]
            }
        ],
        "generationConfig": {"temperature": 0.1},
    }
    return payload, leaks


def offline_triage_summary(report: SecurityReport) -> dict[str, Any]:
    ordered = sorted(
        report.findings,
        key=lambda f: (-SEV_ORDER.get(f.severity, 0), f.status != "verified", f.rule_id),
    )
    items = []
    for rank, f in enumerate(ordered, 1):
        kb = REMEDIATION_KB.get((f.cwe or "").upper(), {})
        items.append(
            {
                "rank": rank,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "status_preserved": f.status,
                "confidence": f.confidence,
                "cwe": f.cwe,
                "target": f.target,
                "owasp_ref": kb.get("owasp_ref", "Review OWASP WSTG / API Top 10"),
                "false_positive_checks": list(kb.get("fp_checks") or ([f.false_positive_notes] if f.false_positive_notes else ["Confirm impact on synthetic/authorized records."])),
                "remediation": kb.get("remediation") or f.remediation,
            }
        )
    return {
        "provider": "offline-deterministic",
        "remote_ai_calls": 0,
        "generated_at": utc_now_iso(),
        "source_tool": report.tool,
        "findings_analyzed": len(items),
        "never_auto_promoted_to_verified": True,
        "triage_items": items,
    }


def run_gemini_triage(
    report: SecurityReport,
    *,
    send_to_gemini: bool = False,
    model: str = DEFAULT_GEMINI_MODEL,
    timeout_seconds: float = 20.0,
    opener: Any = None,
) -> dict[str, Any]:
    if not send_to_gemini:
        return offline_triage_summary(report)

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ValueError("GEMINI_API_KEY environment variable is not set (never hardcode API keys).")

    payload, leaks = build_sanitized_prompt_payload(report)
    if leaks:
        raise ValueError(f"Outbound secret-leak gate blocked Gemini upload: {leaks}")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=max(2.0, min(float(timeout_seconds), 60.0))) as resp:
        body = json.loads(resp.read().decode("utf-8"))

    text_out = ""
    candidates = body.get("candidates") or []
    if candidates and isinstance(candidates[0], dict):
        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        text_out = "\n".join(str(p.get("text") or "") for p in parts if isinstance(p, dict)).strip()

    return {
        "provider": "gemini",
        "model": model,
        "remote_ai_calls": 1,
        "generated_at": utc_now_iso(),
        "source_tool": report.tool,
        "findings_sent": min(len(report.findings), 50),
        "never_auto_promoted_to_verified": True,
        "analysis_text": redact_text(text_out),
    }
