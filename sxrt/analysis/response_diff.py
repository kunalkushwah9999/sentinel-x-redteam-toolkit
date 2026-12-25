"""Offline HTTP response differential analyzer (baseline vs. variant local fixtures).

Compares two saved JSON/text response snapshots for status changes, header-key deltas,
JSON structural key changes, length deltas, and normalized similarity. Performs zero
network requests and strips cookie/authorization header values before emitting output.
"""

from __future__ import annotations

import difflib
import json
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, redact_text, utc_now_iso

TOOL_NAME = "response_diff"
SENSITIVE_HEADERS = {"set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key"}


def _load_snapshot(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON response snapshot must be an object.")
        return {
            "status": data.get("status"),
            "headers": {str(k).lower(): str(v) for k, v in (data.get("headers") or {}).items()}
            if isinstance(data.get("headers"), dict)
            else {},
            "body": json.dumps(data.get("body"), sort_keys=True)
            if isinstance(data.get("body"), (dict, list))
            else str(data.get("body") or ""),
            "json_body": data.get("body") if isinstance(data.get("body"), (dict, list)) else None,
        }
    return {"status": None, "headers": {}, "body": raw, "json_body": None}


def _collect_json_keys(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.add(full)
            keys.update(_collect_json_keys(v, full))
    elif isinstance(obj, list):
        for item in obj[:20]:
            keys.update(_collect_json_keys(item, f"{prefix}[]"))
    return keys


def diff_responses(baseline_path: Path, variant_path: Path) -> SecurityReport:
    started = utc_now_iso()
    base = _load_snapshot(baseline_path)
    var = _load_snapshot(variant_path)
    target = f"{baseline_path.name} vs {variant_path.name}"
    findings: list[Finding] = []

    if base["status"] != var["status"] and (base["status"] is not None or var["status"] is not None):
        findings.append(
            Finding(
                "DIFF-STATUS-CHANGED",
                f"HTTP status changed from {base['status']} to {var['status']}",
                "info",
                "informational",
                target,
                "Baseline and variant response snapshots returned different status codes.",
                "Review whether the status change reflects expected access/validation behavior.",
                None,
                "high",
                TOOL_NAME,
                evidence={"baseline_status": base["status"], "variant_status": var["status"]},
            )
        )

    b_hdr_keys = set(base["headers"].keys())
    v_hdr_keys = set(var["headers"].keys())
    added_hdrs = sorted(v_hdr_keys - b_hdr_keys)
    removed_hdrs = sorted(b_hdr_keys - v_hdr_keys)
    changed_hdrs = sorted(
        k
        for k in (b_hdr_keys & v_hdr_keys)
        if k not in SENSITIVE_HEADERS and base["headers"][k] != var["headers"][k]
    )
    if added_hdrs or removed_hdrs:
        findings.append(
            Finding(
                "DIFF-HEADERS-CHANGED",
                "Response header keys differ between snapshots",
                "info",
                "informational",
                target,
                f"Added headers: {added_hdrs or 'none'}; removed headers: {removed_hdrs or 'none'}.",
                "Confirm security headers remain consistent across response paths.",
                None,
                "high",
                TOOL_NAME,
                evidence={"added": added_hdrs, "removed": removed_hdrs, "changed_non_sensitive": changed_hdrs},
            )
        )

    b_body = redact_text(base["body"])
    v_body = redact_text(var["body"])
    len_delta = len(v_body) - len(b_body)
    similarity = round(difflib.SequenceMatcher(None, b_body[:4000], v_body[:4000]).ratio(), 4)

    json_added: list[str] = []
    json_removed: list[str] = []
    if base["json_body"] is not None and var["json_body"] is not None:
        bk = _collect_json_keys(base["json_body"])
        vk = _collect_json_keys(var["json_body"])
        json_added = sorted(vk - bk)
        json_removed = sorted(bk - vk)
        if json_added or json_removed:
            findings.append(
                Finding(
                    "DIFF-JSON-SCHEMA-CHANGED",
                    "JSON response keys differ between snapshots",
                    "low",
                    "potential",
                    target,
                    f"Added keys: {json_added[:15] or 'none'}; removed keys: {json_removed[:15] or 'none'}.",
                    "Verify that extra fields do not expose unintended properties across roles or endpoints.",
                    "CWE-200",
                    "medium",
                    TOOL_NAME,
                    evidence={"added_keys": json_added[:30], "removed_keys": json_removed[:30]},
                    false_positive_notes="Schema differences may be expected for error objects or feature flags.",
                )
            )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-response-diff",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "baseline_length": len(b_body),
            "variant_length": len(v_body),
            "length_delta": len_delta,
            "similarity_ratio": similarity,
            "sensitive_header_values_omitted": True,
            "json_keys_added": json_added[:30],
            "json_keys_removed": json_removed[:30],
        },
        limitations=["Offline structural diff of saved local fixtures only; zero network requests or payload generation."],
    )
