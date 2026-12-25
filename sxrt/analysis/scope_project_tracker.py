"""Scope-policy governance validator & assessment project finding-lifecycle tracker."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "scope_project_tracker"
VALID_LIFECYCLE = {"open", "triaged", "remediation", "retest", "closed", "false_positive"}


def validate_scope_policy(policy: dict[str, Any], target: str) -> SecurityReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    if not policy.get("authorization_ref") and not policy.get("program_url"):
        findings.append(Finding("SCOPE-NO-AUTH-REF", "Scope policy omits authorization_ref / program_url", "high", "verified", target, "Scope files never establish authorization by themselves; link signed approval or live program policy.", "Add `authorization_ref` or `program_url`.", None, "high", TOOL_NAME))
    win = policy.get("testing_window") or {}
    if not (isinstance(win, dict) and win.get("start") and win.get("end")):
        findings.append(Finding("SCOPE-NO-WINDOW", "Scope policy omits testing_window start/end", "medium", "verified", target, "Engagements should be time-bounded.", "Add ISO-8601 UTC `testing_window.start` and `end`.", None, "high", TOOL_NAME))
    domains = [str(d) for d in (policy.get("approved_domains") or [])]
    if not domains:
        findings.append(Finding("SCOPE-EMPTY-DOMAINS", "Scope policy lists zero approved_domains", "high", "verified", target, "No explicitly approved assets defined.", "Add explicit `approved_domains`.", None, "high", TOOL_NAME))
    if any(d.startswith("*.") for d in domains) and not (policy.get("excluded_domains") or policy.get("excluded_paths")):
        findings.append(Finding("SCOPE-WILDCARD-NO-EXCLUSIONS", "Wildcard domain lacks explicit exclusions", "high", "verified", target, "Exclude destructive/out-of-scope subdomains and paths.", "Add `excluded_domains` / `excluded_paths`.", None, "high", TOOL_NAME))
    rps = policy.get("rate_limit_rps")
    if rps is None or (isinstance(rps, (int, float)) and rps > 10):
        findings.append(Finding("SCOPE-RATE-LIMIT-REVIEW", f"Review rate_limit_rps ({rps!r})", "low", "verified", target, "Keep request rates conservative (<= 10 rps default).", "Set explicit conservative `rate_limit_rps`.", None, "high", TOOL_NAME))
    return SecurityReport(TOOL_NAME, __version__, "offline-scope-validation", target, started, utc_now_iso(), findings, {"approved_domains_count": len(domains), "authorization_notice": "A scope JSON file does not grant authorization without verified approval."}, ["Offline governance check only; zero network requests."])


def summarize_project(project_path: Path) -> SecurityReport:
    started = utc_now_iso()
    data = json.loads(project_path.read_text(encoding="utf-8"))
    items = data.get("items") or []
    if not isinstance(items, list):
        raise ValueError("Project JSON must contain an 'items' list.")
    lifecycle: Counter[str] = Counter()
    findings: list[Finding] = []
    for idx, it in enumerate(items, 1):
        if not isinstance(it, dict):
            continue
        st = str(it.get("lifecycle") or "open").lower()
        lifecycle[st] += 1
        if st not in VALID_LIFECYCLE:
            findings.append(Finding("PROJ-INVALID-LIFECYCLE", f"Item #{idx} has unknown lifecycle '{st}'", "low", "verified", str(it.get("id") or idx), f"Expected one of {sorted(VALID_LIFECYCLE)}.", "Normalize lifecycle value.", None, "high", TOOL_NAME))
    return SecurityReport(TOOL_NAME, __version__, "offline-project-tracker", str(project_path), started, utc_now_iso(), findings, {"project_name": str(data.get("name") or project_path.stem), "total_items": len(items), "lifecycle_counts": dict(lifecycle)}, ["Offline assessment tracking only."])
