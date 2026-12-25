"""Offline bug bounty scope eligibility checker (HackerOne/Bugcrowd/self-hosted scope JSON).

Classifies a local list of candidate URLs/hosts as `in_scope`, `excluded`, or `out_of_scope`
without making any network requests. Reminder: a scope JSON never grants authorization alone.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "scope_matcher"


def _host_matches(host: str, pattern: str) -> bool:
    h = host.lower().strip(".")
    p = pattern.lower().strip(".")
    if not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return h.endswith("." + base) and h != base
    return h == p


def classify_url(url_or_host: str, policy: dict[str, Any]) -> tuple[str, str]:
    raw = url_or_host.strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    if not host:
        return "out_of_scope", "unparseable host"

    for ex in policy.get("excluded_domains") or []:
        if _host_matches(host, str(ex)):
            return "excluded", f"matched excluded_domains:{ex}"
    for ep in policy.get("excluded_paths") or []:
        ep_s = str(ep)
        if ep_s and path.startswith(ep_s):
            return "excluded", f"matched excluded_paths:{ep_s}"
    for ap in policy.get("approved_domains") or []:
        if _host_matches(host, str(ap)):
            return "in_scope", f"matched approved_domains:{ap}"
    return "out_of_scope", "no approved_domains rule matched"


def check_scope_targets(policy_path: Path, targets_path: Path) -> SecurityReport:
    started = utc_now_iso()
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise ValueError("Scope policy must be a JSON object.")

    lines = [
        ln.strip()
        for ln in targets_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    counts = {"in_scope": 0, "excluded": 0, "out_of_scope": 0}
    results: list[dict[str, str]] = []
    findings: list[Finding] = []

    for item in lines:
        status, reason = classify_url(item, policy)
        counts[status] += 1
        clean_target = item.split("?", 1)[0]
        results.append({"target": clean_target, "status": status, "reason": reason})
        if status in {"excluded", "out_of_scope"}:
            findings.append(
                Finding(
                    "SCOPE-EXCLUDED-TARGET" if status == "excluded" else "SCOPE-OUT-OF-SCOPE-TARGET",
                    f"Candidate target is {status.replace('_', ' ')}: {clean_target}",
                    "high" if status == "excluded" else "medium",
                    "verified",
                    clean_target,
                    f"Classification reason: {reason}.",
                    "Remove this asset from assessment lists and confirm live program scope before any manual work.",
                    None,
                    "high",
                    TOOL_NAME,
                )
            )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-scope-matcher",
        target=f"{targets_path.name} against {policy_path.name}",
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "counts": counts,
            "total_checked": len(lines),
            "results": results[:200],
            "authorization_notice": "A local scope JSON does not grant authorization without verified program approval.",
        },
        limitations=["Offline hostname/path matching only; does not resolve DNS CNAMEs or verify live program policy updates."],
    )
