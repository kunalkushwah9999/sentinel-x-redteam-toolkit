"""Offline cross-tool finding correlation, deterministic confidence scoring & priority ranking.

Groups findings from multiple `sxrt` JSON reports by normalized asset/endpoint and CWE family,
assigns deterministic review-priority tiers (`P1`-`P4`) and confidence scores (0-100), and
strictly preserves original verification status (NEVER auto-promotes `potential` to `verified`).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sxrt import __version__
from sxrt.analysis.dedup_cwe_cvss import CWE_FAMILIES, SEV_ORDER
from sxrt.analysis.endpoint_js_inventory import normalize_path
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "finding_correlator"
METHOD_PREFIX_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", re.I)
CONF_BASE = {"high": 75, "medium": 55, "low": 35}
STATUS_BONUS = {
    "verified": 20,
    "lab_verified": 15,
    "needs_manual_verification": 5,
    "potential": 0,
    "informational": -10,
    "false_positive": -40,
}


def _normalize_asset_key(target: str) -> str:
    cleaned = METHOD_PREFIX_RE.sub("", target.strip()).split("?", 1)[0]
    if "://" in cleaned:
        p = urlparse(cleaned)
        return f"{(p.hostname or '').lower()}{normalize_path(p.path or '/')}"
    if cleaned.startswith("/"):
        return normalize_path(cleaned)
    return cleaned.lower()


def _priority_tier(severity: str, confidence_score: int, source_count: int) -> str:
    sev = SEV_ORDER.get(severity, 0)
    if sev >= 4 or (sev >= 3 and confidence_score >= 70):
        return "P1"
    if sev >= 3 or (sev >= 2 and (confidence_score >= 65 or source_count >= 2)):
        return "P2"
    if sev >= 1:
        return "P3"
    return "P4"


def correlate_reports(paths: list[Path]) -> SecurityReport:
    started = utc_now_iso()
    clusters: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"findings": [], "sources": set(), "rules": set(), "max_sev": "info"}
    )
    raw_count = 0

    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        tool_fallback = str(data.get("tool") or p.stem)
        for fd in data.get("findings") or []:
            if not isinstance(fd, dict):
                continue
            raw_count += 1
            f = Finding(
                rule_id=str(fd.get("rule_id") or "UNKNOWN"),
                title=str(fd.get("title") or ""),
                severity=str(fd.get("severity") or "info"),
                status=str(fd.get("status") or "potential"),
                target=str(fd.get("target") or ""),
                description=str(fd.get("description") or ""),
                remediation=str(fd.get("remediation") or ""),
                cwe=fd.get("cwe"),
                confidence=str(fd.get("confidence") or "medium"),
                source_tool=str(fd.get("source_tool") or tool_fallback),
                evidence=dict(fd.get("evidence") or {}),
                false_positive_notes=str(fd.get("false_positive_notes") or ""),
            )
            asset_key = _normalize_asset_key(f.target)
            cwe_key = f.cwe or "UNMAPPED"
            cl = clusters[(asset_key, cwe_key)]
            cl["findings"].append(f)
            cl["sources"].add(f.source_tool)
            cl["rules"].add(f.rule_id)
            if SEV_ORDER[f.severity] > SEV_ORDER[cl["max_sev"]]:
                cl["max_sev"] = f.severity

    out_findings: list[Finding] = []
    tier_counts: dict[str, int] = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    multi_source_clusters = 0

    for (asset_key, cwe_key), cl in clusters.items():
        items: list[Finding] = cl["findings"]
        best = max(items, key=lambda x: (SEV_ORDER[x.severity], CONF_BASE.get(x.confidence, 40)))
        sources = sorted(cl["sources"])
        if len(sources) >= 2:
            multi_source_clusters += 1
        score = CONF_BASE.get(best.confidence, 50) + STATUS_BONUS.get(best.status, 0) + min(15, (len(sources) - 1) * 10)
        score = max(0, min(100, score))
        tier = _priority_tier(cl["max_sev"], score, len(sources))
        tier_counts[tier] += 1
        family = CWE_FAMILIES.get(cwe_key, "Unmapped / Configuration")

        # NEVER upgrade `potential` or `needs_manual_verification` to `verified`!
        out_findings.append(
            Finding(
                rule_id=f"CORR-{cwe_key}",
                title=f"[{tier}] {family} cluster on {asset_key} ({len(sources)} source(s))",
                severity=cl["max_sev"],
                status=best.status,
                target=asset_key,
                description=best.description,
                remediation=best.remediation,
                cwe=None if cwe_key == "UNMAPPED" else cwe_key,
                confidence="high" if score >= 80 else "medium" if score >= 55 else "low",
                source_tool=TOOL_NAME,
                vuln_class=family,
                detection_method="offline-cross-tool-correlation",
                evidence={
                    "priority_tier": tier,
                    "confidence_score": score,
                    "source_tools": sources,
                    "rule_ids": sorted(cl["rules"]),
                    "merged_count": len(items),
                    "status_preserved": best.status,
                },
                false_positive_notes="Correlation prioritizes human review; multi-tool agreement never confirms exploitability automatically.",
            )
        )

    out_findings.sort(key=lambda x: (x.evidence["priority_tier"], -x.evidence["confidence_score"], x.target))
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-finding-correlation",
        target=f"{len(paths)} report(s)",
        started_at=started,
        finished_at=utc_now_iso(),
        findings=out_findings,
        metadata={
            "raw_findings": raw_count,
            "clusters_total": len(out_findings),
            "multi_source_clusters": multi_source_clusters,
            "priority_tiers": tier_counts,
        },
        limitations=[
            "Offline heuristic correlation only; never sends requests or upgrades `potential` findings to `verified`.",
        ],
    )
