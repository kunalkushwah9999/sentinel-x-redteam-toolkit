"""Offline baseline vs. retest `sxrt` report diff (resolved, persisting, new, severity_changed)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.analysis.dedup_cwe_cvss import SEV_ORDER
from sxrt.models import Finding, SecurityReport, sha256_prefix, utc_now_iso

TOOL_NAME = "retest_diff"


def _index_report(path: Path) -> dict[str, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for fd in data.get("findings") or []:
        if not isinstance(fd, dict):
            continue
        rid = str(fd.get("rule_id") or "UNKNOWN")
        tgt = str(fd.get("target") or "").split("?", 1)[0]
        cwe = str(fd.get("cwe") or "").upper()
        fp = sha256_prefix(f"{rid}|{tgt}|{cwe}", 16)
        out[fp] = {
            "rule_id": rid,
            "target": tgt,
            "cwe": cwe or None,
            "severity": str(fd.get("severity") or "info").lower(),
            "status": str(fd.get("status") or "potential").lower(),
            "title": str(fd.get("title") or rid),
        }
    return out


def diff_retest_reports(baseline_path: Path, retest_path: Path) -> SecurityReport:
    started = utc_now_iso()
    base = _index_report(baseline_path)
    retest = _index_report(retest_path)
    target = f"{baseline_path.name} -> {retest_path.name}"

    resolved = sorted(set(base) - set(retest))
    added = sorted(set(retest) - set(base))
    common = sorted(set(base) & set(retest))
    persisting: list[str] = []
    severity_changed: list[str] = []
    findings: list[Finding] = []

    for fp in added:
        it = retest[fp]
        findings.append(
            Finding(
                "RETEST-NEW-FINDING",
                f"New finding in retest: {it['title']}",
                it["severity"],
                it["status"],
                it["target"],
                f"Rule {it['rule_id']} was not present in the baseline report.",
                "Triage and verify whether this is a newly introduced regression.",
                it["cwe"],
                "medium",
                TOOL_NAME,
                detection_method="offline-retest-diff",
                evidence={"fingerprint": fp, "change": "new"},
            )
        )

    for fp in common:
        b, r = base[fp], retest[fp]
        if SEV_ORDER.get(b["severity"], 0) != SEV_ORDER.get(r["severity"], 0):
            severity_changed.append(fp)
            findings.append(
                Finding(
                    "RETEST-SEVERITY-CHANGED",
                    f"Severity changed ({b['severity']} -> {r['severity']}): {r['title']}",
                    r["severity"],
                    r["status"],
                    r["target"],
                    f"Rule {r['rule_id']} changed severity between baseline and retest.",
                    "Confirm change reflects actual remediation or updated assessment.",
                    r["cwe"],
                    "high",
                    TOOL_NAME,
                    detection_method="offline-retest-diff",
                    evidence={"fingerprint": fp, "old_severity": b["severity"], "new_severity": r["severity"], "change": "severity_changed"},
                )
            )
        else:
            persisting.append(fp)
            findings.append(
                Finding(
                    "RETEST-PERSISTING",
                    f"Persisting finding: {r['title']}",
                    r["severity"],
                    r["status"],
                    r["target"],
                    f"Rule {r['rule_id']} remains present in both baseline and retest reports.",
                    "Track remediation completion and schedule follow-up retest.",
                    r["cwe"],
                    "high",
                    TOOL_NAME,
                    detection_method="offline-retest-diff",
                    evidence={"fingerprint": fp, "change": "persisting"},
                )
            )

    for fp in resolved:
        b = base[fp]
        findings.append(
            Finding(
                "RETEST-RESOLVED",
                f"Resolved (absent in retest): {b['title']}",
                "info",
                "informational",
                b["target"],
                f"Rule {b['rule_id']} appeared in baseline but is absent from the retest report.",
                "Confirm the underlying issue was fixed rather than masked by scope/input differences.",
                b["cwe"],
                "medium",
                TOOL_NAME,
                detection_method="offline-retest-diff",
                evidence={"fingerprint": fp, "previous_severity": b["severity"], "change": "resolved"},
                false_positive_notes="Absence in a retest export can also mean the asset or rule was omitted.",
            )
        )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-retest-diff",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "baseline_count": len(base),
            "retest_count": len(retest),
            "resolved_count": len(resolved),
            "persisting_count": len(persisting),
            "new_count": len(added),
            "severity_changed_count": len(severity_changed),
        },
        limitations=["Offline fingerprint comparison only; verify 'resolved' items manually before closing tickets."],
    )
