"""Reverse OASIS SARIF v2.1.0 -> `sxrt` SecurityReport importer (offline & redacted).

Accepts SARIF exports from Semgrep, Bandit, CodeQL, OWASP ZAP SARIF, or GitHub Code Scanning.
Preserves findings strictly as `potential` pending manual review and redacts secrets.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "sarif_importer"
LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
CWE_RE = re.compile(r"CWE-\d+", re.I)


def import_sarif_data(doc: dict[str, Any], target: str) -> SecurityReport:
    started = utc_now_iso()
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0" or not isinstance(doc.get("runs"), list):
        raise ValueError("Invalid SARIF v2.1.0 document (expected version '2.1.0' and 'runs' list).")

    findings: list[Finding] = []
    drivers: list[str] = []

    for run in doc["runs"]:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        driver_name = str(driver.get("name") or "external-sarif")
        drivers.append(driver_name)

        rule_meta: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rule_meta[str(rule["id"])] = rule

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rid = str(res.get("ruleId") or "SARIF-UNKNOWN")
            rm = rule_meta.get(rid) or {}
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            rprops = rm.get("properties") if isinstance(rm.get("properties"), dict) else {}

            level = str(res.get("level") or (rm.get("defaultConfiguration") or {}).get("level") or "warning").lower()
            sev = str(props.get("severity") or LEVEL_TO_SEV.get(level, "medium")).lower()
            msg = str((res.get("message") or {}).get("text") or rid)
            short_title = str((rm.get("shortDescription") or {}).get("text") or msg[:120])
            help_text = str((rm.get("help") or {}).get("text") or "Review SARIF alert manually and remediate.")

            locs = res.get("locations") or []
            uri = "unknown"
            line_no = None
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                uri = str((phys.get("artifactLocation") or {}).get("uri") or "unknown").split("?", 1)[0]
                line_no = (phys.get("region") or {}).get("startLine")
            loc_str = f"{uri}:{line_no}" if line_no is not None else uri

            cwe = props.get("cwe")
            if not cwe:
                tags = " ".join(str(t) for t in (rprops.get("tags") or []))
                m = CWE_RE.search(tags) or CWE_RE.search(rid)
                cwe = m.group(0).upper() if m else None

            findings.append(
                Finding(
                    rule_id=rid,
                    title=short_title[:180],
                    severity=sev,
                    status="potential",
                    target=loc_str,
                    description=msg[:400],
                    remediation=help_text[:400],
                    cwe=str(cwe) if cwe else None,
                    confidence=str(props.get("confidence") or "medium"),
                    source_tool=str(props.get("source_tool") or driver_name),
                    detection_method="offline-sarif-import",
                    evidence={
                        "sarif_driver": driver_name,
                        "partial_fingerprints": dict(res.get("partialFingerprints") or {}),
                    },
                    false_positive_notes="Imported SARIF alert; status remains 'potential' pending human verification.",
                )
            )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-sarif-import",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"runs": len(doc["runs"]), "drivers": drivers, "imported_count": len(findings)},
        limitations=["Offline SARIF v2.1.0 import only; never upgrades imported alerts to 'verified'."],
    )


def import_sarif_file(path: Path) -> SecurityReport:
    return import_sarif_data(json.loads(path.read_text(encoding="utf-8")), str(path))
