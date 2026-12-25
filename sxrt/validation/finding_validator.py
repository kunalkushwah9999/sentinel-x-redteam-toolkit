"""Offline evidence-completeness, secret-leak & status-honesty validator for `sxrt` JSON reports."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.analysis.dedup_cwe_cvss import cvss31_base
from sxrt.models import VALID_SEVERITIES, VALID_STATUSES, Finding, SecurityReport, utc_now_iso

TOOL_NAME = "finding_validator"
CWE_RE = re.compile(r"^CWE-\d+$", re.I)
SECRET_LEAK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9_]{30,}\b)"
)


def validate_report_findings(report_path: Path) -> SecurityReport:
    started = utc_now_iso()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("Expected an sxrt report JSON object containing a 'findings' list.")

    findings: list[Finding] = []
    verified_unbacked = 0
    secret_leaks = 0

    for idx, fd in enumerate(data["findings"], 1):
        if not isinstance(fd, dict):
            findings.append(Finding("VAL-NON-OBJECT", f"Finding #{idx} is not a JSON object", "high", "verified", f"finding[{idx}]", "Malformed finding entry.", "Ensure every finding entry is a dict.", None, "high", TOOL_NAME))
            continue
        rid = str(fd.get("rule_id") or "")
        label = rid or f"finding[{idx}]"
        for req in ("rule_id", "title", "target", "remediation"):
            if not str(fd.get(req) or "").strip():
                findings.append(Finding("VAL-MISSING-FIELD", f"Finding #{idx} ({label}) omits '{req}'", "medium", "verified", label, f"Required field `{req}` is blank.", f"Populate `{req}` before exporting.", None, "high", TOOL_NAME))

        sev = str(fd.get("severity") or "").lower()
        if sev not in VALID_SEVERITIES:
            findings.append(Finding("VAL-INVALID-SEVERITY", f"Finding #{idx} ({label}) has invalid severity '{sev}'", "low", "verified", label, f"Expected one of {VALID_SEVERITIES}.", "Normalize severity.", None, "high", TOOL_NAME))

        status = str(fd.get("status") or "").lower()
        if status not in VALID_STATUSES:
            findings.append(Finding("VAL-INVALID-STATUS", f"Finding #{idx} ({label}) has invalid status '{status}'", "low", "verified", label, f"Expected one of {VALID_STATUSES}.", "Normalize verification status.", None, "high", TOOL_NAME))

        cwe = fd.get("cwe")
        if cwe and not CWE_RE.match(str(cwe).strip()):
            findings.append(Finding("VAL-INVALID-CWE", f"Finding #{idx} ({label}) has malformed CWE '{cwe}'", "low", "verified", label, "Expected format `CWE-<number>`.", "Fix CWE identifier.", None, "high", TOOL_NAME))

        cvss_vec = fd.get("cvss_vector")
        if cvss_vec:
            try:
                calc = cvss31_base(str(cvss_vec))
                if sev in VALID_SEVERITIES and sev != "info" and calc["severity"] != sev:
                    findings.append(Finding("VAL-CVSS-SEVERITY-MISMATCH", f"Finding #{idx} ({label}) severity '{sev}' != CVSS '{calc['severity']}' ({calc['base_score']})", "medium", "verified", label, "Severity label disagrees with declared CVSS v3.1 vector.", "Align severity and CVSS vector.", None, "high", TOOL_NAME))
            except ValueError as exc:
                findings.append(Finding("VAL-INVALID-CVSS", f"Finding #{idx} ({label}) has invalid CVSS vector: {exc}", "low", "verified", label, "CVSS v3.1 parser rejected vector.", "Fix CVSS vector syntax.", None, "high", TOOL_NAME))

        if status == "verified":
            has_evidence = bool(fd.get("evidence"))
            has_steps = bool(fd.get("reproduction_steps"))
            has_method = bool(str(fd.get("detection_method") or "").strip())
            if not (has_evidence or has_steps) or (not has_method and not has_steps):
                verified_unbacked += 1
                findings.append(Finding("VAL-UNBACKED-VERIFIED", f"Finding #{idx} ({label}) claims 'verified' without sufficient evidence/repro steps", "high", "verified", label, "Automated or incomplete findings must never be labeled `verified` without reproducible evidence.", "Add redacted evidence + reproduction_steps + detection_method, or downgrade to `potential` / `needs_manual_verification`.", None, "high", TOOL_NAME))

        if SECRET_LEAK_RE.search(json.dumps(fd)):
            secret_leaks += 1
            findings.append(Finding("VAL-SECRET-LEAK", f"Finding #{idx} ({label}) contains an unredacted secret/JWT/private key", "critical", "verified", label, "Unredacted credentials must never be stored in reports.", "Redact raw values and replace with masked placeholders or SHA-256 prefixes.", "CWE-200", "high", TOOL_NAME))

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-finding-validation",
        target=str(report_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "findings_checked": len(data["findings"]),
            "validation_issues": len(findings),
            "verified_unbacked_count": verified_unbacked,
            "secret_leaks_count": secret_leaks,
            "valid": len(findings) == 0,
        },
        limitations=["Structural & honesty validation only; cannot independently confirm exploitability."],
    )
