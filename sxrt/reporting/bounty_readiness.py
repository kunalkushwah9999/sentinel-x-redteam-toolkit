"""Offline HackerOne / Bugcrowd / Intigriti submission-readiness & duplicate-risk validator.

Helps researchers avoid N/A, Informative, and Duplicate triage rejections by verifying
required report fields, CVSS v3.1 vector validity, verified vs. potential status honesty,
secret/PII redaction, low-impact-only boilerplate warnings, and fingerprint overlap.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.analysis.dedup_cwe_cvss import cvss31_base
from sxrt.models import Finding, SecurityReport, sha256_prefix, utc_now_iso

TOOL_NAME = "bounty_readiness"
LOW_SIGNAL_RE = re.compile(
    r"(missing\s+(?:x-frame-options|x-content-type-options|referrer-policy|csp|hsts|security header)|server\s+banner|version\s+disclosure|clickjacking\s+without|options\s+method\s+enabled|ssl/tls\s+best\s+practice)",
    re.I,
)
SECRET_LEAK_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9_]{30,}\b)"
)
CWE_RE = re.compile(r"^CWE-\d+$", re.I)


def validate_submission(draft_path: Path, existing_path: Path | None = None) -> SecurityReport:
    started = utc_now_iso()
    draft = json.loads(draft_path.read_text(encoding="utf-8"))
    if not isinstance(draft, dict):
        raise ValueError("Submission draft must be a JSON object.")

    target = str(draft.get("asset") or draft.get("target") or draft_path.name).split("?", 1)[0]
    findings: list[Finding] = []
    score = 100

    for req_field, penalty in (
        ("title", 10),
        ("asset", 10),
        ("cwe", 10),
        ("impact", 15),
        ("reproduction_steps", 20),
        ("remediation", 5),
    ):
        val = draft.get(req_field)
        if not val or (isinstance(val, str) and not val.strip()) or (isinstance(val, list) and not val):
            score -= penalty
            findings.append(Finding("BOUNTY-MISSING-FIELD", f"Draft omits required field '{req_field}'", "medium", "verified", target, f"Triagers expect clear `{req_field}` to reproduce and assess severity.", f"Populate `{req_field}` clearly and concisely.", None, "high", TOOL_NAME))

    cwe_val = str(draft.get("cwe") or "").strip()
    if cwe_val and not CWE_RE.match(cwe_val):
        score -= 5
        findings.append(Finding("BOUNTY-INVALID-CWE", f"CWE field '{cwe_val}' is malformed", "low", "verified", target, "Expected format `CWE-<number>`.", "Use standard MITRE CWE identifier.", None, "high", TOOL_NAME))

    cvss_vec = str(draft.get("cvss_vector") or "").strip()
    cvss_calc: dict[str, Any] | None = None
    if cvss_vec:
        try:
            cvss_calc = cvss31_base(cvss_vec)
            claimed = str(draft.get("severity") or "").lower()
            if claimed and claimed != cvss_calc["severity"]:
                score -= 10
                findings.append(Finding("BOUNTY-SEVERITY-MISMATCH", f"Claimed severity '{claimed}' differs from CVSS v3.1 '{cvss_calc['severity']}' ({cvss_calc['base_score']})", "medium", "verified", target, "Inflated or inconsistent severity labels slow triage.", "Align severity label with the verified CVSS v3.1 score and realistic impact.", None, "high", TOOL_NAME))
        except ValueError as exc:
            score -= 10
            findings.append(Finding("BOUNTY-INVALID-CVSS", f"Invalid CVSS v3.1 vector: {exc}", "low", "verified", target, "Malformed CVSS vector fails automated validation.", "Supply a valid FIRST `CVSS:3.1/...` vector.", None, "high", TOOL_NAME))

    status = str(draft.get("status") or "potential").lower()
    if status != "verified":
        score -= 15
        findings.append(Finding("BOUNTY-UNVERIFIED-STATUS", f"Draft status is '{status}' (not manually verified)", "high", "verified", target, "Submitting unverified scanner alerts risks N/A/Informative closures.", "Reproduce manually on authorized test accounts/synthetic data before submission.", None, "high", TOOL_NAME))

    blob_text = json.dumps(draft)
    if SECRET_LEAK_RE.search(blob_text):
        score -= 25
        findings.append(Finding("BOUNTY-SECRET-LEAK", "Draft JSON appears to contain an unredacted token/key/private key", "critical", "verified", target, "Raw secrets/JWTs/keys must be redacted before sharing in reports.", "Redact sensitive values and replace with masked placeholders or SHA-256 prefixes.", "CWE-200", "high", TOOL_NAME))

    title_and_impact = f"{draft.get('title', '')} {draft.get('impact', '')}"
    if LOW_SIGNAL_RE.search(title_and_impact):
        score -= 15
        findings.append(Finding("BOUNTY-LOW-SIGNAL-RISK", "Draft matches common Informative/N/A pattern (bare header/banner/best-practice)", "medium", "potential", target, "Most programs mark bare missing headers or banners without concrete security impact as Informative/N/A.", "Check program exclusions and only submit if real, reproducible impact is demonstrated.", None, "medium", TOOL_NAME))

    dup_match = False
    cand_fp = sha256_prefix(f"{cwe_val.upper()}|{target.lower()}|{str(draft.get('title') or '').lower().strip()}", 16)
    if existing_path and existing_path.exists():
        existing_data = json.loads(existing_path.read_text(encoding="utf-8"))
        for item in existing_data.get("findings") or []:
            if not isinstance(item, dict):
                continue
            it_cwe = str(item.get("cwe") or "").upper()
            it_target = str(item.get("target") or "").lower().split("?", 1)[0]
            if it_cwe == cwe_val.upper() and it_target and (it_target == target.lower() or target.lower() in it_target):
                dup_match = True
                score -= 20
                findings.append(Finding("BOUNTY-DUPLICATE-RISK", f"Draft overlaps existing finding on ({it_cwe}, {it_target})", "high", "potential", target, "Possible duplicate submission detected against provided baseline report.", "Review the existing report and differentiate root cause before submitting.", None, "medium", TOOL_NAME))
                break

    score = max(0, score)
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-bounty-readiness",
        target=str(draft_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "readiness_score": score,
            "ready_for_manual_review": score >= 80 and status == "verified" and not dup_match,
            "cvss_estimate": cvss_calc,
            "candidate_fingerprint": cand_fp,
            "duplicate_match": dup_match,
        },
        limitations=["Offline quality checklist only; cannot check private platform queues or live program exclusions."],
    )
