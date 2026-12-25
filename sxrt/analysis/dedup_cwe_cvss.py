"""Finding deduplication, CWE family mapping, and deterministic FIRST CVSS v3.1 calculator."""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "dedup_cwe_cvss"
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CWE_FAMILIES: dict[str, str] = {
    "CWE-79": "Cross-Site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-78": "OS Command Injection",
    "CWE-94": "Code Injection",
    "CWE-22": "Path Traversal",
    "CWE-200": "Information Exposure",
    "CWE-287": "Improper Authentication",
    "CWE-306": "Missing Authentication",
    "CWE-319": "Cleartext Transmission",
    "CWE-345": "Data Authenticity",
    "CWE-347": "Signature Verification",
    "CWE-352": "CSRF",
    "CWE-434": "Unrestricted Upload",
    "CWE-502": "Deserialization",
    "CWE-601": "Open Redirect",
    "CWE-611": "XXE",
    "CWE-614": "Cookie Missing Secure",
    "CWE-639": "IDOR / BOLA",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-798": "Hardcoded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-915": "Mass Assignment",
    "CWE-918": "SSRF",
    "CWE-942": "Permissive CORS",
    "CWE-1004": "Cookie Missing HttpOnly",
}

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _roundup(val: float) -> float:
    i = round(val * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31_base(vector: str) -> dict[str, Any]:
    parts = vector.strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError("Vector must start with 'CVSS:3.1/'.")
    m: dict[str, str] = {}
    for seg in parts[1:]:
        if ":" not in seg:
            raise ValueError(f"Invalid CVSS segment: {seg}")
        k, v = seg.split(":", 1)
        m[k] = v
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in m:
            raise ValueError(f"Missing metric: {k}")
    sc = m["S"] == "C"
    iss = 1.0 - ((1.0 - _CIA[m["C"]]) * (1.0 - _CIA[m["I"]]) * (1.0 - _CIA[m["A"]]))
    impact = (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)) if sc else 6.42 * iss
    expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * (_PR_C if sc else _PR_U)[m["PR"]] * _UI[m["UI"]]
    if impact <= 0:
        score = 0.0
    else:
        score = _roundup(min((1.08 if sc else 1.0) * (impact + expl), 10.0))
    band = "none" if score == 0 else "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"
    return {"vector": vector.strip(), "base_score": score, "severity": band, "impact": round(max(0.0, impact), 2), "exploitability": round(expl, 2)}


def deduplicate_reports(paths: list[Path], min_severity: str = "info") -> SecurityReport:
    started = utc_now_iso()
    min_rank = SEV_ORDER[min_severity]
    merged: dict[str, Finding] = {}
    provenance: dict[str, list[str]] = {}
    raw_total = 0

    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        tool_name = str(data.get("tool") or p.stem)
        for fd in data.get("findings") or []:
            if not isinstance(fd, dict):
                continue
            raw_total += 1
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
                source_tool=str(fd.get("source_tool") or tool_name),
                evidence=dict(fd.get("evidence") or {}),
                false_positive_notes=str(fd.get("false_positive_notes") or ""),
            )
            if SEV_ORDER[f.severity] < min_rank:
                continue
            fp = f.fingerprint()
            if fp not in merged:
                merged[fp] = f
                provenance[fp] = [f.source_tool]
            else:
                if f.source_tool not in provenance[fp]:
                    provenance[fp].append(f.source_tool)
                if SEV_ORDER[f.severity] > SEV_ORDER[merged[fp].severity]:
                    merged[fp].severity = f.severity
                merged[fp].evidence["sources"] = provenance[fp]

    deduped = sorted(merged.values(), key=lambda x: (-SEV_ORDER[x.severity], x.rule_id, x.target))
    cwe_fam_counts = Counter(CWE_FAMILIES.get(f.cwe or "", "Other/Unmapped") for f in deduped)
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-dedup-cwe",
        target=f"{len(paths)} report(s)",
        started_at=started,
        finished_at=utc_now_iso(),
        findings=deduped,
        metadata={
            "raw_total": raw_total,
            "deduped_total": len(deduped),
            "duplicates_removed": raw_total - len(deduped),
            "cwe_family_distribution": dict(cwe_fam_counts.most_common()),
        },
        limitations=["Deduplicates by (rule_id, target, cwe); never upgrades 'potential' findings to 'verified'."],
    )
