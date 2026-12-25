"""Safe defusedxml Burp Suite XML (<issues>/<items>) & JSON importer (strictly redacted)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from defusedxml import ElementTree as SafeET

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, strip_html, utc_now_iso

TOOL_NAME = "burp_importer"
CWE_RE = re.compile(r"CWE-\d+", re.I)
SEV_MAP = {"high": "high", "medium": "medium", "low": "low", "information": "info", "info": "info"}
CONF_MAP = {"certain": "high", "firm": "medium", "tentative": "low"}


def _import_issues_xml(root: Any, target: str, started: str) -> SecurityReport:
    findings: list[Finding] = []
    for idx, issue in enumerate(root.findall("issue"), 1):
        name = strip_html(issue.findtext("name"), 160) or f"Burp Issue {idx}"
        itype = strip_html(issue.findtext("type"), 40) or "unknown"
        host = strip_html(issue.findtext("host"), 160)
        path = strip_html(issue.findtext("path"), 200).split("?", 1)[0]
        sev = SEV_MAP.get(strip_html(issue.findtext("severity")).lower(), "info")
        conf = CONF_MAP.get(strip_html(issue.findtext("confidence")).lower(), "low")
        cls_txt = strip_html(issue.findtext("vulnerabilityClassifications"), 400)
        cwe_m = CWE_RE.search(cls_txt)
        desc = strip_html(issue.findtext("issueBackground") or issue.findtext("issueDetail"), 360) or "Imported Burp Suite issue."
        rem = strip_html(issue.findtext("remediationBackground") or issue.findtext("remediationDetail"), 360) or "Verify manually using authorized test accounts and remediate."
        findings.append(
            Finding(
                rule_id=f"BURP-{itype}",
                title=name,
                severity=sev,
                status="potential",
                target=f"{host}{path}" if (host or path) else f"issue-{idx}",
                description=desc,
                remediation=rem,
                cwe=cwe_m.group(0).upper() if cwe_m else None,
                confidence=conf,
                source_tool="burp-suite",
                evidence={"burp_type": itype, "raw_http_omitted": True},
                false_positive_notes="Imported Burp export; status remains 'potential' pending verification.",
            )
        )
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-burp-issues",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"issues_imported": len(findings), "raw_http_omitted": True},
        limitations=["Drops all raw request/response bodies and query strings to prevent credential/PII leakage."],
    )


def _import_items_xml(root: Any, target: str, started: str) -> SecurityReport:
    endpoints: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in root.findall("item"):
        method = (item.findtext("method") or "GET").strip().upper()
        raw_url = (item.findtext("url") or "").strip()
        status = (item.findtext("status") or "").strip()
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        key = (host, method, path)
        if key not in seen:
            seen.add(key)
            endpoints.append({"host": host, "method": method, "path": path, "status": status})
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-burp-history",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={"unique_endpoints": len(endpoints), "endpoints": endpoints, "raw_http_omitted": True},
        limitations=["Imported endpoint metadata only; query values, cookies, and HTTP bodies are discarded."],
    )


def import_burp_file(path: Path) -> SecurityReport:
    started = utc_now_iso()
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("issues"), list):
            raise ValueError("Expected Burp JSON object with 'issues' list.")
        findings = [
            Finding(
                rule_id=f"BURP-{it.get('type', 'unknown')}",
                title=strip_html(str(it.get("name") or "Burp Issue"), 160),
                severity=SEV_MAP.get(str(it.get("severity") or "info").lower(), "info"),
                status="potential",
                target=str(it.get("path") or it.get("host") or "unknown").split("?", 1)[0],
                description=strip_html(str(it.get("description") or "Imported Burp JSON issue."), 360),
                remediation=strip_html(str(it.get("remediation") or "Verify and remediate."), 360),
                cwe=str(it["cwe"]) if it.get("cwe") else None,
                confidence=CONF_MAP.get(str(it.get("confidence") or "tentative").lower(), "low"),
                source_tool="burp-suite-json",
                evidence={"raw_http_omitted": True},
            )
            for it in data["issues"]
            if isinstance(it, dict)
        ]
        return SecurityReport(TOOL_NAME, __version__, "offline-burp-json", str(path), started, utc_now_iso(), findings, {"issues_imported": len(findings), "raw_http_omitted": True}, ["Raw HTTP traffic omitted."])

    root = SafeET.parse(str(path)).getroot()
    if root.tag == "issues":
        return _import_issues_xml(root, str(path), started)
    if root.tag == "items":
        return _import_items_xml(root, str(path), started)
    raise ValueError(f"Unsupported Burp XML root tag <{root.tag}>; expected <issues> or <items>.")
