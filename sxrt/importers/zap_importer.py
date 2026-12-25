"""OWASP ZAP Traditional JSON report importer (strictly offline & redacted).

Informed by the official OWASP ZAP Traditional JSON report schema
(`site[].alerts[]`, `riskcode` 0-3, `confidence` 0-3, `cweid`, `wascid`, `instances[]`).
Raw HTTP request/response bodies and `attack` strings are redacted/omitted by default.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, sha256_prefix, strip_html, utc_now_iso

TOOL_NAME = "zap_importer"

RISK_MAP = {"3": "high", "2": "medium", "1": "low", "0": "info"}
CONF_MAP = {"3": "high", "2": "medium", "1": "low", "0": "low"}


def import_zap_data(data: dict[str, Any], target: str) -> SecurityReport:
    started = utc_now_iso()
    sites = data.get("site")
    if not isinstance(sites, list):
        raise ValueError("Invalid OWASP ZAP JSON: expected top-level 'site' list.")

    findings: list[Finding] = []
    sites_seen: list[str] = []
    raw_instances = 0

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or site.get("@host") or "unknown-site")
        sites_seen.append(site_name)
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "unknown")
            title = strip_html(str(alert.get("alert") or alert.get("name") or f"ZAP Alert {plugin_id}"), 180)
            sev = RISK_MAP.get(str(alert.get("riskcode") or "0"), "info")
            conf = CONF_MAP.get(str(alert.get("confidence") or "1"), "low")
            cwe_raw = str(alert.get("cweid") or "").strip()
            cwe = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw not in {"-1", "0"} and cwe_raw.isdigit() else None
            wasc_raw = str(alert.get("wascid") or "").strip()
            desc = strip_html(alert.get("desc"), 360) or "Imported OWASP ZAP alert."
            sol = strip_html(alert.get("solution"), 360) or "Verify alert manually and apply OWASP-aligned remediation."
            instances = [i for i in (alert.get("instances") or []) if isinstance(i, dict)]
            raw_instances += len(instances)

            if not instances:
                findings.append(
                    Finding(
                        rule_id=f"ZAP-{plugin_id}",
                        title=title,
                        severity=sev,
                        status="potential",
                        target=site_name,
                        description=desc,
                        remediation=sol,
                        cwe=cwe,
                        confidence=conf,
                        source_tool="owasp-zap",
                        evidence={"pluginid": plugin_id, "wascid": wasc_raw or None, "raw_payloads_omitted": True},
                        false_positive_notes="Imported automated scan alert; status kept 'potential' pending manual review.",
                    )
                )
            else:
                for inst in instances:
                    uri = str(inst.get("uri") or site_name).split("?", 1)[0]
                    method = str(inst.get("method") or "GET").upper()
                    param = str(inst.get("param") or "")
                    ev_hash = sha256_prefix(str(inst.get("evidence") or "")) if inst.get("evidence") else None
                    findings.append(
                        Finding(
                            rule_id=f"ZAP-{plugin_id}",
                            title=title,
                            severity=sev,
                            status="potential",
                            target=f"{method} {uri}",
                            description=desc,
                            remediation=sol,
                            cwe=cwe,
                            confidence=conf,
                            source_tool="owasp-zap",
                            evidence={
                                "pluginid": plugin_id,
                                "wascid": wasc_raw or None,
                                "param": param or None,
                                "evidence_sha256_prefix": ev_hash,
                                "raw_payloads_omitted": True,
                            },
                            false_positive_notes="Imported automated scan alert; verify before reporting as confirmed.",
                        )
                    )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-zap-import",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "zap_version": str(data.get("@version") or "unknown"),
            "sites_count": len(sites_seen),
            "sites": sites_seen,
            "instances_imported": raw_instances,
            "raw_payloads_omitted": True,
        },
        limitations=["Query values, raw HTTP bodies, and raw attack/evidence strings are omitted/hashed for safety."],
    )


def import_zap_file(path: Path) -> SecurityReport:
    return import_zap_data(json.loads(path.read_text(encoding="utf-8")), str(path))
