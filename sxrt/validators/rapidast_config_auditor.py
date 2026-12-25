"""Offline Red Hat RapiDAST YAML configuration hygiene auditor.

Informed by the public Apache-2.0 RapiDAST v6 config schema (`config.configVersion`,
`application.{shortName,url}`, `general.authentication`, `scanners.zap.*`).
Zero code copied, zero RapiDAST/ZAP execution, zero network requests.
Redacts all plaintext auth values before emitting output.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "rapidast_config_auditor"
SECRET_PARAM_RE = re.compile(r"(password|passwd|secret|token|api[_-]?key|client[_-]?secret)", re.I)
ENV_REF_RE = re.compile(r"^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)$")


def audit_rapidast_data(data: dict[str, Any], target: str) -> SecurityReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    cfg = data.get("config")
    cfg_ver = cfg.get("configVersion") if isinstance(cfg, dict) else None
    if cfg_ver is None:
        findings.append(Finding("RAPIDAST-MISSING-VERSION", "Missing config.configVersion", "medium", "verified", target, "RapiDAST requires `config.configVersion` to select the config schema.", "Set `config.configVersion: 6` (or current target version).", None, "high", TOOL_NAME))

    app = data.get("application")
    app_url = str(app.get("url") or "") if isinstance(app, dict) else ""
    if not app_url:
        findings.append(Finding("RAPIDAST-MISSING-APP-URL", "Missing application.url", "medium", "verified", target, "Target application URL is not configured.", "Define `application.url` with an authorized HTTPS URL.", None, "high", TOOL_NAME))
    elif app_url.lower().startswith("http://") and not re.search(r"http://(localhost|127\.0\.0\.1)\b", app_url.lower()):
        findings.append(Finding("RAPIDAST-INSECURE-APP-URL", f"Cleartext HTTP application.url: {app_url}", "medium", "verified", target, "Non-local application URL uses HTTP instead of HTTPS.", "Switch `application.url` to HTTPS where supported.", "CWE-319", "high", TOOL_NAME))

    gen = data.get("general")
    auth = gen.get("authentication") if isinstance(gen, dict) else None
    if isinstance(auth, dict):
        params = auth.get("parameters") or {}
        if isinstance(params, dict):
            for k, v in params.items():
                vs = str(v or "").strip()
                if SECRET_PARAM_RE.search(str(k)) and vs and not ENV_REF_RE.match(vs):
                    findings.append(
                        Finding(
                            "RAPIDAST-HARDCODED-AUTH-PARAM",
                            f"Hardcoded plaintext auth parameter '{k}' in general.authentication.parameters",
                            "high",
                            "verified",
                            target,
                            "Plaintext credential detected in RapiDAST YAML config (value redacted).",
                            "Load credentials from environment variables or a secret manager rather than committing them in YAML.",
                            "CWE-798",
                            "high",
                            TOOL_NAME,
                            evidence={"parameter": str(k), "value_redacted": True},
                        )
                    )

    scanners = data.get("scanners")
    zap = scanners.get("zap") if isinstance(scanners, dict) else None
    if isinstance(zap, dict):
        ps = zap.get("passiveScan")
        if isinstance(ps, dict) and ps.get("disabledRules"):
            rules = [r.strip() for r in str(ps["disabledRules"]).split(",") if r.strip()]
            if len(rules) >= 5:
                findings.append(
                    Finding(
                        "RAPIDAST-MANY-DISABLED-RULES",
                        f"ZAP passiveScan disables {len(rules)} rules",
                        "low",
                        "verified",
                        target,
                        "Broadly disabling passive rules can hide security-header, cookie, or info-leak regressions.",
                        "Document justification for each disabled rule ID and prune unnecessary exclusions.",
                        None,
                        "medium",
                        TOOL_NAME,
                        evidence={"disabled_rule_count": len(rules)},
                    )
                )
        if zap.get("activeScan") is not None:
            findings.append(
                Finding(
                    "RAPIDAST-ACTIVESCAN-ENABLED",
                    "ZAP activeScan block is present — confirm explicit authorization & safe policy",
                    "medium",
                    "needs_manual_verification",
                    target,
                    "Active scanning generates intrusive traffic and requires explicit scope approval.",
                    "Keep `activeScan` scoped strictly to approved staging/lab targets with minimal policy.",
                    None,
                    "high",
                    TOOL_NAME,
                )
            )
    else:
        findings.append(
            Finding(
                "RAPIDAST-NO-SCANNERS",
                "No scanners.zap block defined in config",
                "info",
                "informational",
                target,
                "Config defines no `scanners.zap` block (may target other RapiDAST scanners such as trivy/nessus/garak).",
                "Verify intended scanner blocks are configured.",
                None,
                "medium",
                TOOL_NAME,
            )
        )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-rapidast-config-audit",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"config_version": cfg_ver, "has_zap_block": isinstance(zap, dict), "secrets_redacted": True},
        limitations=["Offline YAML schema/hygiene check only; never executes RapiDAST or OWASP ZAP."],
    )


def audit_rapidast_file(path: Path) -> SecurityReport:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("RapiDAST config YAML must parse to a mapping object.")
    return audit_rapidast_data(data, str(path))
