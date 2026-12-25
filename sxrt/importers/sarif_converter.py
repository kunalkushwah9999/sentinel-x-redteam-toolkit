"""OASIS SARIF v2.1.0 exporter & structural validator."""

from __future__ import annotations

from typing import Any

from sxrt.models import SecurityReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SEV_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def report_to_sarif(report: SecurityReport) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            props: dict[str, Any] = {"tags": [f.cwe] if f.cwe else []}
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title[:160]},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": SEV_TO_LEVEL.get(f.severity, "note")},
                "properties": props,
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEV_TO_LEVEL.get(f.severity, "note"),
                "message": {"text": f"{f.title} ({f.status}) — {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                        }
                    }
                ],
                "partialFingerprints": {"sxrtFingerprint/v1": f.fingerprint()},
                "properties": {
                    "severity": f.severity,
                    "status": f.status,
                    "confidence": f.confidence,
                    "cwe": f.cwe,
                    "source_tool": f.source_tool,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": f"SENTINEL-X ({report.tool})",
                        "version": report.version,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def validate_sarif(doc: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    if not isinstance(doc, dict):
        return ["SARIF root must be a JSON object."]
    if doc.get("version") != "2.1.0":
        issues.append(f"Expected SARIF version '2.1.0', got {doc.get('version')!r}.")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        issues.append("SARIF document must contain a non-empty 'runs' array.")
        return issues
    for idx, run in enumerate(runs):
        driver = ((run.get("tool") or {}).get("driver")) if isinstance(run, dict) else None
        if not isinstance(driver, dict) or not driver.get("name"):
            issues.append(f"runs[{idx}].tool.driver.name is missing.")
        if not isinstance(run.get("results"), list):
            issues.append(f"runs[{idx}].results must be a list.")
    return issues
