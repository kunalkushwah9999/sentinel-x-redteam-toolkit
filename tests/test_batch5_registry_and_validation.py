"""Tests for Batch 5 tool registry, offline planner, SARIF importer, retest diff, validator, executive report & loopback API check."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sxrt.ai.offline_planner import build_offline_plan
from sxrt.ai.tool_registry import get_tool_registry
from sxrt.analysis.retest_diff import diff_retest_reports
from sxrt.checks.lab_api_baseline import run_lab_api_baseline
from sxrt.cli import build_parser, main
from sxrt.importers.sarif_converter import report_to_sarif
from sxrt.importers.sarif_importer import import_sarif_data
from sxrt.models import Finding, SecurityReport, utc_now_iso
from sxrt.programs.program_config import ProgramConfig
from sxrt.reporting.executive_report import render_executive_report
from sxrt.validation.finding_validator import validate_report_findings


def test_tool_registry_matches_real_cli_and_no_external_scanners() -> None:
    parser = build_parser()
    subparsers_action = next(a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict))
    cli_commands = set(subparsers_action.choices.keys())

    reg = get_tool_registry()
    assert reg["external_active_scanning_enabled"] is False
    names = {t["name"] for t in reg["tools"]}
    assert names <= cli_commands
    for banned in ("sqlmap", "ffuf", "katana", "exploit", "sqli-scan", "ssrf-probe"):
        assert banned not in names
    assert get_tool_registry("lab-api-check")["tools"][0]["mode"] == "loopback-only"
    assert get_tool_registry("nonexistent-tool")["found"] is False


def test_offline_planner_proposes_only_offline_and_loopback(tmp_path: Path) -> None:
    (tmp_path / "zap.json").write_text(json.dumps({"site": []}), encoding="utf-8")
    (tmp_path / "api.json").write_text(json.dumps({"openapi": "3.0.3", "paths": {}}), encoding="utf-8")
    (tmp_path / "schema.graphql").write_text("type Query { ok: Boolean }\n", encoding="utf-8")
    (tmp_path / "app.js").write_text("console.log(1)\n", encoding="utf-8")
    prog = tmp_path / "lab.json"
    prog.write_text(
        json.dumps({"program_name": "Lab", "platform": "local_lab", "mode": "self-hosted-lab", "approved_domains": ["127.0.0.1"], "allowed_schemes": ["http"], "allowed_ports": [8080]}),
        encoding="utf-8",
    )
    plan = build_offline_plan(tmp_path, prog)
    assert plan["requires_explicit_approval"] is True
    assert plan["external_active_scanning_enabled"] is False
    assert plan["remote_ai_calls"] == 0
    tools = {s["tool"] for s in plan["steps"]}
    assert {"program-validate", "import-zap", "audit-api", "audit-graphql", "audit-js", "lab-check"} <= tools
    assert all(s["mode"] in {"offline", "loopback-only"} for s in plan["steps"])


def test_sarif_roundtrip_and_retest_diff(tmp_path: Path) -> None:
    now = utc_now_iso()
    orig = SecurityReport(
        tool="demo",
        version="0.5.0",
        mode="offline",
        target="demo",
        started_at=now,
        finished_at=now,
        findings=[
            Finding("R-1", "Issue One", "high", "potential", "/a", "api_key=RAW_SECRET_999", "Fix A", "CWE-639"),
            Finding("R-2", "Issue Two", "medium", "potential", "/b", "desc b", "Fix B", "CWE-200"),
        ],
    )
    sarif = report_to_sarif(orig)
    imported = import_sarif_data(sarif, "roundtrip.sarif")
    assert len(imported.findings) == 2
    assert all(f.status == "potential" for f in imported.findings)
    assert "RAW_SECRET_999" not in json.dumps(imported.to_dict())

    base_p = tmp_path / "base.json"
    retest_p = tmp_path / "retest.json"
    base_p.write_text(json.dumps(orig.to_dict()), encoding="utf-8")
    retest_doc = {
        **orig.to_dict(),
        "findings": [
            {**orig.findings[0].to_dict(), "severity": "low"},
            Finding("R-3", "New Issue", "high", "potential", "/c", "new", "Fix C", "CWE-306").to_dict(),
        ],
    }
    retest_p.write_text(json.dumps(retest_doc), encoding="utf-8")
    rd = diff_retest_reports(base_p, retest_p)
    assert rd.metadata["resolved_count"] == 1
    assert rd.metadata["new_count"] == 1
    assert rd.metadata["severity_changed_count"] == 1


def test_finding_validator_and_executive_report(tmp_path: Path, capsys) -> None:
    rep_p = tmp_path / "bad_report.json"
    rep_p.write_text(
        json.dumps(
            {
                "tool": "demo",
                "findings": [
                    {
                        "rule_id": "R-1",
                        "title": "Fake Verified",
                        "severity": "critical",
                        "status": "verified",
                        "target": "/api",
                        "remediation": "Fix",
                        "cwe": "CWE-89",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    },
                    {
                        "rule_id": "R-2",
                        "title": "Leak",
                        "severity": "high",
                        "status": "potential",
                        "target": "/tok",
                        "remediation": "Redact",
                        "description": "AKIA1234567890ABCDEF",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    vrep = validate_report_findings(rep_p)
    vrules = {f.rule_id for f in vrep.findings}
    assert {"VAL-UNBACKED-VERIFIED", "VAL-CVSS-SEVERITY-MISMATCH", "VAL-SECRET-LEAK"} <= vrules
    assert vrep.metadata["valid"] is False

    exec_md = tmp_path / "exec.md"
    assert main(["executive-report", str(rep_p), "--output", str(exec_md)]) == 0
    md = exec_md.read_text(encoding="utf-8")
    assert "Verification Status Breakdown" in md
    assert "Status Honesty Notice" in md

    assert main(["registry", "--tool", "validate-findings"]) == 0
    reg_out = json.loads(capsys.readouterr().out)
    assert reg_out["found"] is True


class _MockApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_HEAD(self) -> None:  # noqa: N802
        if self.path == "/api/items":
            self.send_response(404)
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/items":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b'{"items":[]}')
        elif self.path == "/api/clean":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
        elif self.path == "/graphql":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>GraphiQL Explorer</html>")
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture()
def mock_api_url():
    srv = HTTPServer(("127.0.0.1", 0), _MockApiHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_lab_api_baseline_against_local_mock(mock_api_url) -> None:
    base_url, port = mock_api_url
    cfg = ProgramConfig.from_dict(
        {
            "program_name": "Local API Lab",
            "platform": "local_lab",
            "mode": "self-hosted-lab",
            "approved_domains": ["127.0.0.1"],
            "allowed_schemes": ["http"],
            "allowed_ports": [port],
            "rate_limit_rps": 50.0,
            "max_requests": 20,
            "timeout_seconds": 3.0,
        }
    )
    rep = run_lab_api_baseline(cfg, base_url, paths=["/api/items", "/api/clean"])
    rules = {f.rule_id for f in rep.findings}
    assert {"LABAPI-HEAD-GET-PARITY", "LABAPI-JSON-CONTENT-TYPE", "LABAPI-GRAPHQL-UI-PRESENT"} <= rules
    assert not any(f.target.endswith("/api/clean") for f in rep.findings)
    assert rep.metadata["loopback_only_enforced"] is True
