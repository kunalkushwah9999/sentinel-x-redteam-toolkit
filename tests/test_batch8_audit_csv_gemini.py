"""Tests for Batch 8: RapiDAST config auditor, formula-safe CSV exporter & optional Gemini triage adapter."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from sxrt.ai.gemini_triage_adapter import build_sanitized_prompt_payload, run_gemini_triage
from sxrt.cli import main
from sxrt.models import Finding, SecurityReport, utc_now_iso
from sxrt.reporting.csv_report import neutralize_csv_cell, render_csv_report
from sxrt.validators.rapidast_config_auditor import audit_rapidast_file


def _sample_report() -> SecurityReport:
    now = utc_now_iso()
    return SecurityReport(
        tool="demo",
        version="0.8.0",
        mode="offline",
        target="https://app.example.test",
        started_at=now,
        finished_at=now,
        findings=[
            Finding(
                rule_id="R-1",
                title="=cmd|' /C calc'!A0",
                severity="high",
                status="potential",
                target="/api/users",
                description="api_key=RAW_SECRET_VALUE_999",
                remediation="Fix ownership check.",
                cwe="CWE-639",
            )
        ],
    )


def test_rapidast_config_auditor_redacts_and_flags(tmp_path: Path) -> None:
    bad = tmp_path / "rapidast.yaml"
    bad.write_text(
        """application:
  shortName: Demo
  url: http://staging.example.test
general:
  authentication:
    type: http_basic
    parameters:
      username: qa
      password: SUPER_SECRET_YAML_PW
scanners:
  zap:
    passiveScan:
      disabledRules: "2,10015,10024,10027,10054,10096"
    activeScan:
      policy: API-scan-minimal
""",
        encoding="utf-8",
    )
    rep = audit_rapidast_file(bad)
    assert "SUPER_SECRET_YAML_PW" not in json.dumps(rep.to_dict())
    rules = {f.rule_id for f in rep.findings}
    assert {
        "RAPIDAST-MISSING-VERSION",
        "RAPIDAST-INSECURE-APP-URL",
        "RAPIDAST-HARDCODED-AUTH-PARAM",
        "RAPIDAST-MANY-DISABLED-RULES",
        "RAPIDAST-ACTIVESCAN-ENABLED",
    } <= rules

    clean = tmp_path / "clean.yaml"
    clean.write_text(
        """config:
  configVersion: 6
application:
  shortName: Clean
  url: https://staging.example.test
general:
  authentication:
    type: http_basic
    parameters:
      username: ${SCAN_USER}
      password: ${SCAN_PASS}
scanners:
  zap:
    passiveScan:
      disabledRules: "2"
""",
        encoding="utf-8",
    )
    assert audit_rapidast_file(clean).findings == []


def test_csv_report_neutralizes_formulas_and_redacts() -> None:
    assert neutralize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert neutralize_csv_cell("+1+1") == "'+1+1"
    assert neutralize_csv_cell("-cmd") == "'-cmd"
    assert neutralize_csv_cell("@foo") == "'@foo"

    csv_text, leaks = render_csv_report(_sample_report())
    assert leaks == []
    assert "'=cmd|' /C calc'!A0" in csv_text
    assert "RAW_SECRET_VALUE_999" not in csv_text
    assert "rule_id,severity,status" in csv_text


def test_gemini_triage_adapter_offline_and_mocked_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    rep = _sample_report()

    # Default strictly offline
    off = run_gemini_triage(rep, send_to_gemini=False)
    assert off["provider"] == "offline-deterministic"
    assert off["remote_ai_calls"] == 0
    assert off["triage_items"][0]["status_preserved"] == "potential"
    assert off["triage_items"][0]["owasp_ref"].startswith("API1:2023")

    # Missing env var rejected cleanly
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        run_gemini_triage(rep, send_to_gemini=True)

    # Secret leak blocked before HTTP call
    leaky_rep = _sample_report()
    leaky_rep.findings[0].description = "AKIA1234567890ABCDEF"
    _, leaks = build_sanitized_prompt_payload(leaky_rep)
    assert leaks
    monkeypatch.setenv("GEMINI_API_KEY", "test-dummy-env-key")
    with pytest.raises(ValueError, match="secret-leak gate"):
        run_gemini_triage(leaky_rep, send_to_gemini=True)

    # Mocked Gemini opt-in returns parsed analysis without hitting network
    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def fake_opener(req, timeout=20.0):
        assert req.get_header("X-goog-api-key") == "test-dummy-env-key"
        return _FakeResp(
            json.dumps(
                {"candidates": [{"content": {"parts": [{"text": "Verify ownership on synthetic test records."}]}}]}
            ).encode("utf-8")
        )

    online = run_gemini_triage(rep, send_to_gemini=True, opener=fake_opener)
    assert online["provider"] == "gemini"
    assert online["remote_ai_calls"] == 1
    assert online["never_auto_promoted_to_verified"] is True
    assert "synthetic test records" in online["analysis_text"]


def test_cli_batch8_commands(tmp_path: Path, capsys) -> None:
    rf = tmp_path / "rep.json"
    rf.write_text(json.dumps(_sample_report().to_dict()), encoding="utf-8")
    csv_out = tmp_path / "out.csv"
    assert main(["report-csv", str(rf), "--output", str(csv_out)]) == 0
    assert "'=cmd" in csv_out.read_text(encoding="utf-8")

    assert main(["ai-triage", str(rf)]) == 0
    tdata = json.loads(capsys.readouterr().out)
    assert tdata["remote_ai_calls"] == 0

    rd = tmp_path / "r.yaml"
    rd.write_text("config:\n  configVersion: 6\napplication:\n  url: https://app.example.test\nscanners:\n  zap: {}\n", encoding="utf-8")
    assert main(["audit-rapidast", str(rd)]) == 0
