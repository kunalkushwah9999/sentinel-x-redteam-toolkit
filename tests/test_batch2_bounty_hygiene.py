"""Tests for Batch 2 offline triage, API drift, HAR matrix, JS audit, scope matcher, HTML & bounty checks."""

from __future__ import annotations

import json
from pathlib import Path

from sxrt.analysis.har_authz_matrix import analyze_har_matrix
from sxrt.analysis.js_sourcemap_secrets import audit_js_path
from sxrt.analysis.openapi_diff import diff_openapi_specs
from sxrt.analysis.scope_matcher import check_scope_targets, classify_url
from sxrt.cli import main
from sxrt.models import Finding, SecurityReport, utc_now_iso
from sxrt.reporting.bounty_readiness import validate_submission
from sxrt.reporting.html_report import render_html_report
from sxrt.reporting.report_generator import build_evidence_manifest


def test_html_report_escapes_xss_and_locks_csp(tmp_path: Path) -> None:
    sample = tmp_path / "ev.txt"
    sample.write_text("ok", encoding="utf-8")
    now = utc_now_iso()
    rep = SecurityReport(
        tool="demo",
        version="0.2.0",
        mode="offline",
        target="<script>alert(1)</script>",
        started_at=now,
        finished_at=now,
        findings=[
            Finding(
                rule_id="R-1",
                title="<b>Title</b>",
                severity="high",
                status="potential",
                target="/x?a=<img src=x>",
                description="api_key=super_secret_token_999",
                remediation="Fix it",
                cwe="CWE-79",
            )
        ],
    )
    html_out, leaks = render_html_report(rep, build_evidence_manifest([sample]))
    assert leaks == []
    assert "default-src 'none'" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "super_secret_token_999" not in html_out
    assert "Evidence Integrity Manifest" in html_out


def test_openapi_diff_detects_auth_regression_and_drift(tmp_path: Path) -> None:
    old = tmp_path / "v1.json"
    new = tmp_path / "v2.json"
    old.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "https://api.example.test"}],
                "security": [{"bearerAuth": []}],
                "paths": {"/orders": {"get": {"responses": {"200": {"description": "ok"}}}}},
            }
        ),
        encoding="utf-8",
    )
    new.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "http://api.example.test"}],
                "paths": {
                    "/orders": {
                        "get": {
                            "deprecated": True,
                            "parameters": [{"name": "api_key", "in": "query"}],
                        }
                    },
                    "/admin/export": {"post": {}},
                },
            }
        ),
        encoding="utf-8",
    )
    rep = diff_openapi_specs(old, new)
    rules = {f.rule_id for f in rep.findings}
    assert {
        "OADIFF-NEW-OPERATION",
        "OADIFF-AUTH-REGRESSION",
        "OADIFF-NEW-SENSITIVE-QUERY",
        "OADIFF-NEWLY-DEPRECATED",
        "OADIFF-INSECURE-SERVER-ADDED",
    } <= rules


def test_har_authz_matrix_discards_values_and_compares_roles(tmp_path: Path) -> None:
    def make_har(entries: list[dict]) -> str:
        return json.dumps({"log": {"entries": entries}})

    h1 = tmp_path / "role_a.har"
    h2 = tmp_path / "role_b.har"
    h1.write_text(
        make_har(
            [
                {
                    "request": {"method": "GET", "url": "https://api.example.test/users/10", "headers": [{"name": "Authorization", "value": "Bearer SECRET_A"}]},
                    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}], "content": {"mimeType": "application/json", "text": '{"id": 10, "password_hash": "HASH_SECRET_1"}'}},
                },
                {
                    "request": {"method": "GET", "url": "https://api.example.test/admin/stats", "headers": []},
                    "response": {"status": 200, "headers": [], "content": {"mimeType": "application/json", "text": '{"ok": true}'}},
                },
            ]
        ),
        encoding="utf-8",
    )
    h2.write_text(
        make_har(
            [
                {
                    "request": {"method": "GET", "url": "https://api.example.test/users/99", "headers": [{"name": "Authorization", "value": "Bearer SECRET_B"}]},
                    "response": {"status": 200, "headers": [{"name": "Cache-Control", "value": "no-store"}], "content": {"mimeType": "application/json", "text": '{"id": 99, "password_hash": "HASH_SECRET_2"}'}},
                },
                {
                    "request": {"method": "GET", "url": "https://api.example.test/admin/stats", "headers": []},
                    "response": {"status": 403, "headers": [], "content": {"mimeType": "application/json", "text": '{"err": "no"}'}},
                },
            ]
        ),
        encoding="utf-8",
    )
    rep = analyze_har_matrix(h1, h2)
    dumped = json.dumps(rep.to_dict())
    assert "SECRET_A" not in dumped
    assert "HASH_SECRET_1" not in dumped
    rules = {f.rule_id for f in rep.findings}
    assert {"HAR-EXCESSIVE-DATA-KEY", "HAR-AUTH-CACHEABLE", "HAR-CROSS-SESSION-SAME-SCHEMA", "HAR-ROLE-STATUS-DELTA"} <= rules


def test_js_sourcemap_secrets(tmp_path: Path) -> None:
    js = tmp_path / "bundle.js"
    js.write_text(
        '//# sourceMappingURL=bundle.js.map\n'
        'el.innerHTML = userInput;\n'
        'win.postMessage(data, "*");\n'
        'localStorage.setItem("auth_token", t);\n'
        'window.addEventListener("message", (e) => handle(e.data));\n'
        'const client_secret = "super_real_client_secret_value";\n',
        encoding="utf-8",
    )
    smap = tmp_path / "bundle.js.map"
    smap.write_text(json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": ["const a = 1;"]}), encoding="utf-8")
    rep = audit_js_path(tmp_path)
    assert "super_real_client_secret_value" not in json.dumps(rep.to_dict())
    rules = {f.rule_id for f in rep.findings}
    assert {"JS-SOURCEMAP-REF", "JS-DOM-SINK", "JS-POSTMESSAGE-WILDCARD", "JS-TOKEN-WEB-STORAGE", "JS-MESSAGE-NO-ORIGIN-CHECK", "JS-SECRET-FINGERPRINT", "JS-MAP-SOURCES-CONTENT"} <= rules


def test_scope_matcher(tmp_path: Path) -> None:
    policy = {
        "approved_domains": ["app.example.test", "*.staging.example.test"],
        "excluded_domains": ["payments.staging.example.test"],
        "excluded_paths": ["/logout"],
    }
    assert classify_url("https://app.example.test/api", policy)[0] == "in_scope"
    assert classify_url("https://api.staging.example.test/v1", policy)[0] == "in_scope"
    assert classify_url("https://payments.staging.example.test/pay", policy)[0] == "excluded"
    assert classify_url("https://app.example.test/logout", policy)[0] == "excluded"
    assert classify_url("https://other.invalid/", policy)[0] == "out_of_scope"

    pf = tmp_path / "scope.json"
    tf = tmp_path / "urls.txt"
    pf.write_text(json.dumps(policy), encoding="utf-8")
    tf.write_text("# comment\nhttps://app.example.test/ok\nhttps://payments.staging.example.test/no\nhttps://other.invalid\n", encoding="utf-8")
    rep = check_scope_targets(pf, tf)
    assert rep.metadata["counts"] == {"in_scope": 1, "excluded": 1, "out_of_scope": 1}


def test_bounty_readiness_and_cli(tmp_path: Path, capsys) -> None:
    good = tmp_path / "good.json"
    good.write_text(
        json.dumps(
            {
                "title": "Missing authorization check on synthetic order record",
                "asset": "https://api.example.test/v2/orders",
                "cwe": "CWE-862",
                "severity": "high",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                "status": "verified",
                "impact": "Authenticated test user B reads synthetic order belonging to test user A.",
                "reproduction_steps": ["1. Sign in as test account A and note order ID.", "2. Request order with test account B."],
                "remediation": "Enforce server-side ownership validation.",
            }
        ),
        encoding="utf-8",
    )
    grep = validate_submission(good)
    assert grep.metadata["ready_for_manual_review"] is True
    assert grep.metadata["readiness_score"] >= 80

    weak = tmp_path / "weak.json"
    weak.write_text(
        json.dumps(
            {
                "title": "Missing X-Frame-Options security header",
                "asset": "https://api.example.test/v2/orders",
                "cwe": "CWE-862",
                "severity": "critical",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
                "status": "potential",
                "impact": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef123456",
            }
        ),
        encoding="utf-8",
    )
    existing = tmp_path / "existing.json"
    existing.write_text(json.dumps({"findings": [{"cwe": "CWE-862", "target": "https://api.example.test/v2/orders"}]}), encoding="utf-8")
    wrep = validate_submission(weak, existing)
    wrules = {f.rule_id for f in wrep.findings}
    assert {"BOUNTY-MISSING-FIELD", "BOUNTY-SEVERITY-MISMATCH", "BOUNTY-UNVERIFIED-STATUS", "BOUNTY-SECRET-LEAK", "BOUNTY-LOW-SIGNAL-RISK", "BOUNTY-DUPLICATE-RISK"} <= wrules
    assert wrep.metadata["ready_for_manual_review"] is False

    html_out = tmp_path / "out.html"
    assert main(["bounty-check", str(good)]) == 0
    capsys.readouterr()
    assert main(["report-html", str(existing), "--output", str(html_out)]) == 0
    assert "<!DOCTYPE html>" in html_out.read_text(encoding="utf-8")
