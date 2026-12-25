"""Tests for unified models, secret redaction, ZAP/Burp importers, and SARIF v2.1.0."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sxrt.importers.burp_importer import import_burp_file
from sxrt.importers.sarif_converter import report_to_sarif, validate_sarif
from sxrt.importers.zap_importer import import_zap_file
from sxrt.models import Finding, redact_text, strip_html


def test_redact_text_and_strip_html() -> None:
    jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234"
    raw = f"Authorization: Bearer abcdef123456 token={jwt_like} api_key=my_super_secret_key AKIA1234567890ABCDEF"
    red = redact_text(raw)
    assert "abcdef123456" not in red
    assert jwt_like not in red
    assert "my_super_secret_key" not in red
    assert "AKIA1234567890ABCDEF" not in red
    assert "<REDACTED" in red
    assert strip_html("<p>Hello <b>world</b></p>") == "Hello world"


def test_finding_normalizes_cwe_and_redacts() -> None:
    f = Finding(
        rule_id="TEST-1",
        title="Bearer secretvalue123",
        severity="UNKNOWN",
        status="BAD",
        target="https://example.test",
        description="api_key=verysecret999",
        remediation="Fix it",
        cwe="79",
    )
    assert f.severity == "info"
    assert f.status == "potential"
    assert f.cwe == "CWE-79"
    assert "secretvalue123" not in f.title
    assert "verysecret999" not in f.description


def test_zap_importer_omits_raw_attack_and_hashes_evidence(tmp_path: Path) -> None:
    zap_doc = {
        "@version": "2.15.0",
        "site": [
            {
                "@name": "https://app.example.test",
                "alerts": [
                    {
                        "pluginid": "10038",
                        "alert": "Content Security Policy (CSP) Header Not Set",
                        "riskcode": "2",
                        "confidence": "3",
                        "cweid": "693",
                        "wascid": "15",
                        "desc": "<p>CSP header missing.</p>",
                        "solution": "<p>Add strict CSP.</p>",
                        "instances": [
                            {
                                "uri": "https://app.example.test/search?q=secret_query_val",
                                "method": "get",
                                "param": "q",
                                "attack": "RAW_ATTACK_MARKER",
                                "evidence": "raw_evidence_value",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(zap_doc), encoding="utf-8")
    report = import_zap_file(p)
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.rule_id == "ZAP-10038"
    assert f.severity == "medium"
    assert f.status == "potential"
    assert f.cwe == "CWE-693"
    assert "secret_query_val" not in f.target
    dumped = json.dumps(report.to_dict())
    assert "RAW_ATTACK_MARKER" not in dumped
    assert "raw_evidence_value" not in dumped
    assert f.evidence["evidence_sha256_prefix"]


def test_zap_importer_rejects_bad_schema(tmp_path: Path) -> None:
    p = tmp_path / "bad_zap.json"
    p.write_text('{"nope": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="site"):
        import_zap_file(p)


def test_burp_issues_items_json_and_xxe_safety(tmp_path: Path) -> None:
    issues_xml = tmp_path / "issues.xml"
    issues_xml.write_text(
        """<issues burpVersion="2024.1">
  <issue>
    <type>2097920</type>
    <name>Sample Header Issue</name>
    <host>https://app.example.test</host>
    <path>/api/items?token=secret123</path>
    <severity>Medium</severity>
    <confidence>Firm</confidence>
    <vulnerabilityClassifications>CWE-693: Protection Mechanism Failure</vulnerabilityClassifications>
    <issueBackground><p>Background info.</p></issueBackground>
    <remediationBackground><p>Remediation guidance.</p></remediationBackground>
    <requestresponse><request>RAW_HTTP_COOKIE=abc</request></requestresponse>
  </issue>
</issues>""",
        encoding="utf-8",
    )
    rep = import_burp_file(issues_xml)
    assert len(rep.findings) == 1
    assert rep.findings[0].cwe == "CWE-693"
    assert rep.findings[0].status == "potential"
    assert "secret123" not in json.dumps(rep.to_dict())
    assert "RAW_HTTP_COOKIE" not in json.dumps(rep.to_dict())

    items_xml = tmp_path / "items.xml"
    items_xml.write_text(
        """<items><item><method>POST</method><url>https://app.example.test/v1/login?a=1</url><status>200</status></item></items>""",
        encoding="utf-8",
    )
    hist = import_burp_file(items_xml)
    assert hist.metadata["unique_endpoints"] == 1
    assert hist.metadata["endpoints"][0]["path"] == "/v1/login"

    bjson = tmp_path / "burp.json"
    bjson.write_text(
        json.dumps({"issues": [{"type": "123", "name": "Test JSON", "severity": "High", "confidence": "Certain", "path": "/a?k=v", "cwe": "CWE-862"}]}),
        encoding="utf-8",
    )
    jrep = import_burp_file(bjson)
    assert len(jrep.findings) == 1
    assert jrep.findings[0].severity == "high"
    assert "?k=v" not in jrep.findings[0].target

    xxe = tmp_path / "xxe.xml"
    xxe.write_text('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><issues><issue><name>&xxe;</name></issue></issues>', encoding="utf-8")
    with pytest.raises(Exception):
        import_burp_file(xxe)


def test_sarif_export_and_validation(tmp_path: Path) -> None:
    bjson = tmp_path / "burp.json"
    bjson.write_text(json.dumps({"issues": [{"type": "1", "name": "Sample", "severity": "high", "path": "/api/v1", "cwe": "CWE-862"}]}), encoding="utf-8")
    rep = import_burp_file(bjson)
    sarif = report_to_sarif(rep)
    assert validate_sarif(sarif) == []
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    assert validate_sarif({"version": "1.0", "runs": []}) != []
