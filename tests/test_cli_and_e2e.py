"""CLI & end-to-end integration tests for `sxrt`."""

from __future__ import annotations

import json
from pathlib import Path

from sxrt.cli import main


def test_cli_end_to_end_pipeline(tmp_path: Path, capsys) -> None:
    zap = tmp_path / "zap.json"
    zap.write_text(
        json.dumps(
            {
                "@version": "2.15.0",
                "site": [
                    {
                        "@name": "https://demo.example.test",
                        "alerts": [
                            {
                                "pluginid": "10021",
                                "alert": "X-Content-Type-Options Missing",
                                "riskcode": "1",
                                "confidence": "2",
                                "cweid": "693",
                                "instances": [{"uri": "https://demo.example.test/api/v1", "method": "GET"}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    burp = tmp_path / "burp.xml"
    burp.write_text(
        """<issues><issue><type>100</type><name>Missing Header</name><host>https://demo.example.test</host><path>/api/v1</path><severity>Low</severity><confidence>Firm</confidence><vulnerabilityClassifications>CWE-693</vulnerabilityClassifications></issue></issues>""",
        encoding="utf-8",
    )
    nuc = tmp_path / "tmpl.yaml"
    nuc.write_text("id: demo-check\ninfo:\n  name: Demo\n  author: qa\n  severity: info\n  description: desc\nhttp:\n  - matchers:\n      - type: status\n        status: [200]\n", encoding="utf-8")

    zap_out = tmp_path / "zap_out.json"
    burp_out = tmp_path / "burp_out.json"
    nuc_out = tmp_path / "nuc_out.json"
    dedup_out = tmp_path / "dedup.json"
    sarif_out = tmp_path / "report.sarif"
    md_out = tmp_path / "report.md"

    assert main(["import-zap", str(zap), "--output", str(zap_out), "--fail-on-findings"]) == 1
    assert main(["import-burp", str(burp), "--output", str(burp_out)]) == 0
    assert main(["lint-nuclei", str(nuc), "--output", str(nuc_out)]) == 0
    assert main(["dedup", str(zap_out), str(burp_out), str(nuc_out), "--output", str(dedup_out)]) == 0
    assert main(["sarif-export", str(dedup_out), "--output", str(sarif_out)]) == 0
    assert main(["sarif-validate", str(sarif_out)]) == 0
    assert main(["report", str(dedup_out), "--evidence", str(zap), str(burp), "--output", str(md_out)]) == 0

    ded_data = json.loads(dedup_out.read_text(encoding="utf-8"))
    assert ded_data["metadata"]["deduped_total"] == 3
    md_text = md_out.read_text(encoding="utf-8")
    assert "Evidence Integrity Manifest" in md_text
    assert "`potential`" in md_text

    capsys.readouterr()
    assert main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]) == 0
    cvss_out = json.loads(capsys.readouterr().out)
    assert cvss_out["base_score"] == 9.8


def test_cli_cvss_and_missing_inputs(tmp_path: Path, capsys) -> None:
    assert main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["base_score"] == 9.8
    assert data["severity"] == "critical"

    assert main(["import-zap", str(tmp_path / "missing.json")]) == 2
    assert main(["diff-responses", str(tmp_path / "a.json"), str(tmp_path / "b.json")]) == 2
