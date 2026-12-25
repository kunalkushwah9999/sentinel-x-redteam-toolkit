"""Positive & negative unit tests for Batch 4 offline scope importers, GraphQL, CSP/CORS, correlation & KB."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sxrt.analysis.csp_cors_evaluator import evaluate_csp_cors_file
from sxrt.analysis.finding_correlator import correlate_reports
from sxrt.analysis.graphql_security_audit import audit_graphql_path
from sxrt.cli import main
from sxrt.programs.extra_scope_importers import (
    import_generic_csv,
    import_intigriti_json,
    import_yeswehack_json,
)
from sxrt.reporting.remediation_kb import lookup_cwe


def test_extra_platform_scope_importers(tmp_path: Path) -> None:
    inti = tmp_path / "intigriti.json"
    inti.write_text(
        json.dumps(
            {
                "domains": [
                    {"endpoint": "app.example.test", "tier": {"id": 1}},
                    {"endpoint": "*.dev.example.test", "in_scope": True},
                    {"endpoint": "status.dev.example.test", "tier": {"id": 5}},
                    {"endpoint": "https://api.example.test/v1"},
                ]
            }
        ),
        encoding="utf-8",
    )
    icfg = import_intigriti_json(inti, "Intigriti Demo")
    assert icfg.platform == "intigriti"
    assert icfg.approved_domains == ["app.example.test"]
    assert icfg.wildcard_domains == ["*.dev.example.test"]
    assert icfg.approved_urls == ["https://api.example.test/v1"]
    assert icfg.excluded_domains == ["status.dev.example.test"]

    ywh = tmp_path / "ywh.json"
    ywh.write_text(
        json.dumps(
            {
                "scopes": [{"scope": "web.example.test"}, {"scope": "*.qa.example.test"}],
                "out_of_scope": [{"scope": "billing.qa.example.test"}],
            }
        ),
        encoding="utf-8",
    )
    ycfg = import_yeswehack_json(ywh, "YWH Demo")
    assert ycfg.platform == "yeswehack"
    assert ycfg.approved_domains == ["web.example.test"]
    assert ycfg.wildcard_domains == ["*.qa.example.test"]
    assert ycfg.excluded_domains == ["billing.qa.example.test"]

    gcsv = tmp_path / "generic.csv"
    gcsv.write_text(
        "identifier,scope,notes\n127.0.0.1,in,Local lab\n/reset,out,Do not hit\n",
        encoding="utf-8",
    )
    gcfg = import_generic_csv(gcsv, "Self Lab", platform="local_lab")
    assert gcfg.mode == "self-hosted-lab"
    assert gcfg.approved_domains == ["127.0.0.1"]
    assert gcfg.excluded_domains == ["/reset"]

    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("foo,bar\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="identifier"):
        import_generic_csv(bad_csv, "Bad")


def test_graphql_security_audit_positive_and_negative(tmp_path: Path) -> None:
    vuln = tmp_path / "vuln.json"
    vuln.write_text(
        json.dumps(
            {
                "environment": "prod",
                "introspection_enabled": True,
                "debug": True,
                "batching_enabled": True,
                "sdl": (
                    "type User { id: ID! posts: [Post!]! passwordHash: String }\n"
                    "type Post { id: ID! author: User! }\n"
                    "type Query { users: [User!]! }\n"
                    "type Mutation { deleteUser(id: ID!): Boolean }\n"
                ),
            }
        ),
        encoding="utf-8",
    )
    vrep = audit_graphql_path(vuln)
    vrules = {f.rule_id for f in vrep.findings}
    assert {
        "GQL-CFG-INTROSPECTION-PROD",
        "GQL-CFG-DEBUG-STACKTRACE",
        "GQL-CFG-DEPTH-LIMIT",
        "GQL-CFG-NO-COMPLEXITY-LIMIT",
        "GQL-CFG-UNBOUNDED-BATCH",
        "GQL-CFG-ALIAS-LIMIT",
        "GQL-CYCLIC-TYPE-PATH",
        "GQL-UNPAGINATED-LIST",
        "GQL-MUTATION-NO-AUTH-DIRECTIVE",
        "GQL-SENSITIVE-FIELD",
    } <= vrules

    safe = tmp_path / "safe.json"
    safe.write_text(
        json.dumps(
            {
                "environment": "prod",
                "introspection_enabled": False,
                "debug": False,
                "max_depth": 6,
                "max_complexity": 200,
                "max_aliases": 5,
                "batching_enabled": False,
                "sdl": (
                    "type Item { id: ID! title: String }\n"
                    "type Query { items(first: Int!): [Item!]! }\n"
                    "type Mutation { updateItem(id: ID!): Item @auth }\n"
                ),
            }
        ),
        encoding="utf-8",
    )
    srep = audit_graphql_path(safe)
    assert srep.findings == []


def test_csp_cors_evaluator_positive_and_negative(tmp_path: Path) -> None:
    weak = tmp_path / "weak.json"
    weak.write_text(
        json.dumps(
            {
                "csp": "script-src 'unsafe-inline' 'unsafe-eval' https: data:",
                "cors": {
                    "allowed_origins": ["*", "null"],
                    "allow_credentials": True,
                    "reflect_origin": True,
                    "allowlist_enforced": False,
                    "origin_regexes": ["example.com"],
                    "vary_origin": False,
                },
            }
        ),
        encoding="utf-8",
    )
    wrep = evaluate_csp_cors_file(weak)
    wrules = {f.rule_id for f in wrep.findings}
    assert {
        "CSP-SCRIPT-UNSAFE-INLINE",
        "CSP-SCRIPT-UNSAFE-EVAL",
        "CSP-SCRIPT-BROAD-SOURCE",
        "CSP-MISSING-OBJECT-SRC",
        "CSP-MISSING-BASE-URI",
        "CSP-MISSING-FRAME-ANCESTORS",
        "CORS-WILDCARD-CREDENTIALS",
        "CORS-ALLOW-NULL-ORIGIN",
        "CORS-BLIND-REFLECTION",
        "CORS-UNANCHORED-REGEX",
        "CORS-UNESCAPED-DOT-REGEX",
        "CORS-MISSING-VARY-ORIGIN",
    } <= wrules

    strict = tmp_path / "strict.json"
    strict.write_text(
        json.dumps(
            {
                "csp": "default-src 'none'; script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
                "cors": {
                    "allowed_origins": ["https://app.example.test"],
                    "allow_credentials": True,
                    "origin_regexes": [r"^https://sub\.example\.test$"],
                    "vary_origin": True,
                },
            }
        ),
        encoding="utf-8",
    )
    assert evaluate_csp_cors_file(strict).findings == []


def test_finding_correlator_preserves_potential_and_ranks(tmp_path: Path) -> None:
    r1 = tmp_path / "r1.json"
    r2 = tmp_path / "r2.json"
    r1.write_text(
        json.dumps(
            {
                "tool": "zap",
                "findings": [
                    {
                        "rule_id": "ZAP-1",
                        "title": "Auth warning",
                        "severity": "high",
                        "status": "potential",
                        "target": "GET https://api.example.test/users/42?k=v",
                        "description": "d1",
                        "remediation": "r1",
                        "cwe": "CWE-639",
                        "confidence": "medium",
                        "source_tool": "owasp-zap",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    r2.write_text(
        json.dumps(
            {
                "tool": "har",
                "findings": [
                    {
                        "rule_id": "HAR-1",
                        "title": "Schema overlap",
                        "severity": "medium",
                        "status": "potential",
                        "target": "https://api.example.test/users/99",
                        "description": "d2",
                        "remediation": "r2",
                        "cwe": "CWE-639",
                        "confidence": "low",
                        "source_tool": "har_authz_matrix",
                    },
                    {
                        "rule_id": "HDR-1",
                        "title": "Banner",
                        "severity": "info",
                        "status": "informational",
                        "target": "https://api.example.test/",
                        "description": "info",
                        "remediation": "suppress",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    crep = correlate_reports([r1, r2])
    assert crep.metadata["multi_source_clusters"] == 1
    top = crep.findings[0]
    assert top.cwe == "CWE-639"
    assert top.status == "potential"
    assert top.evidence["priority_tier"] in {"P1", "P2"}
    assert set(top.evidence["source_tools"]) == {"owasp-zap", "har_authz_matrix"}


def test_remediation_kb_and_cli_batch4(tmp_path: Path, capsys) -> None:
    assert lookup_cwe("639")["found"] is True
    assert lookup_cwe("CWE-999999")["found"] is False

    rep_file = tmp_path / "corr.json"
    rep_file.write_text(
        json.dumps(
            {
                "tool": "finding_correlator",
                "findings": [
                    {
                        "rule_id": "CORR-CWE-639",
                        "title": "BOLA review item",
                        "severity": "high",
                        "status": "potential",
                        "target": "api.example.test/users/{int}",
                        "description": "api_key=super_secret_val_123",
                        "remediation": "Enforce ownership check.",
                        "cwe": "CWE-639",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    md_out = tmp_path / "draft.md"
    assert main(["kb-lookup", "CWE-89"]) == 0
    capsys.readouterr()
    assert main(["kb-lookup", "CWE-999999"]) == 1
    capsys.readouterr()
    assert main(["draft-report", str(rep_file), "--output", str(md_out)]) == 0
    text = md_out.read_text(encoding="utf-8")
    assert "MANUAL VERIFICATION REQUIRED" in text
    assert "API1:2023" in text
    assert "super_secret_val_123" not in text

    inti = tmp_path / "i.json"
    inti.write_text(json.dumps({"domains": [{"endpoint": "app.example.test"}]}), encoding="utf-8")
    assert main(["program-import", str(inti), "--source-format", "intigriti-json", "--name", "I"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["platform"] == "intigriti"
