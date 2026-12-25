"""Tests for Nuclei linter, dedup/CWE/CVSS, scope/project, headers, API, inventory, auth, source, diff, and report."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from sxrt.analysis.api_schema_analyzer import analyze_schema_file
from sxrt.analysis.auth_jwt_config_reviewer import review_auth_file
from sxrt.analysis.dedup_cwe_cvss import cvss31_base, deduplicate_reports
from sxrt.analysis.endpoint_js_inventory import build_inventory, normalize_path
from sxrt.analysis.headers_cookies_tls_baseline import assess_baseline_file
from sxrt.analysis.response_diff import diff_responses
from sxrt.analysis.scope_project_tracker import summarize_project, validate_scope_policy
from sxrt.analysis.source_deps_reviewer import review_source_path
from sxrt.reporting.report_generator import build_evidence_manifest, render_markdown_report
from sxrt.validators.nuclei_template_auditor import audit_templates_path


def test_nuclei_template_auditor_flags_hygiene_and_high_risk(tmp_path: Path) -> None:
    good = tmp_path / "good.yaml"
    good.write_text(
        """id: sample-header-check
info:
  name: Sample Header Check
  author: security-team
  severity: low
  description: Checks header configuration.
  tags: headers,config
  classification:
    cwe-id: CWE-693
http:
  - method: GET
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["expected-marker"]
""",
        encoding="utf-8",
    )
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        """id: Bad ID
info:
  name: Missing fields
  severity: ultra
code:
  - matchers:
      - type: status
        status: [200]
""",
        encoding="utf-8",
    )
    rep = audit_templates_path(tmp_path)
    rules = {f.rule_id for f in rep.findings}
    assert "NUCLEI-INVALID-ID" in rules
    assert "NUCLEI-INVALID-SEVERITY" in rules
    assert "NUCLEI-HIGH-RISK-PROTOCOL" in rules
    assert "NUCLEI-STATUS-ONLY-MATCHER" in rules
    assert rep.metadata["templates_parsed"] == 2


def test_cvss31_and_dedup(tmp_path: Path) -> None:
    # Standard FIRST CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H == 9.8
    assert cvss31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["base_score"] == 9.8
    assert cvss31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")["base_score"] == 6.1
    assert cvss31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")["base_score"] == 0.0
    with pytest.raises(ValueError):
        cvss31_base("CVSS:2.0/AV:N")

    r1 = tmp_path / "r1.json"
    r2 = tmp_path / "r2.json"
    f_shared = {"rule_id": "R-1", "title": "Issue", "severity": "low", "status": "potential", "target": "/a", "description": "d", "remediation": "r", "cwe": "CWE-693", "source_tool": "zap"}
    f_dup_high = {**f_shared, "severity": "high", "source_tool": "burp"}
    r1.write_text(json.dumps({"tool": "zap", "findings": [f_shared]}), encoding="utf-8")
    r2.write_text(json.dumps({"tool": "burp", "findings": [f_dup_high]}), encoding="utf-8")
    ded = deduplicate_reports([r1, r2])
    assert ded.metadata["duplicates_removed"] == 1
    assert ded.findings[0].severity == "high"
    assert ded.findings[0].status == "potential"
    assert set(ded.findings[0].evidence["sources"]) == {"zap", "burp"}


def test_scope_policy_and_project_tracker(tmp_path: Path) -> None:
    rep = validate_scope_policy({"approved_domains": ["*.example.test"], "rate_limit_rps": 50}, "scope.json")
    rules = {f.rule_id for f in rep.findings}
    assert {"SCOPE-NO-AUTH-REF", "SCOPE-NO-WINDOW", "SCOPE-WILDCARD-NO-EXCLUSIONS", "SCOPE-RATE-LIMIT-REVIEW"} <= rules

    proj = tmp_path / "proj.json"
    proj.write_text(json.dumps({"name": "Demo", "items": [{"id": "1", "lifecycle": "open"}, {"id": "2", "lifecycle": "retest"}, {"id": "3", "lifecycle": "bogus"}]}), encoding="utf-8")
    prep = summarize_project(proj)
    assert prep.metadata["total_items"] == 3
    assert any(f.rule_id == "PROJ-INVALID-LIFECYCLE" for f in prep.findings)


def test_headers_cookies_tls_baseline(tmp_path: Path) -> None:
    cfg = {
        "url": "https://app.example.test",
        "headers": {
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "Set-Cookie": ["sid=SUPER_SECRET_COOKIE_VALUE; SameSite=None"],
            "Server": "nginx/1.24",
        },
        "tls": {"protocols": ["TLSv1.0"], "ciphers": ["TLS_RSA_WITH_RC4_128_SHA"], "cert_days_remaining": 5, "self_signed": True},
    }
    p = tmp_path / "baseline.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    rep = assess_baseline_file(p)
    dumped = json.dumps(rep.to_dict())
    assert "SUPER_SECRET_COOKIE_VALUE" not in dumped
    rules = {f.rule_id for f in rep.findings}
    assert {"HDR-MISSING-HSTS", "HDR-CSP-UNSAFE", "HDR-CORS-WILDCARD-CREDS", "COOKIE-MISSING-SECURE", "COOKIE-SAMESITE-NONE-INSECURE", "TLS-LEGACY-PROTOCOL", "TLS-WEAK-CIPHER", "TLS-CERT-EXPIRING", "TLS-CERT-TRUST"} <= rules


def test_api_schema_analyzer_openapi_postman_graphql(tmp_path: Path) -> None:
    oa = tmp_path / "openapi.json"
    oa.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "http://api.example.test"}],
                "paths": {
                    "/users": {
                        "post": {
                            "deprecated": True,
                            "parameters": [{"name": "api_key", "in": "query"}],
                        }
                    }
                },
                "components": {"schemas": {"User": {"properties": {"passwordHash": {"type": "string"}}}}},
            }
        ),
        encoding="utf-8",
    )
    oa_rep = analyze_schema_file(oa)
    oa_rules = {f.rule_id for f in oa_rep.findings}
    assert {"API-INSECURE-SERVER-URL", "API-NO-SECURITY-SCHEMES", "API-UNAUTH-OPERATION", "API-DEPRECATED-OP", "API-SENSITIVE-QUERY-PARAM", "API-SENSITIVE-SCHEMA-PROP"} <= oa_rules

    pm = tmp_path / "col.json"
    pm.write_text(
        json.dumps(
            {
                "info": {"name": "demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                "item": [{"name": "Get Me", "request": {"method": "GET", "url": "http://api.example.test/me", "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "HARDCODED_PM_TOKEN_12345"}]}}}],
            }
        ),
        encoding="utf-8",
    )
    pm_rep = analyze_schema_file(pm)
    assert "HARDCODED_PM_TOKEN_12345" not in json.dumps(pm_rep.to_dict())
    assert {"POSTMAN-HARDCODED-AUTH", "POSTMAN-INSECURE-URL"} <= {f.rule_id for f in pm_rep.findings}

    gql = tmp_path / "schema.graphql"
    gql.write_text("type User { id: ID! apiKey: String }\ntype Mutation { deleteUser(id: ID!): Boolean }\n", encoding="utf-8")
    gql_rep = analyze_schema_file(gql)
    assert {"GQL-MUTATION-NO-AUTH-DIRECTIVE", "GQL-SENSITIVE-FIELD"} <= {f.rule_id for f in gql_rep.findings}


def test_endpoint_inventory_normalizes_and_strips_values(tmp_path: Path) -> None:
    assert normalize_path("/users/42/orders/550e8400-e29b-41d4-a716-446655440000") == "/users/{int}/orders/{uuid}"
    js = tmp_path / "app.js"
    js.write_text('fetch("/api/v1/users/123?token=DO_NOT_KEEP"); const x = "https://thirdparty.other/track?a=1";', encoding="utf-8")
    txt = tmp_path / "urls.txt"
    txt.write_text("https://app.example.test/items/507f1f77bcf86cd799439011?secret=HIDDEN_VAL\n", encoding="utf-8")
    rep = build_inventory(tmp_path, approved_hosts=["example.test"])
    dumped = json.dumps(rep.to_dict())
    assert "DO_NOT_KEEP" not in dumped
    assert "HIDDEN_VAL" not in dumped
    assert "token" in rep.metadata["top_params"]
    assert any(f.rule_id == "INV-OUT-OF-SCOPE-HOST" and f.target == "thirdparty.other" for f in rep.findings)


def test_auth_jwt_config_reviewer(tmp_path: Path) -> None:
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps({"keys": [{"kid": "k1", "kty": "RSA", "alg": "none", "n": "AQAB", "d": "PRIVATE_EXP"}]}), encoding="utf-8")
    rep = review_auth_file(jwks)
    assert "PRIVATE_EXP" not in json.dumps(rep.to_dict())
    assert {"JWKS-PRIVATE-MATERIAL", "JWKS-WEAK-RSA-KEY", "JWKS-ALG-NONE", "JWKS-MISSING-USE"} <= {f.rule_id for f in rep.findings}

    hdr = base64.urlsafe_b64encode(b'{"alg":"none","jku":"https://evil.test/jwks"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(b'{"sub":"u1"}').rstrip(b"=").decode()
    tok = tmp_path / "token.txt"
    tok.write_text(f"{hdr}.{pld}.sigpart", encoding="utf-8")
    trep = review_auth_file(tok)
    assert {"JWT-UNSIGNED-TOKEN", "JWT-MISSING-CLAIM", "JWT-EMBEDDED-KEY-HEADER"} <= {f.rule_id for f in trep.findings}

    oidc = tmp_path / "oidc.json"
    oidc.write_text(json.dumps({"issuer": "http://idp.example.test", "response_types_supported": ["token"], "redirect_uris": ["https://app.example.test/*"], "pkce_required": False, "default_role": "admin"}), encoding="utf-8")
    orep = review_auth_file(oidc)
    assert {"OIDC-INSECURE-ENDPOINT", "OAUTH-IMPLICIT-FLOW", "OAUTH-WILDCARD-REDIRECT", "OAUTH-CSRF-PKCE-DISABLED", "AUTHZ-WEAK-DEFAULT"} <= {f.rule_id for f in orep.findings}


def test_source_deps_reviewer(tmp_path: Path) -> None:
    py = tmp_path / "sample.py"
    py.write_text(
        'import pickle, yaml, subprocess, hashlib\n'
        'eval("1")\n'
        'pickle.loads(b"")\n'
        'yaml.load("a: 1")\n'
        'subprocess.run("echo hi", shell=True)\n'
        'hashlib.md5(b"x")\n'
        'api_key = "real_looking_secret_value_123"\n',
        encoding="utf-8",
    )
    req = tmp_path / "requirements.txt"
    req.write_text("requests>=2.0\n", encoding="utf-8")
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"left-pad": "latest"}}), encoding="utf-8")
    rep = review_source_path(tmp_path)
    assert "real_looking_secret_value_123" not in json.dumps(rep.to_dict())
    rules = {f.rule_id for f in rep.findings}
    assert {"SAST-DANGEROUS-EVAL", "SAST-UNSAFE-PICKLE", "SAST-UNSAFE-YAML", "SAST-SHELL-TRUE", "SAST-WEAK-HASH", "SECRET-POTENTIAL-EXPOSURE", "DEP-UNPINNED-PYTHON", "DEP-RISKY-NPM-SPEC"} <= rules


def test_response_diff_and_report_generator(tmp_path: Path) -> None:
    b = tmp_path / "base.json"
    v = tmp_path / "var.json"
    b.write_text(json.dumps({"status": 200, "headers": {"Content-Type": "application/json", "Set-Cookie": "s=A"}, "body": {"id": 1, "name": "alice"}}), encoding="utf-8")
    v.write_text(json.dumps({"status": 403, "headers": {"Content-Type": "application/json", "X-RateLimit": "1"}, "body": {"id": 1, "debug": "x"}}), encoding="utf-8")
    drep = diff_responses(b, v)
    rules = {f.rule_id for f in drep.findings}
    assert {"DIFF-STATUS-CHANGED", "DIFF-HEADERS-CHANGED", "DIFF-JSON-SCHEMA-CHANGED"} <= rules
    assert "s=A" not in json.dumps(drep.to_dict())

    manifest = build_evidence_manifest([b, v])
    md, leaks = render_markdown_report(drep, manifest)
    assert leaks == []
    assert "Evidence Integrity Manifest" in md
    assert "no active exploitation performed" in md
