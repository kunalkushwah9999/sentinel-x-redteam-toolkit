# Module Inventory

Status labels used honestly:
- **Unit Tested**: Implementation exists and passed local `pytest` unit/integration tests on 2026-12-25 (`23 passed` — see exact PR/CI output).
- **Lab Verified**: Not yet run against external vulnerable lab exports beyond synthetic fixtures.
- **Not Implemented**: Intentionally omitted or outside defensive/offline scope.

## Implemented & Unit Tested Modules (Batches 1–2)

| Module Path | CLI Subcommand | Status | Notes |
|---|---|---|---|
| `sxrt/models.py` | *(shared)* | Unit Tested | `Finding`, `SecurityReport`, redaction, HTML stripping, atomic I/O, SHA-256 helper |
| `sxrt/importers/zap_importer.py` | `import-zap` | Unit Tested | OWASP ZAP Traditional JSON importer (hashes evidence, omits raw attacks/queries) |
| `sxrt/importers/burp_importer.py` | `import-burp` | Unit Tested | Safe `defusedxml` Burp XML (`<issues>`/`<items>`) & JSON importer (XXE blocked) |
| `sxrt/importers/sarif_converter.py` | `sarif-export`, `sarif-validate` | Unit Tested | OASIS SARIF v2.1.0 export & structural validator |
| `sxrt/validators/nuclei_template_auditor.py` | `lint-nuclei` | Unit Tested | Safe YAML metadata/matcher linter (never executes templates) |
| `sxrt/analysis/dedup_cwe_cvss.py` | `dedup`, `cvss` | Unit Tested | Cross-tool deduplication, CWE family mapping, FIRST CVSS v3.1 base calculator |
| `sxrt/analysis/scope_project_tracker.py` | `validate-scope`, `project-status` | Unit Tested | Scope governance policy validator & finding lifecycle tracker |
| `sxrt/analysis/scope_matcher.py` | `check-scope` | Unit Tested | Offline URL/host scope eligibility classifier (`in_scope`/`excluded`/`out_of_scope`) |
| `sxrt/analysis/headers_cookies_tls_baseline.py` | `audit-headers` | Unit Tested | Offline JSON/HAR header, `Set-Cookie` flag (values discarded) & TLS baseline check |
| `sxrt/analysis/api_schema_analyzer.py` | `audit-api` | Unit Tested | OpenAPI 3.x / Swagger 2.0 / Postman v2.1 / GraphQL SDL offline analyzer |
| `sxrt/analysis/openapi_diff.py` | `diff-openapi` | Unit Tested | Multi-version OpenAPI/Swagger drift & auth-regression detector |
| `sxrt/analysis/har_authz_matrix.py` | `audit-har-matrix` | Unit Tested | Offline 1–2 HAR export sensitive-key, cache-header & role-delta analyzer |
| `sxrt/analysis/endpoint_js_inventory.py` | `inventory` | Unit Tested | Offline URL/HAR/JS/HTML/OpenAPI inventory (`{int}`/`{uuid}`/`{hex24}`, values stripped) |
| `sxrt/analysis/js_sourcemap_secrets.py` | `audit-js` | Unit Tested | Offline JS bundle & `.map` sourcemap leak, DOM sink & secret fingerprint scanner |
| `sxrt/analysis/auth_jwt_config_reviewer.py` | `audit-auth` | Unit Tested | Offline JWT/JWKS/OAuth/OIDC config & redacted token-fixture reviewer |
| `sxrt/analysis/source_deps_reviewer.py` | `audit-source` | Unit Tested | Python AST checks, redacted secret fingerprinting & dependency pinning hygiene |
| `sxrt/analysis/response_diff.py` | `diff-responses` | Unit Tested | Offline baseline-vs-variant JSON/text response snapshot differential analyzer |
| `sxrt/reporting/report_generator.py` | `report` | Unit Tested | SHA-256 evidence manifest & redacted Markdown report builder with leak gate |
| `sxrt/reporting/html_report.py` | `report-html` | Unit Tested | Self-contained, XSS-escaped, CSP-locked HTML report renderer (zero inline JS) |
| `sxrt/reporting/bounty_readiness.py` | `bounty-check` | Unit Tested | HackerOne/Bugcrowd draft readiness, CVSS, secret-leak, N/A-risk & duplicate check |
| `sxrt/cli.py` + `sxrt/__main__.py` | `sxrt` / `python3 -m sxrt` | Unit Tested | Unified `argparse` CLI (`22` subcommands) |

**Totals:** `21` implemented Python modules (`20` functional + CLI), `4` pytest test files (`23` unit/integration tests), `0` external lab exports verified yet.

## Not Implemented (Out of Scope / Unsupported)

- Active offensive payload generation or live exploitation modules (SQLi, XSS, SSTI, OS command/LDAP/XPath injection, path traversal/LFI, XXE, SSRF, HTTP request smuggling, web cache poisoning, host-header/CRLF injection, authentication bypass, password-reset attacks, active IDOR/BOLA/BFLA/mass-assignment probing, race-condition flooding).
- External offensive scanner execution wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana` runners).
- Remote AI/LLM attack-planning or payload-suggestion integrations.
