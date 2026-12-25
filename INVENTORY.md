# Module Inventory (`v0.4.0`)

Honest status labels:
- **Unit Tested**: Passed local `pytest` unit tests against positive and negative synthetic fixtures.
- **Integration Tested (Local Mock)**: Passed against an ephemeral `127.0.0.1` Python `http.server` fixture.
- **Lab Verified**: Not yet run against external OWASP Juice Shop / DVWA / WebGoat / crAPI containers in this environment.
- **Not Implemented**: Intentionally excluded or unsupported offline/loopback scope.

## Batches 1–2 — Offline Analysis, Import & Reporting (`20` Functional Modules + CLI)

| Module Path | CLI Subcommand | Status |
|---|---|---|
| `sxrt/models.py` | *(shared — 6 statuses)* | Unit Tested |
| `sxrt/importers/zap_importer.py` | `import-zap` | Unit Tested |
| `sxrt/importers/burp_importer.py` | `import-burp` | Unit Tested |
| `sxrt/importers/sarif_converter.py` | `sarif-export`, `sarif-validate` | Unit Tested |
| `sxrt/validators/nuclei_template_auditor.py` | `lint-nuclei` | Unit Tested |
| `sxrt/analysis/dedup_cwe_cvss.py` | `dedup`, `cvss` | Unit Tested |
| `sxrt/analysis/scope_project_tracker.py` | `validate-scope`, `project-status` | Unit Tested |
| `sxrt/analysis/scope_matcher.py` | `check-scope` | Unit Tested |
| `sxrt/analysis/headers_cookies_tls_baseline.py` | `audit-headers` | Unit Tested |
| `sxrt/analysis/api_schema_analyzer.py` | `audit-api` | Unit Tested |
| `sxrt/analysis/openapi_diff.py` | `diff-openapi` | Unit Tested |
| `sxrt/analysis/har_authz_matrix.py` | `audit-har-matrix` | Unit Tested |
| `sxrt/analysis/endpoint_js_inventory.py` | `inventory` | Unit Tested |
| `sxrt/analysis/js_sourcemap_secrets.py` | `audit-js` | Unit Tested |
| `sxrt/analysis/auth_jwt_config_reviewer.py` | `audit-auth` | Unit Tested |
| `sxrt/analysis/source_deps_reviewer.py` | `audit-source` | Unit Tested |
| `sxrt/analysis/response_diff.py` | `diff-responses` | Unit Tested |
| `sxrt/reporting/report_generator.py` | `report` | Unit Tested |
| `sxrt/reporting/html_report.py` | `report-html` | Unit Tested |
| `sxrt/reporting/bounty_readiness.py` | `bounty-check` | Unit Tested |
| `sxrt/cli.py` + `sxrt/__main__.py` | `sxrt` (`31` subcommands) | Unit Tested |

## Batch 3 — Multi-Platform Programs, ScopeGuard & Loopback Lab Baseline (`5` Functional Modules)

| Module Path | CLI Subcommand | Status |
|---|---|---|
| `sxrt/programs/program_config.py` | `program-validate`, `program-import` | Unit Tested |
| `sxrt/engine/http_models.py` | *(shared)* | Integration Tested (Local Mock) |
| `sxrt/engine/scope_guard.py` | `scope-eval` | Unit Tested |
| `sxrt/engine/local_lab_client.py` | *(internal — loopback only)* | Integration Tested (Local Mock) |
| `sxrt/checks/baseline_config_checks.py` | `lab-check` | Integration Tested (Local Mock) |

## Batch 4 — Platform Importers, GraphQL/CSP/CORS Audit, Correlation & Local KB (`5` Functional Modules)

| Module Path | CLI Subcommand | Status | Notes |
|---|---|---|---|
| `sxrt/programs/extra_scope_importers.py` | `program-import` (`intigriti-json`, `yeswehack-json`, `generic-csv`) | Unit Tested | Zero scraping; offline export normalization |
| `sxrt/analysis/graphql_security_audit.py` | `audit-graphql` | Unit Tested | SDL cycle DFS, unpaginated list queries, mutations, sensitive fields, runtime limit config flags |
| `sxrt/analysis/csp_cors_evaluator.py` | `audit-csp-cors` | Unit Tested | CSP directive parser + CORS origin/regex/credentials/`Vary` static evaluator |
| `sxrt/analysis/finding_correlator.py` | `correlate` | Unit Tested | Cross-tool asset/CWE clustering, `P1`–`P4` priority, confidence score 0–100, preserves original status |
| `sxrt/reporting/remediation_kb.py` | `kb-lookup`, `draft-report` | Unit Tested | Offline CWE/OWASP remediation KB & redacted bug bounty Markdown draft skeleton (zero remote AI calls) |

**Totals:** `31` implemented Python modules (`30` functional + CLI), `7` pytest test files (`0` external live targets tested), `8` platform/lab example configs.

## Not Implemented (Excluded / Unsupported)

- Live active HTTP probing or scanning against external bug bounty or third-party hosts.
- Active payload generation / injection testing (SQLi, blind SQLi, XSS, SSTI, OS command/LDAP/XPath/CRLF injection, SSRF, XXE, LFI, path traversal, file upload attacks, host-header attacks, request smuggling, web cache poisoning, race-condition attacks, active password-reset/JWT/OAuth/IDOR/BOLA/BFLA probing).
- External offensive tool execution wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`, active Playwright exploitation runners).
- Remote LLM/AI attack-planning integrations.
