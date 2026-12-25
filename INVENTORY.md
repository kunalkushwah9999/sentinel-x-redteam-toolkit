# Module Inventory (`v0.3.0`)

Honest status labels:
- **Unit Tested**: Passed local `pytest` unit tests against synthetic fixtures.
- **Integration Tested (Local Mock)**: Passed against an ephemeral `127.0.0.1` Python `http.server` fixture.
- **Lab Verified**: Not yet run against external OWASP Juice Shop / DVWA / WebGoat / crAPI containers in this environment.
- **Not Implemented**: Intentionally omitted or outside safe offline/loopback scope.

## Batches 1–2 — Offline Analysis, Import & Reporting (`21` Modules)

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
| `sxrt/cli.py` + `sxrt/__main__.py` | `sxrt` (`26` subcommands) | Unit Tested |

## Batch 3 — Multi-Platform Programs, ScopeGuard & Loopback Lab Baseline (`5` Functional Modules)

| Module Path | CLI Subcommand | Status | Notes |
|---|---|---|---|
| `sxrt/programs/program_config.py` | `program-validate`, `program-import` | Unit Tested | 9 platforms, separate public vs self-hosted mode, H1 CSV & Bugcrowd JSON export parsers |
| `sxrt/engine/http_models.py` | *(shared)* | Integration Tested (Local Mock) | Redacts `Authorization`/`Cookie`/`Set-Cookie`/`X-API-Key` headers |
| `sxrt/engine/scope_guard.py` | `scope-eval` | Unit Tested | Exclusions-first, wildcards, ports/schemes, redirect check, DNS/IP metadata block, rate/budget/stop, JSONL audit |
| `sxrt/engine/local_lab_client.py` | *(internal)* | Integration Tested (Local Mock) | Loopback-only (`127.0.0.1`/`::1`/`localhost`), concurrency 1, strict timeout, zero auto-redirect |
| `sxrt/checks/baseline_config_checks.py` | `lab-check` | Integration Tested (Local Mock) | Safe `GET`/`HEAD`/`OPTIONS` headers, cookie flags, CORS, `Cache-Control`, redirect scope, OpenAPI doc exposure |

**Totals:** `26` implemented Python modules (`25` functional + CLI), `6` pytest test files (`0` external live targets tested), `8` platform/lab example configs.

## Not Implemented (Excluded / Unsupported)

- Live HTTP probing or active scanning against external bug bounty or third-party hosts.
- Reflected input / canary / XSS probing, open-redirect parameter probing, active cross-account IDOR/BOLA probing.
- SQLi, OS command injection, SSRF, XXE, SSTI, HTTP request smuggling, web cache poisoning, race-condition attacks, or credential/login brute-forcing.
- External offensive scanner wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana` runners).
- Remote AI/LLM attack-planning integrations.
