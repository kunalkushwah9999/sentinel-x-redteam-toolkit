# Module Inventory (`v0.5.0`)

Honest status labels:
- **Unit Tested**: Passed local `pytest` unit tests against positive and negative synthetic fixtures.
- **Integration Tested (Local Mock)**: Passed against an ephemeral `127.0.0.1` Python `http.server` fixture.
- **Lab Verified**: Not yet run against external OWASP Juice Shop / DVWA / WebGoat / crAPI containers in this environment.
- **Not Implemented**: Intentionally excluded or unsupported offline/loopback scope.

## Batches 1–4 (`30` Functional Modules + CLI)

- Batches 1–2 (`20` functional modules + CLI): `models.py`, `zap_importer.py`, `burp_importer.py`, `sarif_converter.py`, `nuclei_template_auditor.py`, `dedup_cwe_cvss.py`, `scope_project_tracker.py`, `scope_matcher.py`, `headers_cookies_tls_baseline.py`, `api_schema_analyzer.py`, `openapi_diff.py`, `har_authz_matrix.py`, `endpoint_js_inventory.py`, `js_sourcemap_secrets.py`, `auth_jwt_config_reviewer.py`, `source_deps_reviewer.py`, `response_diff.py`, `report_generator.py`, `html_report.py`, `bounty_readiness.py` — **Unit Tested**.
- Batch 3 (`5` functional modules): `program_config.py`, `scope_guard.py` (**Unit Tested**); `http_models.py`, `local_lab_client.py`, `baseline_config_checks.py` (**Integration Tested (Local Mock)**).
- Batch 4 (`5` functional modules): `extra_scope_importers.py`, `graphql_security_audit.py`, `csp_cors_evaluator.py`, `finding_correlator.py`, `remediation_kb.py` — **Unit Tested**.

## Batch 5 — Local AI Registry, Planner, SARIF Import, Retest Diff, Validator, Executive Report & Loopback API Baseline (`7` Functional Modules)

| Module Path | CLI Subcommand | Status | Notes |
|---|---|---|---|
| `sxrt/ai/tool_registry.py` | `registry` | Unit Tested | JSON Schema registry of 31 real implemented offline/loopback tools (`external_active_scanning_enabled: false`) |
| `sxrt/ai/offline_planner.py` | `plan` | Unit Tested | Approval-gated deterministic local artifact planner (`remote_ai_calls: 0`) |
| `sxrt/importers/sarif_importer.py` | `import-sarif` | Unit Tested | Reverse OASIS SARIF v2.1.0 -> redacted `sxrt` JSON (keeps `potential`) |
| `sxrt/analysis/retest_diff.py` | `retest-diff` | Unit Tested | Baseline vs retest diff (`resolved`, `persisting`, `new`, `severity_changed`) |
| `sxrt/validation/finding_validator.py` | `validate-findings` | Unit Tested | Flags missing fields, CVSS mismatch, secret leaks & unbacked `verified` claims |
| `sxrt/reporting/executive_report.py` | `executive-report` | Unit Tested | Executive summary & status-honesty remediation roadmap (Markdown/JSON + leak gate) |
| `sxrt/checks/lab_api_baseline.py` | `lab-api-check` | Integration Tested (Local Mock) | Loopback-only `HEAD`/`GET` parity, JSON `Content-Type`/`nosniff` & GraphQL UI presence |

**Totals:** `38` implemented Python modules (`37` functional + CLI), `38` CLI subcommands, `8` pytest test files (`0` external live targets tested), `8` platform/lab example configs.

## Not Implemented (Excluded / Unsupported)

- Live external HTTP probing, crawling, subdomain discovery, directory fuzzing, or active scanning against bug bounty or third-party hosts.
- Active vulnerability probing / payload engines (SQLi, blind SQLi, XSS, SSTI, CMDi, LDAP/XPath/CRLF, SSRF, XXE, LFI/path traversal, insecure file upload, host-header injection, request smuggling, web cache poisoning, race conditions, password-reset/JWT/OAuth/IDOR/BOLA/BFLA active probes).
- External offensive tool execution wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`, Playwright exploitation runners).
- Remote LLM/AI attack-planning integrations.
