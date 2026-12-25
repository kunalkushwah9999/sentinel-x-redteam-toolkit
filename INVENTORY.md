# Module Inventory (`v0.8.0`)

Honest status labels:
- **Unit Tested**: Passed local `pytest` unit tests against positive and negative synthetic fixtures.
- **Integration Tested (Local Mock)**: Passed against an ephemeral `127.0.0.1` Python `http.server` fixture.
- **Lab Verified**: Not yet run against external OWASP Juice Shop / DVWA / WebGoat / crAPI containers in this environment.
- **Not Implemented**: Intentionally excluded or unsupported offline/loopback scope.

## Batches 1–5 (`37` Functional Modules + CLI)

- Batches 1–2 (`20` functional modules): `models.py`, `zap_importer.py`, `burp_importer.py`, `sarif_converter.py`, `nuclei_template_auditor.py`, `dedup_cwe_cvss.py`, `scope_project_tracker.py`, `scope_matcher.py`, `headers_cookies_tls_baseline.py`, `api_schema_analyzer.py`, `openapi_diff.py`, `har_authz_matrix.py`, `endpoint_js_inventory.py`, `js_sourcemap_secrets.py`, `auth_jwt_config_reviewer.py`, `source_deps_reviewer.py`, `response_diff.py`, `report_generator.py`, `html_report.py`, `bounty_readiness.py` — **Unit Tested**.
- Batch 3 (`5` functional modules): `program_config.py`, `scope_guard.py` (**Unit Tested**); `http_models.py`, `local_lab_client.py`, `baseline_config_checks.py` (**Integration Tested (Local Mock)**).
- Batch 4 (`5` functional modules): `extra_scope_importers.py`, `graphql_security_audit.py`, `csp_cors_evaluator.py`, `finding_correlator.py`, `remediation_kb.py` — **Unit Tested**.
- Batch 5 (`7` functional modules): `tool_registry.py`, `offline_planner.py`, `sarif_importer.py`, `retest_diff.py`, `finding_validator.py`, `executive_report.py` (**Unit Tested**); `lab_api_baseline.py` (**Integration Tested (Local Mock)**).

## Batch 6 — Isolated Engagement Store & Approval-Gated Offline Runtime (`2` Functional Modules)

| Module Path | CLI Subcommand(s) | Status | Notes |
|---|---|---|---|
| `sxrt/runtime/engagement_store.py` | `engagement-init`, `engagement-list` | Unit Tested | Isolated `<workspace>/<id>/` directories, traversal guard, raw secret rejection |
| `sxrt/runtime/offline_runner.py` | `plan-create`, `run-plan`, `run-status` | Unit Tested | Lifecycle states (`planned`, `awaiting_approval`, `running`, `completed`, `failed`, `stopped`, `blocked_by_scope`); in-process offline allowlist only (zero shell/subprocess/network); auto-correlates & builds executive Markdown |

## Batch 7 — Stdlib Offline MCP Bridge & Honest Feature Matrix (`1` Functional Module)

| Module Path | CLI Subcommand(s) | Status | Notes |
|---|---|---|---|
| `sxrt/runtime/offline_mcp_server.py` | `mcp-serve` | Unit Tested | Pure-stdlib JSON-RPC 2.0 stdio MCP server (`initialize`, `ping`, `tools/list`, `tools/call`) exposing 8 offline-only tools confined to `--workspace` |
| `docs/FEATURE_MATRIX.md` | *(docs)* | Verified | Honest status matrix covering all backlog capabilities |

## Batch 8 — 8-Repo Source Audit, RapiDAST Config Auditor, Formula-Safe CSV & Gemini Triage Adapter (`3` Functional Modules)

| Module Path | CLI Subcommand(s) | Status | Notes |
|---|---|---|---|
| `sxrt/validators/rapidast_config_auditor.py` | `audit-rapidast` | Unit Tested | Original offline YAML hygiene check informed by Apache-2.0 RapiDAST v6 schema (zero code copied, zero execution) |
| `sxrt/reporting/csv_report.py` | `report-csv` | Unit Tested | Formula-injection-safe (`=`, `+`, `-`, `@`, `\t`, `\r` neutralized), redacted CSV exporter + leak gate |
| `sxrt/ai/gemini_triage_adapter.py` | `ai-triage` | Unit Tested | Offline deterministic default; optional opt-in `--send-to-gemini` via `GEMINI_API_KEY` env var + outbound leak gate (mock-tested) |
| `docs/EIGHT_REPO_AUDIT.md` | *(docs)* | Verified | Live GitHub API source/license audit of all 8 requested repos |

**Totals:** `44` implemented Python modules (`43` functional + CLI), `47` CLI subcommands, `11` pytest test files (`0` external live targets tested), `8` platform/lab example configs.

## Not Implemented (Excluded / Unsupported)

- Autonomous AI-operated live offensive execution against external targets.
- Live external HTTP probing, crawling, subdomain discovery, directory fuzzing, or active scanning against bug bounty or third-party hosts.
- Active vulnerability probing / payload engines (SQLi, blind SQLi, XSS, SSTI, CMDi, LDAP/XPath/CRLF, SSRF, XXE, LFI/path traversal, insecure file upload, host-header injection, request smuggling, web cache poisoning, race conditions, password-reset/JWT/OAuth/IDOR/BOLA/BFLA active probes).
- External offensive tool execution wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`, Playwright exploitation runners).
- Remote LLM/AI attack-planning integrations.
