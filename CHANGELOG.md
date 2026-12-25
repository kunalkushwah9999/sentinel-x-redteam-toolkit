# Changelog

## 0.8.0 (Batch 8 — 8-Repo Source Audit, RapiDAST Config Auditor, Formula-Safe CSV & Gemini Triage Adapter)

- Added `docs/EIGHT_REPO_AUDIT.md`: live GitHub REST API source, dependency, test-coverage, and SPDX license audit across all 8 requested repositories (zero third-party code copied).
- Added `sxrt/validators/rapidast_config_auditor.py` (`audit-rapidast`): original offline YAML config hygiene auditor informed by the Apache-2.0 RapiDAST v6 config schema (redacts hardcoded auth params).
- Added `sxrt/reporting/csv_report.py` (`report-csv`): formula-injection-safe, secret-redacted CSV report exporter with leak gate.
- Added `sxrt/ai/gemini_triage_adapter.py` (`ai-triage`): read-only finding triage adapter defaulting strictly to offline deterministic mode (`remote_ai_calls: 0`), with optional explicit `--send-to-gemini` opt-in reading `GEMINI_API_KEY` from env vars and enforcing an outbound secret-leak gate.
- Added `tests/test_batch8_audit_csv_gemini.py`.

## 0.7.0 (Batch 7 — Stdlib Offline MCP Server & Honest Feature Matrix)

- Added `sxrt/runtime/offline_mcp_server.py` (`mcp-serve`): dependency-free JSON-RPC 2.0 stdio MCP server (`protocolVersion: "2024-11-05"`) exposing 8 offline-only tools (`sxrt_registry`, `sxrt_kb_lookup`, `sxrt_engagement_init`, `sxrt_engagement_list`, `sxrt_plan_create`, `sxrt_run_plan`, `sxrt_run_status`, `sxrt_run_offline_tool`) strictly confined to `--workspace` and `OFFLINE_DISPATCH`.
- Added `docs/FEATURE_MATRIX.md` mapping every backlog capability truthfully.
- Updated `docs/OFFLINE_AGENT_BRIDGE.md` with runnable `mcp-serve` config example.
- Added `tests/test_batch7_offline_mcp.py`.

## 0.6.0 (Batch 6 — Isolated Engagement Store & Approval-Gated Offline Execution Runtime)

- Added `sxrt/runtime/engagement_store.py` (`engagement-init`, `engagement-list`): strict engagement ID validation (traversal protection), isolated per-engagement workspace state, and raw secret/JWT/AWS/private-key rejection before persistence.
- Added `sxrt/runtime/offline_runner.py` (`plan-create`, `run-plan --approved`, `run-status`): full lifecycle state machine (`planned`, `awaiting_approval`, `running`, `completed`, `failed`, `stopped`, `blocked_by_scope`), explicit `--approved` gate, in-process offline-only dispatch allowlist (zero `subprocess`, zero shell, zero network), stop-event support, tampered/unknown-tool `blocked_by_scope` protection, and automatic correlated JSON + executive Markdown generation.
- Added `docs/OFFLINE_AGENT_BRIDGE.md` documenting local agent integration honestly.
- Added `tests/test_batch6_offline_runtime.py`.

## 0.5.0 (Batch 5 — Local Tool Registry, Planner, SARIF Import, Retest Diff, Validator, Executive Report & Loopback API Baseline)

- Added `tool_registry.py`, `offline_planner.py`, `sarif_importer.py`, `retest_diff.py`, `finding_validator.py`, `executive_report.py`, and `lab_api_baseline.py`.

## 0.4.0 (Batch 4 — Extra Platform Importers, GraphQL/CSP/CORS Audit, Correlation & Local KB)

- Added `extra_scope_importers.py`, `graphql_security_audit.py`, `csp_cors_evaluator.py`, `finding_correlator.py`, and `remediation_kb.py`.

## 0.3.0 (Batch 3 — Multi-Platform Programs, ScopeGuard & Loopback Lab Checks)

- Added 6-status `Finding` lifecycle, `program_config.py`, `scope_guard.py`, `http_models.py`, `local_lab_client.py`, `baseline_config_checks.py`, and 8 platform/lab templates.

## 0.2.0 (Batch 2 — Offline Bug Bounty Triage & Reporting Hygiene)

- Added `report-html`, `diff-openapi`, `audit-har-matrix`, `audit-js`, `check-scope`, and `bounty-check`.

## 0.1.0 (Batch 1 — Dev Foundation)

- Created modular `sxrt` package with offline importers, SARIF v2.1.0, Nuclei YAML linter, dedup/CWE/CVSS v3.1, baseline/schema/inventory/auth/source/diff analyzers, and Markdown reporting.
