# Changelog

## 0.5.0 (Batch 5 — Local Tool Registry, Planner, SARIF Import, Retest Diff, Validator, Executive Report & Loopback API Baseline)

- Added `sxrt/ai/tool_registry.py` (`registry`): machine-readable JSON Schema registry advertising only real implemented offline & loopback-only tools (`external_active_scanning_enabled: false`).
- Added `sxrt/ai/offline_planner.py` (`plan`): approval-gated deterministic local artifact triage planner (`remote_ai_calls: 0`).
- Added `sxrt/importers/sarif_importer.py` (`import-sarif`): reverse OASIS SARIF v2.1.0 -> redacted `sxrt` JSON importer preserving status `potential`.
- Added `sxrt/analysis/retest_diff.py` (`retest-diff`): baseline vs. retest report diff (`resolved`, `persisting`, `new`, `severity_changed`).
- Added `sxrt/validation/finding_validator.py` (`validate-findings`): evidence-completeness, CVSS mismatch, secret-leak & unbacked `verified`-status integrity gate.
- Added `sxrt/reporting/executive_report.py` (`executive-report`): executive summary & status-honesty remediation roadmap (Markdown/JSON) with secret-leak gate.
- Added `sxrt/checks/lab_api_baseline.py` (`lab-api-check`): strictly loopback-only (`127.0.0.1`/`::1`/`localhost`) `HEAD`/`GET` parity, JSON `Content-Type`/`nosniff`, and GraphQL UI presence check (zero queries/payloads).
- Added `tests/test_batch5_registry_and_validation.py` including ephemeral `127.0.0.1` mock-server tests.

## 0.4.0 (Batch 4 — Extra Platform Importers, GraphQL/CSP/CORS Audit, Correlation & Local KB)

- Added `extra_scope_importers.py`, `graphql_security_audit.py`, `csp_cors_evaluator.py`, `finding_correlator.py`, and `remediation_kb.py`.

## 0.3.0 (Batch 3 — Multi-Platform Programs, ScopeGuard & Loopback Lab Checks)

- Added 6-status `Finding` lifecycle, `program_config.py`, `scope_guard.py`, `http_models.py`, `local_lab_client.py` (loopback-only), `baseline_config_checks.py`, and 8 platform/lab example configs.

## 0.2.0 (Batch 2 — Offline Bug Bounty Triage & Reporting Hygiene)

- Added `report-html`, `diff-openapi`, `audit-har-matrix`, `audit-js`, `check-scope`, and `bounty-check`.

## 0.1.0 (Batch 1 — Dev Foundation)

- Created modular `sxrt` package with offline importers, SARIF v2.1.0, Nuclei YAML linter, dedup/CWE/CVSS v3.1, baseline/schema/inventory/auth/source/diff analyzers, and Markdown reporting.
