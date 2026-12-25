# Changelog

## 0.4.0 (Batch 4 — Extra Platform Importers, GraphQL/CSP/CORS Audit, Correlation & Local KB)

- Added `sxrt/programs/extra_scope_importers.py` (`program-import`: `intigriti-json`, `yeswehack-json`, `generic-csv`).
- Added `sxrt/analysis/graphql_security_audit.py` (`audit-graphql`): GraphQL SDL cyclic-type DFS detection, unpaginated list queries, unannotated mutations, sensitive fields, and server runtime config limit checks.
- Added `sxrt/analysis/csp_cors_evaluator.py` (`audit-csp-cors`): deep offline CSP directive parser and CORS allowlist/regex/credentials/`Vary` evaluator.
- Added `sxrt/analysis/finding_correlator.py` (`correlate`): cross-tool asset/CWE clustering, deterministic confidence score (0–100), and `P1`–`P4` triage priority without auto-promoting `potential` to `verified`.
- Added `sxrt/reporting/remediation_kb.py` (`kb-lookup`, `draft-report`): local, provider-independent CWE/OWASP remediation KB and redacted Bug Bounty draft Markdown skeleton (zero remote AI calls, zero attack payloads).
- Added positive & negative fixture tests in `tests/test_batch4_intel_and_policy.py`.
- Documented honest technical gap analysis in `RESEARCH.md` and `INVENTORY.md`.

## 0.3.0 (Batch 3 — Multi-Platform Programs, ScopeGuard & Loopback Lab Checks)

- Extended `Finding` lifecycle statuses to 6 values; added `program_config.py`, `scope_guard.py`, `http_models.py`, `local_lab_client.py` (loopback-only), `baseline_config_checks.py` (`lab-check`), and 8 platform/lab templates.

## 0.2.0 (Batch 2 — Offline Bug Bounty Triage & Reporting Hygiene)

- Added `report-html`, `diff-openapi`, `audit-har-matrix`, `audit-js`, `check-scope`, and `bounty-check`.

## 0.1.0 (Batch 1 — Dev Foundation)

- Created modular `sxrt` package with offline importers, SARIF v2.1.0, Nuclei YAML linter, dedup/CWE/CVSS v3.1, baseline/schema/inventory/auth/source/diff analyzers, and Markdown reporting.
