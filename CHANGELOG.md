# Changelog

## 0.3.0 (Batch 3 — Multi-Platform Programs, ScopeGuard & Loopback Lab Checks)

- Extended `sxrt.models.Finding` with all 6 lifecycle statuses (`informational`, `potential`, `needs_manual_verification`, `lab_verified`, `verified`, `false_positive`) plus optional `vuln_class`, `parameter`, `detection_method`, `cvss_vector`, `impact`, and `reproduction_steps` fields (fully backwards compatible).
- Added `sxrt/programs/program_config.py` (`program-validate`, `program-import`): platform-independent JSON/YAML config supporting HackerOne, Bugcrowd, Intigriti, YesWeHack, Synack, Open Bug Bounty, self-hosted, own apps, and local labs; separate `bug-bounty-program` vs `self-hosted-lab` modes; offline HackerOne CSV & Bugcrowd JSON export parsers.
- Added `sxrt/engine/scope_guard.py` (`scope-eval`): exclusions-first precedence, wildcards, scheme/port/path checks, `validate_redirect`, DNS/IP private & link-local metadata (`169.254.0.0/16`) blocks, rate limiter, request budget, stop flag, safe method allowlist, and JSONL audit log.
- Added `sxrt/engine/http_models.py` and `sxrt/engine/local_lab_client.py`: strictly **loopback-only** (`127.0.0.1` / `::1` / `localhost`) concurrency-1 HTTP client with strict timeout and zero auto-redirect.
- Added `sxrt/checks/baseline_config_checks.py` (`lab-check`): zero-payload baseline security header, cookie flag, CORS, `Cache-Control`, redirect scope, `OPTIONS Allow`, and API doc checks for local mock servers/labs.
- Added 8 RFC 2606 / loopback example configs in `examples/programs/` and two new test suites (`test_batch3_programs_and_scope.py`, `test_batch3_local_lab_integration.py`).

## 0.2.0 (Batch 2 — Offline Bug Bounty Triage & Reporting Hygiene)

- Added `report-html`, `diff-openapi`, `audit-har-matrix`, `audit-js`, `check-scope`, and `bounty-check`.

## 0.1.0 (Batch 1 — Dev Foundation)

- Created modular `sxrt` package with offline importers, SARIF v2.1.0, Nuclei YAML linter, dedup/CWE/CVSS v3.1, baseline/schema/inventory/auth/source/diff analyzers, and Markdown reporting.
