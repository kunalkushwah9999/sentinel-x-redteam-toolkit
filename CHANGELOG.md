# Changelog

## 0.2.0 (Batch 2 — Offline Bug Bounty Triage & Reporting Hygiene)

- Added `report-html` (`sxrt/reporting/html_report.py`): self-contained, XSS-escaped, CSP-locked HTML report renderer with zero inline JS and secret-leak gate.
- Added `diff-openapi` (`sxrt/analysis/openapi_diff.py`): multi-version OpenAPI 3.x / Swagger 2.0 drift, auth-regression, and sensitive-query-param detector.
- Added `audit-har-matrix` (`sxrt/analysis/har_authz_matrix.py`): offline 1–2 HAR export analyzer for sensitive JSON keys, missing `no-store`/`private` cache headers, and role status/schema deltas (all values discarded).
- Added `audit-js` (`sxrt/analysis/js_sourcemap_secrets.py`): offline JS bundle and `.map` sourcemap leak, DOM sink, `postMessage`, web-storage, and redacted secret-fingerprint analyzer.
- Added `check-scope` (`sxrt/analysis/scope_matcher.py`): offline bug bounty URL/host eligibility classifier (`in_scope`, `excluded`, `out_of_scope`).
- Added `bounty-check` (`sxrt/reporting/bounty_readiness.py`): offline HackerOne/Bugcrowd draft validator for required fields, CVSS v3.1 alignment, secret leaks, N/A-trap wording, and duplicate overlap.
- Added `tests/test_batch2_bounty_hygiene.py` covering all 6 new modules and CLI wiring.

## 0.1.0 (Batch 1 — Dev Foundation)

- Created modular `sxrt` package with unified CLI (`python3 -m sxrt`).
- Added offline importers/exporters: OWASP ZAP JSON, Burp XML/JSON (`defusedxml`), OASIS SARIF v2.1.0.
- Added offline Nuclei YAML template validator (`lint-nuclei`).
- Added finding deduplication, CWE family mapping, and deterministic FIRST CVSS v3.1 calculator.
- Added scope-policy governance validator and assessment lifecycle tracker.
- Added offline headers/cookies/TLS baseline, OpenAPI/Swagger/Postman/GraphQL analyzer, URL/JS/HAR inventory, JWT/JWKS/OAuth/OIDC config reviewer, Python AST/secret/dependency reviewer, and response snapshot differential analyzer.
- Added SHA-256 evidence manifest and redacted Markdown report builder with secret-leak gate.
- Documented verified upstream references and explicit offline-only boundaries in `README.md` and `RESEARCH.md`.
