# Honest Capability & Feature Matrix (`v0.7.0`)

Every capability named across the engineering backlog is listed below with truthful status.
No unimplemented active modules or unverified lab claims are inflated, and no invented filler rows are added.

| Area | Status | Actual Implementation | Notes / Limitations |
|---|---|---|---|
| Offline URL/HAR/JS/OpenAPI endpoint & param inventory | Already implemented and verified (unit tests) | `sxrt/analysis/endpoint_js_inventory.py` (`inventory`) | Local artifacts only; zero crawling or live fetching |
| Active recon / subdomain / directory discovery | Not implemented | — | Intentionally excluded |
| Security headers, cookie flags, CSP, CORS | Partially implemented (offline + loopback) | `headers_cookies_tls_baseline.py`, `csp_cors_evaluator.py`, `lab-check` | Offline fixtures + loopback-only `GET` checks (`127.0.0.1` mock server); no external target probing |
| Authentication & session security | Partially implemented (offline only) | `auth_jwt_config_reviewer.py`, `har_authz_matrix.py` | Reviews JWT/JWKS/OAuth/OIDC configs & HAR exports; no live login/logout/password-reset probes |
| JWT & OAuth/OIDC validation | Partially implemented (offline only) | `auth_jwt_config_reviewer.py` (`audit-auth`) | Static config & redacted token-fixture inspection only |
| REST API & OpenAPI consistency/drift | Partially implemented (offline + loopback doc check) | `api_schema_analyzer.py`, `openapi_diff.py`, `lab-check`, `lab-api-check` | No live REST fuzzing or mutating requests |
| GraphQL security | Partially implemented (offline + loopback presence) | `graphql_security_audit.py`, `lab-api-check` | Static SDL cycles/pagination/limits & plain-`GET` presence only; zero queries/mutations |
| CSRF configuration checks | Partially implemented (offline only) | Cookie `SameSite` checks in `headers_cookies_tls_baseline.py` & `kb-lookup CWE-352` | No active cross-origin state-changing tests |
| IDOR, BOLA, BFLA & multi-account role delta | Partially implemented (offline HAR only) | `har_authz_matrix.py` (`audit-har-matrix`) | Compares two locally exported HARs (values discarded); no active cross-account probing |
| Business logic testing with synthetic accounts | Not implemented | — | Intentionally excluded |
| Safe SQLi / injection detection | Not implemented | — | Only static Python AST checks (`source_deps_reviewer.py`) & `kb-lookup CWE-89`; no active probes |
| XSS & SSTI canary validation | Not implemented | — | Only static JS DOM sink regex (`js_sourcemap_secrets.py`) & CSP auditing; no active probes |
| SSRF validation with callback infrastructure | Not implemented | — | `ScopeGuard` blocks link-local/private IPs (`169.254.0.0/16`); no SSRF sender |
| File upload validation | Not implemented | — | Intentionally excluded |
| WebSocket authorization checks | Not implemented | — | Intentionally excluded |
| Finding dedup, correlation, validation, retest diff & reports | Already implemented and verified (unit tests) | `dedup_cwe_cvss.py`, `finding_correlator.py`, `retest_diff.py`, `finding_validator.py`, `bounty_readiness.py`, `report_generator.py`, `html_report.py`, `executive_report.py`, `remediation_kb.py` | Strictly preserves `potential` / `needs_manual_verification` statuses |
| Burp / ZAP / SARIF / Nuclei-template tooling | Already implemented and verified (unit tests) | `zap_importer.py`, `burp_importer.py`, `sarif_converter.py`, `sarif_importer.py`, `nuclei_template_auditor.py` | Read-only safe parsing (`defusedxml`, `yaml.safe_load`); zero external scanner execution |
| Multi-platform scope configs & `ScopeGuard` | Already implemented and verified (unit tests) | `program_config.py`, `extra_scope_importers.py`, `scope_matcher.py`, `scope_guard.py` | H1 CSV, Bugcrowd/Intigriti/YesWeHack JSON, generic CSV, 8 example configs |
| Local AI tool registry, planner, engagement runtime & stdio MCP server | Already implemented and verified (offline only) | `tool_registry.py`, `offline_planner.py`, `engagement_store.py`, `offline_runner.py`, `offline_mcp_server.py` (`mcp-serve`) | Strictly offline allowlist (`OFFLINE_DISPATCH`); zero `subprocess`, zero network, zero remote LLM calls |
| OWASP Juice Shop / DVWA / WebGoat / crAPI lab testing | Requires a controlled lab (not executed here) | — | Only ephemeral `127.0.0.1` Python `http.server` mocks tested (`0` external labs verified) |
