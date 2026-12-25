# SENTINEL-X (`sentinel-x-redteam-toolkit`)

Modular **defensive, offline Web & API security engineering toolkit** (`sxrt` v0.2.0) for bug bounty triage, false-positive reduction, scope hygiene, API drift analysis, report normalization, and evidence integrity.

> **Important Scope & Honesty Statement**
> Despite the repository slug `sentinel-x-redteam-toolkit` (kept separate from [`kunalkushwah9999/sentinel-x-toolkit`](https://github.com/kunalkushwah9999/sentinel-x-toolkit)), **all implemented modules run strictly offline on local exports, schemas, HAR captures, JS bundles, templates, configs, and source files.**
>
> This repository intentionally does **not** include active exploitation engines, offensive payload generators, live target probing, injection/smuggling/cache-poisoning senders, or automated race-condition attacks.

## Security Notice

- Never commit client permission documents, NDAs, internal domains, private scopes, tokens, cookies, or raw HTTP captures to a **public** repository.
- Automated scanner imports (`import-zap`, `import-burp`) always keep imported alerts at status `potential` pending manual review.
- A scope JSON file never establishes authorization by itself.

## Implemented Capabilities (Batches 1–2 — 22 CLI Subcommands)

| Subcommand | Module | Purpose |
|---|---|---|
| `import-zap` | `sxrt.importers.zap_importer` | Offline OWASP ZAP Traditional JSON importer (hashes evidence, omits raw attacks/queries) |
| `import-burp` | `sxrt.importers.burp_importer` | Safe `defusedxml` Burp XML (`<issues>`/`<items>`) & JSON importer (omits raw HTTP) |
| `sarif-export` / `sarif-validate` | `sxrt.importers.sarif_converter` | OASIS SARIF v2.1.0 exporter & structural validator |
| `lint-nuclei` | `sxrt.validators.nuclei_template_auditor` | Offline YAML validator & metadata analyzer for Nuclei templates (never executes) |
| `dedup` / `cvss` | `sxrt.analysis.dedup_cwe_cvss` | Cross-tool finding deduplication, CWE family mapping & FIRST CVSS v3.1 base calculator |
| `validate-scope` / `project-status` | `sxrt.analysis.scope_project_tracker` | Scope governance policy validator & finding-lifecycle tracker |
| `check-scope` | `sxrt.analysis.scope_matcher` | Offline bug bounty scope-list eligibility classifier (`in_scope`/`excluded`/`out_of_scope`) |
| `audit-headers` | `sxrt.analysis.headers_cookies_tls_baseline` | Offline JSON/HAR headers, `Set-Cookie` flag & TLS metadata baseline assessor |
| `audit-api` | `sxrt.analysis.api_schema_analyzer` | OpenAPI 3.x / Swagger 2.0 / Postman v2.1 / GraphQL SDL offline analyzer |
| `diff-openapi` | `sxrt.analysis.openapi_diff` | Multi-version OpenAPI/Swagger drift & auth-regression detector |
| `audit-har-matrix` | `sxrt.analysis.har_authz_matrix` | Offline 1–2 HAR export analyzer for sensitive JSON keys, cache headers & role deltas |
| `inventory` | `sxrt.analysis.endpoint_js_inventory` | Offline URL/HAR/JS/HTML/OpenAPI endpoint & parameter inventory (values stripped) |
| `audit-js` | `sxrt.analysis.js_sourcemap_secrets` | Offline JS bundle & `.map` sourcemap leak, DOM sink & secret fingerprint scanner |
| `audit-auth` | `sxrt.analysis.auth_jwt_config_reviewer` | Offline JWT/JWKS/OAuth/OIDC config & redacted token-fixture reviewer |
| `audit-source` | `sxrt.analysis.source_deps_reviewer` | Python AST static checks, redacted secret fingerprinting & dependency pinning review |
| `diff-responses` | `sxrt.analysis.response_diff` | Offline baseline-vs-variant JSON/text response structural diff (zero network) |
| `report` | `sxrt.reporting.report_generator` | SHA-256 evidence manifest & redacted Markdown report builder with secret-leak gate |
| `report-html` | `sxrt.reporting.html_report` | Self-contained, XSS-escaped, CSP-locked HTML report renderer (zero inline JS) |
| `bounty-check` | `sxrt.reporting.bounty_readiness` | HackerOne/Bugcrowd draft validator (CVSS, leak check, N/A traps & duplicate risk) |

## Installation

```bash
python3 -m pip install -e ".[dev]"
```

## Quick Usage Examples

```bash
# Batch 1: Import, deduplicate, export SARIF & Markdown
python3 -m sxrt import-zap zap-report.json --output zap.sxrt.json
python3 -m sxrt import-burp burp-issues.xml --output burp.sxrt.json
python3 -m sxrt lint-nuclei ./templates/ --output nuclei.sxrt.json
python3 -m sxrt dedup zap.sxrt.json burp.sxrt.json nuclei.sxrt.json --output merged.json
python3 -m sxrt sarif-export merged.json --output results.sarif
python3 -m sxrt sarif-validate results.sarif
python3 -m sxrt report merged.json --evidence zap-report.json burp-issues.xml --output report.md

# Batch 2: Bug bounty triage hygiene & HTML reporting (all offline)
python3 -m sxrt check-scope scope.json candidate-urls.txt --format text
python3 -m sxrt diff-openapi openapi-v1.json openapi-v2.json --format text
python3 -m sxrt audit-har-matrix role_a.har --compare role_b.har --format text
python3 -m sxrt audit-js ./frontend-dist/ --format text
python3 -m sxrt bounty-check draft.json --existing merged.json --format text
python3 -m sxrt report-html merged.json --evidence zap-report.json --output report.html
```

## Exit Codes

- `0`: Completed without errors (and no findings triggered `--fail-on-findings`).
- `1`: Findings present when `--fail-on-findings` is set, or SARIF validation failed.
- `2`: Invalid input file or schema error.
- `3`: Reserved for scope-policy violations.
- `4`: Runtime error or report secret-leak gate triggered.

## Development & Tests

```bash
python3 -m compileall -q sxrt tests
python3 -m pytest -v
```

See [RESEARCH.md](RESEARCH.md) for verified upstream references and licenses, and [INVENTORY.md](INVENTORY.md) for module status.
