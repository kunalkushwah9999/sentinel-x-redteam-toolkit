# SENTINEL-X (`sentinel-x-redteam-toolkit`)

Modular **defensive, offline Web & API security engineering toolkit** (`sxrt`) for triage, report normalization, template linting, schema/config review, and evidence integrity.

> **Important Scope & Honesty Statement**
> Despite the repository slug `sentinel-x-redteam-toolkit` (requested to keep this project separate from [`kunalkushwah9999/sentinel-x-toolkit`](https://github.com/kunalkushwah9999/sentinel-x-toolkit)), **all implemented modules run strictly offline on local exports, schemas, templates, configs, and source files.**
>
> This repository intentionally does **not** include active exploitation engines, offensive payload generators, live target probing, injection/smuggling/cache-poisoning senders, or automated race-condition attacks.

## Security Notice

- Never commit client permission documents, NDAs, internal domains, private scopes, tokens, cookies, or raw HTTP captures to a **public** repository.
- Automated scanner imports (`import-zap`, `import-burp`) always keep imported alerts at status `potential` pending manual review.
- A scope JSON file never establishes authorization by itself.

## Implemented Capabilities (Batch 1)

| Subcommand | Module | Purpose |
|---|---|---|
| `import-zap` | `sxrt.importers.zap_importer` | Offline OWASP ZAP Traditional JSON importer (hashes evidence, omits raw attacks/queries) |
| `import-burp` | `sxrt.importers.burp_importer` | Safe `defusedxml` Burp XML (`<issues>`/`<items>`) & JSON importer (omits raw HTTP) |
| `sarif-export` / `sarif-validate` | `sxrt.importers.sarif_converter` | OASIS SARIF v2.1.0 exporter & structural validator |
| `lint-nuclei` | `sxrt.validators.nuclei_template_auditor` | Offline YAML validator & metadata analyzer for Nuclei templates (never executes) |
| `dedup` / `cvss` | `sxrt.analysis.dedup_cwe_cvss` | Cross-tool finding deduplication, CWE family mapping & FIRST CVSS v3.1 base calculator |
| `validate-scope` / `project-status` | `sxrt.analysis.scope_project_tracker` | Scope governance policy validator & finding-lifecycle tracker |
| `audit-headers` | `sxrt.analysis.headers_cookies_tls_baseline` | Offline JSON/HAR headers, `Set-Cookie` flag & TLS metadata baseline assessor |
| `audit-api` | `sxrt.analysis.api_schema_analyzer` | OpenAPI 3.x / Swagger 2.0 / Postman v2.1 / GraphQL SDL offline analyzer |
| `inventory` | `sxrt.analysis.endpoint_js_inventory` | Offline URL/HAR/JS/HTML/OpenAPI endpoint & parameter inventory (values stripped) |
| `audit-auth` | `sxrt.analysis.auth_jwt_config_reviewer` | Offline JWT/JWKS/OAuth/OIDC config & redacted token-fixture reviewer |
| `audit-source` | `sxrt.analysis.source_deps_reviewer` | Python AST static checks, redacted secret fingerprinting & dependency pinning review |
| `diff-responses` | `sxrt.analysis.response_diff` | Offline baseline-vs-variant JSON/text response structural diff (zero network) |
| `report` | `sxrt.reporting.report_generator` | SHA-256 evidence manifest & redacted Markdown report builder with secret-leak gate |

## Installation

```bash
python3 -m pip install -e ".[dev]"
```

## Quick Usage Examples

```bash
python3 -m sxrt import-zap zap-report.json --output zap.sxrt.json
python3 -m sxrt import-burp burp-issues.xml --output burp.sxrt.json
python3 -m sxrt lint-nuclei ./templates/ --output nuclei.sxrt.json
python3 -m sxrt dedup zap.sxrt.json burp.sxrt.json nuclei.sxrt.json --output merged.json
python3 -m sxrt sarif-export merged.json --output results.sarif
python3 -m sxrt sarif-validate results.sarif
python3 -m sxrt report merged.json --evidence zap-report.json burp-issues.xml --output report.md
python3 -m sxrt cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
python3 -m sxrt diff-responses baseline.json variant.json --format text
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

See [RESEARCH.md](RESEARCH.md) for live-verified upstream references and licenses, and [INVENTORY.md](INVENTORY.md) for module status.
