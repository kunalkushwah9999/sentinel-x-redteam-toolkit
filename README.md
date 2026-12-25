# SENTINEL-X (`sentinel-x-redteam-toolkit`)

Modular **Web & API security engineering toolkit** (`sxrt` v0.5.0) combining offline bug bounty triage, multi-platform program scope governance, GraphQL/CSP/CORS static auditing, cross-tool finding correlation, SARIF v2.1.0 round-trip import/export, retest diffing, evidence-completeness validation, local machine-readable AI tool registry & approval-gated offline planner, executive reporting, strict `ScopeGuard` middleware, and **loopback-only** self-hosted lab baseline checks.

> **Important Mode & Honesty Statement**
> Despite the repository slug `sentinel-x-redteam-toolkit` (kept separate from [`kunalkushwah9999/sentinel-x-toolkit`](https://github.com/kunalkushwah9999/sentinel-x-toolkit)), `sxrt` strictly separates modes:
> - **Offline analysis, registry, planning & reporting (Batches 1–2, 4–5):** Runs exclusively on local exports, schemas, HAR captures, JS bundles, YAML templates, configs, and source files (`0` network requests, `0` remote LLM API calls, `0` secret uploads).
> - **Scope-governance mode (Batches 3–4):** Platform-independent configs (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `synack`, `openbugbounty`, `self_hosted`, `own_app`, `local_lab`), offline export importers, and deterministic `ScopeGuard` enforcement.
> - **Self-hosted local lab mode (Batches 3, 5):** `LocalLabHttpClient`, `lab-check`, and `lab-api-check` are **hard-locked to loopback hosts (`127.0.0.1`, `::1`, `localhost`) only** and perform safe, zero-payload `GET`/`HEAD`/`OPTIONS` baseline checks.
>
> **Explicitly NOT implemented:** external live target probing, active exploitation or payload-injection modules (SQLi, XSS, SSTI, CMDi, LDAP/XPath/CRLF, SSRF, XXE, LFI/traversal, upload attacks, host-header attacks, request smuggling, cache poisoning, race-condition attacks, active IDOR/BOLA/BFLA probing), active external recon/crawling/directory fuzzing, offensive scanner wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`), Playwright attack runners, and remote LLM/AI attack-planning integrations.

## Security Notice

- Never commit client permission documents, NDAs, internal domains, private scopes, tokens, cookies, or raw HTTP captures to a **public** repository.
- Automated/imported/correlated findings are never auto-promoted to `verified`; `validate-findings` flags unbacked `verified` claims and secret leaks.
- A local program config file never establishes authorization by itself.

## Implemented CLI Commands (`38` Subcommands)

- **Offline Importers & Exporters:** `import-zap`, `import-burp`, `import-sarif`, `sarif-export`, `sarif-validate`, `lint-nuclei`
- **Multi-Platform Programs & ScopeGuard:** `program-validate`, `program-import` (`hackerone-csv`, `bugcrowd-json`, `intigriti-json`, `yeswehack-json`, `generic-csv`), `validate-scope`, `check-scope`, `project-status`, `scope-eval`
- **Offline Analysis:** `audit-headers`, `audit-api`, `diff-openapi`, `audit-graphql`, `audit-csp-cors`, `audit-har-matrix`, `inventory`, `audit-js`, `audit-auth`, `audit-source`, `diff-responses`
- **Correlation, Retesting & Validation:** `dedup`, `cvss`, `correlate`, `retest-diff`, `validate-findings`, `bounty-check`
- **Local AI Registry, Planner & KB:** `registry`, `plan`, `kb-lookup`
- **Reporting:** `report`, `report-html`, `draft-report`, `executive-report`
- **Loopback-Only Local Lab Baseline:** `lab-check`, `lab-api-check`

## Quick Usage (Batch 5)

```bash
python3 -m pip install -e ".[dev]"
python3 -m sxrt registry
python3 -m sxrt plan ./local-artifacts/ --program examples/programs/owasp_juiceshop_local.example.json
python3 -m sxrt import-sarif results.sarif --output imported.sxrt.json
python3 -m sxrt retest-diff baseline.sxrt.json retest.sxrt.json --format text
python3 -m sxrt validate-findings merged.sxrt.json --fail-on-findings
python3 -m sxrt executive-report merged.sxrt.json --format markdown --output executive.md
python3 -m sxrt lab-api-check examples/programs/owasp_juiceshop_local.example.json http://127.0.0.1:3000 --path /api/items
```

## Development & Tests

```bash
python3 -m compileall -q sxrt tests
python3 -m pytest -v
```

See [RESEARCH.md](RESEARCH.md) for upstream references & gap analysis, and [INVENTORY.md](INVENTORY.md) for exact module status.
