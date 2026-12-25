# SENTINEL-X (`sentinel-x-redteam-toolkit`)

Modular **Web & API security engineering toolkit** (`sxrt` v0.8.0) featuring offline bug bounty triage, multi-platform program scope governance, GraphQL/CSP/CORS static auditing, RapiDAST YAML hygiene auditing, cross-tool correlation, SARIF v2.1.0 round-trip import/export, retest diffing, evidence-completeness validation, local JSON Schema tool registry, isolated engagement workspaces with an approval-gated in-process offline runner and stdlib stdio MCP server (`mcp-serve`), optional read-only Gemini triage adapter (`ai-triage`, offline default), JSON/HTML/Markdown/CSV/executive reporting, strict `ScopeGuard` middleware, and **loopback-only** self-hosted lab baseline checks.

> **Important Mode & Honesty Statement**
> Despite the repository slug `sentinel-x-redteam-toolkit` (kept separate from [`kunalkushwah9999/sentinel-x-toolkit`](https://github.com/kunalkushwah9999/sentinel-x-toolkit)), `sxrt` strictly separates modes:
> - **Offline analysis, registry, planning, runtime & reporting (Batches 1–2, 4–6):** Runs exclusively on local files inside an explicit allowlist of in-process Python functions (`0` network requests, `0` subprocess/shell calls, `0` remote LLM calls, `0` secret uploads).
> - **Scope-governance mode (Batches 3–4):** Platform-independent configs (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `synack`, `openbugbounty`, `self_hosted`, `own_app`, `local_lab`), offline export importers, and deterministic `ScopeGuard` enforcement.
> - **Self-hosted local lab mode (Batches 3, 5):** `LocalLabHttpClient`, `lab-check`, and `lab-api-check` are **hard-locked to loopback hosts (`127.0.0.1`, `::1`, `localhost`) only** and perform safe, zero-payload `GET`/`HEAD`/`OPTIONS` baseline checks.
>
> **Explicitly NOT implemented:** autonomous AI-operated live offensive scanning, external active target probing, payload/exploit modules (SQLi, XSS, SSTI, CMDi, LDAP/XPath/CRLF, SSRF, XXE, LFI/traversal, upload attacks, host-header attacks, request smuggling, cache poisoning, race conditions, active IDOR/BOLA/BFLA probing), active external recon/crawling/directory discovery, offensive scanner wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`), Playwright attack runners, and remote LLM attack-planning integrations.

## Security Notice

- Connecting a GitHub repository alone does **not** grant terminal execution or network access. See [docs/OFFLINE_AGENT_BRIDGE.md](docs/OFFLINE_AGENT_BRIDGE.md).
- Never commit client permission documents, NDAs, internal domains, private scopes, tokens, cookies, or raw HTTP captures to a **public** repository.
- Automated/imported/correlated findings are never auto-promoted to `verified`; `validate-findings` flags unbacked `verified` claims and secret leaks.

## Implemented CLI Commands (`47` Subcommands)

- **Offline Importers & Exporters:** `import-zap`, `import-burp`, `import-sarif`, `sarif-export`, `sarif-validate`, `lint-nuclei`, `audit-rapidast`
- **Multi-Platform Programs & ScopeGuard:** `program-validate`, `program-import` (`hackerone-csv`, `bugcrowd-json`, `intigriti-json`, `yeswehack-json`, `generic-csv`), `validate-scope`, `check-scope`, `project-status`, `scope-eval`
- **Offline Analysis:** `audit-headers`, `audit-api`, `diff-openapi`, `audit-graphql`, `audit-csp-cors`, `audit-har-matrix`, `inventory`, `audit-js`, `audit-auth`, `audit-source`, `diff-responses`
- **Correlation, Retesting & Validation:** `dedup`, `cvss`, `correlate`, `retest-diff`, `validate-findings`, `bounty-check`
- **Local Registry, Planner, Offline Runtime, MCP Server & Triage:** `registry`, `plan`, `kb-lookup`, `ai-triage`, `engagement-init`, `engagement-list`, `plan-create`, `run-plan --approved`, `run-status`, `mcp-serve`
- **Reporting:** `report`, `report-html`, `report-csv`, `draft-report`, `executive-report`
- **Loopback-Only Local Lab Baseline:** `lab-check`, `lab-api-check`

See [docs/EIGHT_REPO_AUDIT.md](docs/EIGHT_REPO_AUDIT.md) for the live 8-repository source & license audit, [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md) for the honest capability matrix, and [docs/OFFLINE_AGENT_BRIDGE.md](docs/OFFLINE_AGENT_BRIDGE.md) for stdio MCP usage.

## Quick Usage (Batch 6 Offline Runtime)

```bash
python3 -m pip install -e ".[dev]"
python3 -m sxrt engagement-init --workspace ./ws --id demo-q1 --name "Demo Export Review" --platform hackerone
python3 -m sxrt plan-create --workspace ./ws --id demo-q1 ./exports/ --program examples/programs/hackerone.example.json
python3 -m sxrt run-plan --workspace ./ws --id demo-q1 --plan <PLAN_ID> --approved
python3 -m sxrt run-status --workspace ./ws --id demo-q1 --run-id <RUN_ID>
```

## Development & Tests

```bash
python3 -m compileall -q sxrt tests
python3 -m pytest -v
```

See [docs/OFFLINE_AGENT_BRIDGE.md](docs/OFFLINE_AGENT_BRIDGE.md), [RESEARCH.md](RESEARCH.md), and [INVENTORY.md](INVENTORY.md).
