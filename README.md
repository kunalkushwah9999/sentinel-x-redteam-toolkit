# SENTINEL-X (`sentinel-x-redteam-toolkit`)

Modular **Web & API security engineering toolkit** (`sxrt` v0.4.0) combining offline bug bounty triage, multi-platform program scope governance, GraphQL/CSP/CORS static policy auditing, cross-tool finding correlation, local remediation knowledge base / draft reporting, strict `ScopeGuard` middleware, and **loopback-only** self-hosted lab baseline checks.

> **Important Mode & Honesty Statement**
> Despite the repository slug `sentinel-x-redteam-toolkit` (kept separate from [`kunalkushwah9999/sentinel-x-toolkit`](https://github.com/kunalkushwah9999/sentinel-x-toolkit)), `sxrt` strictly separates modes:
> - **Offline analysis & triage mode (Batches 1–2, 4):** Runs exclusively on local exports, schemas, GraphQL SDLs/configs, CSP/CORS policies, HAR captures, JS bundles, templates, configs, and source files (zero network requests, zero remote AI calls, zero secret uploads).
> - **Scope-governance mode (Batches 3–4):** Platform-independent configs (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `synack`, `openbugbounty`, `self_hosted`, `own_app`, `local_lab`), offline export importers (HackerOne CSV, Bugcrowd JSON, Intigriti JSON, YesWeHack JSON, generic CSV), and deterministic `ScopeGuard` enforcement.
> - **Self-hosted local lab mode (Batch 3):** `LocalLabHttpClient` and `lab-check` are **hard-locked to loopback hosts (`127.0.0.1`, `::1`, `localhost`) only** and execute safe, zero-payload `GET`/`HEAD`/`OPTIONS` baseline configuration checks.
>
> **Explicitly NOT implemented:** external live target probing, active exploitation or payload-injection modules (SQLi, XSS, SSTI, CMDi, LDAP/XPath/CRLF, SSRF, XXE, LFI/traversal, upload attacks, host-header attacks, request smuggling, cache poisoning, race-condition attacks, active IDOR/BOLA/BFLA probing), offensive scanner wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`), and remote LLM/AI attack-planning integrations.

## Security Notice

- Never commit client permission documents, NDAs, internal domains, private scopes, tokens, cookies, or raw HTTP captures to a **public** repository.
- Automated/imported/correlated findings are never auto-promoted to `verified`; statuses remain honest (`informational`, `potential`, `needs_manual_verification`, `lab_verified`, `verified`, `false_positive`).
- A local program config file never establishes authorization by itself.

## Implemented CLI Commands (`31` Subcommands)

### Offline Import, Triage & Reporting (Batches 1–2)
- `import-zap`, `import-burp`, `sarif-export`, `sarif-validate`, `lint-nuclei`
- `dedup`, `cvss`, `validate-scope`, `project-status`, `check-scope`
- `audit-headers`, `audit-api`, `diff-openapi`, `audit-har-matrix`, `inventory`, `audit-js`, `audit-auth`, `audit-source`, `diff-responses`
- `report`, `report-html`, `bounty-check`

### Multi-Platform Programs, ScopeGuard & Loopback Lab Checks (Batch 3)
- `program-validate <config.json|yaml>`
- `program-import <export> --source-format hackerone-csv|bugcrowd-json|intigriti-json|yeswehack-json|generic-csv --name "..."`
- `scope-eval <program> <url...> [--skip-dns] [--audit-log audit.jsonl]`
- `lab-check <program> <http://127.0.0.1:PORT> [--path /account]`

### GraphQL, CSP/CORS, Cross-Tool Correlation & Local Remediation KB (Batch 4)
- `audit-graphql <schema.graphql|config.json>` — Offline GraphQL SDL cycle detection, unpaginated list queries, unannotated mutations, sensitive fields & runtime limit flags.
- `audit-csp-cors <policy.json|csp.txt>` — Offline CSP directive & CORS allowlist/regex hygiene evaluator (unanchored regex, unescaped dot, wildcard+credentials, `null` origin, missing `Vary: Origin`).
- `correlate <report1.json> <report2.json> ...` — Cross-tool asset/CWE clustering, deterministic confidence score (0–100) & `P1`–`P4` review priority (preserves original verification status).
- `kb-lookup <CWE-ID>` — Offline OWASP WSTG/API Top 10 reference, remediation guidance, false-positive checks & evidence checklist (zero external API calls).
- `draft-report <report.json> [--output draft.md]` — Offline redacted Bug Bounty draft skeleton marking unverified items `MANUAL VERIFICATION REQUIRED`.

## Quick Start

```bash
python3 -m pip install -e ".[dev]"
python3 -m sxrt audit-graphql schema.graphql --format text
python3 -m sxrt audit-csp-cors policy.json --format text
python3 -m sxrt correlate zap.sxrt.json har.sxrt.json --output correlated.json
python3 -m sxrt kb-lookup CWE-639
python3 -m sxrt draft-report correlated.json --output draft.md
```

## Exit Codes

- `0`: Completed without errors (and no findings triggered `--fail-on-findings`).
- `1`: Findings present with `--fail-on-findings`, SARIF validation failed, or `kb-lookup` ID not found.
- `2`: Invalid input file or schema error.
- `3`: Scope violation / blocked target (`scope-eval` or `lab-check` mode mismatch).
- `4`: Runtime error or report secret-leak gate triggered.

## Development & Tests

```bash
python3 -m compileall -q sxrt tests
python3 -m pytest -v
```

See [RESEARCH.md](RESEARCH.md) for upstream references, licensing, and the honest gap analysis, and [INVENTORY.md](INVENTORY.md) for exact module status.
