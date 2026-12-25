# SENTINEL-X (`sentinel-x-redteam-toolkit`)

Modular **Web & API security engineering toolkit** (`sxrt` v0.3.0) with offline bug bounty triage, multi-platform program scope governance, strict `ScopeGuard` middleware, and **loopback-only** self-hosted lab baseline checks.

> **Important Mode & Honesty Statement**
> Despite the repository slug `sentinel-x-redteam-toolkit` (kept separate from [`kunalkushwah9999/sentinel-x-toolkit`](https://github.com/kunalkushwah9999/sentinel-x-toolkit)), `sxrt` strictly separates modes:
> - **Offline analysis mode (Batches 1–2):** Runs exclusively on local exports, schemas, HAR captures, JS bundles, templates, configs, and source files (zero network requests).
> - **Scope-governance mode (Batch 3):** Platform-independent configs (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `synack`, `openbugbounty`, `self_hosted`, `own_app`, `local_lab`) and deterministic `ScopeGuard` enforcement (exclusions-first, DNS/IP/metadata blocks, redirect checks, rate/budget/stop limits).
> - **Self-hosted local lab mode (Batch 3):** `LocalLabHttpClient` and `lab-check` are **hard-locked to loopback hosts (`127.0.0.1`, `::1`, `localhost`) only** and execute safe, zero-payload `GET`/`HEAD`/`OPTIONS` baseline configuration checks (headers, cookie flags, CORS headers, `Cache-Control`, redirect scope hygiene without following, and API doc exposure).
>
> **Explicitly NOT implemented:** external live target probing, attack payload generation, reflected-marker/XSS probing, open-redirect parameter probing, active cross-account IDOR/BOLA probing, SQLi, command injection, SSRF, XXE, SSTI, HTTP request smuggling, cache poisoning, race-condition attacks, or offensive tool wrappers.

## Security Notice

- Never commit client permission documents, NDAs, internal domains, private scopes, tokens, cookies, or raw HTTP captures to a **public** repository.
- Automated/baseline findings are never auto-promoted to `verified`; use `needs_manual_verification` / `lab_verified` / `potential` pending human review.
- A local program config file never establishes authorization by itself.

## Implemented CLI Commands (`26` Subcommands)

### Offline Import, Triage & Reporting (Batches 1–2)
- `import-zap`, `import-burp`, `sarif-export`, `sarif-validate`, `lint-nuclei`
- `dedup`, `cvss`, `validate-scope`, `project-status`, `check-scope`
- `audit-headers`, `audit-api`, `diff-openapi`, `audit-har-matrix`, `inventory`, `audit-js`, `audit-auth`, `audit-source`, `diff-responses`
- `report`, `report-html`, `bounty-check`

### Multi-Platform Programs, ScopeGuard & Loopback Lab Checks (Batch 3)
- `program-validate <config.json|yaml>` — Validates mode separation (`bug-bounty-program` vs `self-hosted-lab`), expiry, `last_verified_at` staleness (`>30d`), wildcard exclusions, safe methods, and rate/budget limits.
- `program-import <export> --source-format hackerone-csv|bugcrowd-json --name "..."` — Normalizes documented scope exports offline (zero scraping).
- `scope-eval <program> <url...> [--skip-dns] [--audit-log audit.jsonl]` — Dry-run `ScopeGuard` evaluation with auditable JSONL decisions (zero HTTP requests).
- `lab-check <program> <http://127.0.0.1:PORT> [--path /account]` — Loopback-only safe `GET`/`HEAD`/`OPTIONS` baseline configuration checks against local mock servers or locally hosted OWASP labs.

## Examples

Platform & lab templates live in `examples/programs/` (all placeholders use RFC 2606 `.test`/`.invalid` or `127.0.0.1`):
- `hackerone.example.json`, `bugcrowd.example.json`, `intigriti.example.json`, `yeswehack.example.json`, `synack.example.json`, `openbugbounty.example.json`
- `self_hosted_lab.example.yaml`, `owasp_juiceshop_local.example.json`

```bash
python3 -m pip install -e ".[dev]"
python3 -m sxrt program-validate examples/programs/hackerone.example.json --format text
python3 -m sxrt scope-eval examples/programs/hackerone.example.json https://app.example.test/api https://app.example.test/logout --skip-dns
python3 -m sxrt lab-check examples/programs/owasp_juiceshop_local.example.json http://127.0.0.1:3000 --format text
```

## Exit Codes

- `0`: Completed without errors (and no findings triggered `--fail-on-findings`).
- `1`: Findings present when `--fail-on-findings` is set, or SARIF validation failed.
- `2`: Invalid input file or schema error.
- `3`: Scope violation / blocked target (`scope-eval` or `lab-check` mode mismatch).
- `4`: Runtime error or report secret-leak gate triggered.

## Development & Tests

```bash
python3 -m compileall -q sxrt tests
python3 -m pytest -v
```

See [RESEARCH.md](RESEARCH.md) for verified upstream references and [INVENTORY.md](INVENTORY.md) for honest implementation/verification status.
