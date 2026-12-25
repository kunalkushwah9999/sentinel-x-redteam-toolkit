# 8-Repository Source-Code & License Audit (`2026-12-25`)

All metadata, file trees, dependencies, licenses, and sampled source files below were fetched live via the GitHub REST API on **2026-12-25**. **No untrusted repository was cloned or executed, and zero third-party code was copied into `sentinel-x-redteam-toolkit`.**

| # | Repository | Stars | Language | License | Last Pushed | Total Blobs / Test Paths | Integration Decision |
|---:|---|---:|---|---|---|---|---|
| 1 | `ridhinva/Web-Security-Toolkit` | 0 | Python | `MIT` | `2026-08-07` | 17 / 0 | **Reject** |
| 2 | `Amans66/VulnRecon` | 0 | Python | `MIT` | `2026-09-07` | 113 / 9 | **Reject** (offensive scanners/adapters); design-concept reference only |
| 3 | `ilyasSerjaoui/python-automation-for-bug-bounty-hunters` | 1 | Python | `NONE` | `2025-09-22` | 17 / 2 | **Reject** |
| 4 | `Krishcalin/Dynamic-Application-Security-Testing` | — | — | — | — | HTTP 404 | **Reject** (Not Found) |
| 5 | `alekzandren/Automated_Vulnerability_Scanner` | 5 | Python | `MIT` (`.LICENSE` dotfile; API shows `NONE`) | `2026-08-14` | 7 / 0 | **Reject** |
| 6 | `0xprasanth/dastypy` | 1 | Python | `MIT` | `2025-12-13` | 10 / 0 | **Reject** (superseded by `sxrt` importers/reporting) |
| 7 | `Aman-Thaper/dracarys` | 1 | Python | `MIT` (API `NOASSERTION`; `LICENSE` file is MIT) | `2026-10-17` | 162 / 32 | **Reject** (active attack/LLM execution engine; outside scope) |
| 8 | `RedHatProductSecurity/rapidast` | 98 | Python | `Apache-2.0` | `2026-12-25` | 225 / 111 | **Adapt (schema hygiene only)** + recommend externally |

## Detailed Repository Findings

### 1. `ridhinva/Web-Security-Toolkit` (`MIT`, 0 stars)
- **Observed files:** 8 standalone scripts (`sqli_scanner.py`, `xss_scanner.py`, `ssrf_scanner.py`, `ssti_scanner.py`, `cmdi_scanner.py`, `idor_scanner.py`, `csrf_scanner.py`, `jwt_scanner.py`), empty `requirements.txt`, `0` tests.
- **Verified code issues (`sqli_scanner.py`):** Disables TLS verification globally (`urllib3.disable_warnings()`), sprays hardcoded offensive payloads (`SLEEP(5)`, `pg_sleep(5)`, `WAITFOR DELAY`, `UNION SELECT`) against fixed parameter guesses (`id`, `page`, `q`, ...), lacks scope enforcement, rate limiting, and tests.
- **Decision:** **Reject** — offensive payload scripts, no TLS verification, no tests, empty dependency manifest.

### 2. `Amans66/VulnRecon` (`MIT`, 0 stars)
- **Observed structure:** Modular layout (`core/`, `plugins/`, `dashboard/`, `tests/` with 6 pytest files including `test_accuracy_pipeline.py`, `test_mock_target.py`, `test_reporting.py`). Dependencies: `requests`, `beautifulsoup4`, `lxml`, `rich`, `pytest`.
- **Verified scope note:** Bundles offensive tool adapters (`sqlmap_adapter.py`, `dalfox_adapter.py`, `nikto_adapter.py`, `nmap_adapter.py`, `wpscan_adapter.py`), `payload_mutator.py`, `injection_engine.py`, `xss_engine.py`, and `attack_chain.py`.
- **Decision:** **Reject** for code integration/execution (active offensive engines and scanner wrappers are out of scope for `sxrt`); note that `sxrt` already independently implements scope governance, correlation, validation, and reporting with stricter offline isolation.

### 3. `ilyasSerjaoui/python-automation-for-bug-bounty-hunters` (`NONE`, 1 star)
- **Observed files:** Ad-hoc OSINT/scraping scripts plus default-credential testers (`grafana_instances_with_default_credentials.py`, `jenkins_default_credentials_testing.py`, `sonarqube_instances_with_default_credentials.py`).
- **Problems:** **No license file** (cannot legally reuse), no packaging/tests, includes default-credential testing and bug bounty site scraping.
- **Decision:** **Reject**.

### 4. `Krishcalin/Dynamic-Application-Security-Testing`
- **Status:** Returned **HTTP 404 Not Found** on GitHub REST API (`2026-12-25`).
- **Decision:** **Reject** (unavailable / nonexistent).

### 5. `alekzandren/Automated_Vulnerability_Scanner` (`MIT` in `.LICENSE`, 5 stars)
- **Observed files:** Only 3 Python files (`main.py`, `scanner_core.py`, `spider.py`), `requirements.txt` (`requests`, `beautifulsoup4`), `0` tests. GitHub API reports `license: NONE` because the MIT file is named `.LICENSE` (hidden dotfile).
- **Verified code issues (`scanner_core.py`):** Russian docstrings/messages; naive AST check flags any bare `.attr` matching `{'eval','exec','system','popen','input'}` (heavy false positives on unrelated methods named `.input()` or `.system()`). `sxrt/analysis/source_deps_reviewer.py` already provides cleaner, properly tested Python AST checks.
- **Decision:** **Reject**.

### 6. `0xprasanth/dastypy` (`MIT`, 1 star)
- **Observed files:** 4 Python files (`run_scan.py`, `utils/helpers.py`, `utils/report_generator.py`, `utils/zap_client.py`), pinned `requirements.txt` wrapping `python-owasp-zap-v2.4`/`zaproxy`, `0` tests.
- **Verified code issues (`utils/report_generator.py`):** Uses deprecated `datetime.utcnow()`, no secret redaction, no HTML escaping/CSP, and wraps live ZAP active scanning. `sxrt` already implements redacted ZAP JSON importing plus Markdown/HTML/SARIF/CSV reporting.
- **Decision:** **Reject**.

### 7. `Aman-Thaper/dracarys` (`MIT` in `LICENSE`, 1 star)
- **Observed structure:** Substantial FastAPI/SQLAlchemy/Alembic/httpx codebase (`162` blobs, `32` test-related paths including `tests/e2e/`, `tests/evaluation/test_scope_enforcement_e2e.py`, `tests/integration/`), optional `anthropic` and `mcp` extras.
- **Problems / Scope:** GitHub API returns `license: NOASSERTION` because `LICENSE` appends an extra usage disclaimer line after the MIT text. Implements active attack/LLM execution agents (`dracarys/agents/attacks.py`, `dracarys/agents/llm_planner.py`), which are intentionally excluded from `sxrt`.
- **Decision:** **Reject** for code copying/active attack integration.

### 8. `RedHatProductSecurity/rapidast` (`Apache-2.0`, 98 stars)
- **Observed structure:** Mature, actively maintained enterprise project (`225` blobs, `111` test-related paths, pushed `2026-12-25`, Python `>=3.12`, Tekton + GitHub Actions CI, `gitleaks`, `pylint`, `ruff`, JSON Schema `config/schemas/6/rapidast_schema.json`).
- **Verified config template (`config/config-template-zap-simple.yaml`):** Structured YAML using `config.configVersion: 6`, `application.{shortName,url}`, `general.authentication.parameters`, and `scanners.zap.{apiScan,passiveScan,activeScan}`. Notably, the template example shows plaintext `password: "mypassw0rd"` and multiple `disabledRules` — highlighting the exact real-world hygiene checks valuable in CI config reviews.
- **Decision:** **Adapt (config schema hygiene only)** — implemented original offline validator `sxrt/validators/rapidast_config_auditor.py` (`audit-rapidast`) with **zero code copied** and **zero execution of RapiDAST/ZAP**. Recommend running `RedHatProductSecurity/rapidast` directly as a separate standalone tool for organizations that need Apache-2.0 enterprise CI orchestration.

## New Safe Capabilities Added in Batch 8 (`v0.8.0`)

1. `sxrt/validators/rapidast_config_auditor.py` (`audit-rapidast`): offline RapiDAST v6 YAML config hygiene auditor (flags missing `configVersion`, cleartext HTTP `application.url`, plaintext hardcoded auth parameters with redaction, `>=5` disabled passive rules, and `activeScan` review notice).
2. `sxrt/reporting/csv_report.py` (`report-csv`): formula-injection-safe (`=`, `+`, `-`, `@`, `\t`, `\r` neutralized with leading `'`), secret-redacted CSV report exporter with leak gate.
3. `sxrt/ai/gemini_triage_adapter.py` (`ai-triage`): optional, read-only Gemini API triage adapter that defaults to offline deterministic triage (`remote_ai_calls: 0`), reads `GEMINI_API_KEY` solely from environment variables, gates outbound payloads through secret-leak detection, and never invents findings or promotes `potential` to `verified`.
