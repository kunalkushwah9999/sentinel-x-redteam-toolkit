# Research & Attribution Matrix

All upstream repository statistics and licenses below were queried directly via GitHub API and web documentation on **2026-12-25**. **No third-party source code was copied into this repository** — `sxrt` implements independent, minimal Python modules informed by public schemas and standards.

## Verified GitHub References

| Repository | Stars | Language | License | Last Pushed | Relevance & Integration Decision |
|---|---:|---|---|---|---|
| [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy) | 16,571 | Java | `Apache-2.0` | 2026-12-23 | Informed ZAP Traditional JSON importer schema (`site[].alerts[]`, `riskcode`, `cweid`) |
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | 34,017 | Go | `MIT` | 2026-12-24 | Reference for Nuclei template structure; no runtime wrapping or execution |
| [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | 13,613 | JavaScript | `MIT` | 2026-12-25 | Informed `info`, protocol blocks, `matchers` linting rules |
| [microsoft/sarif-tools](https://github.com/microsoft/sarif-tools) | 162 | Python | `MIT` | 2026-10-27 | Reference for SARIF v2.1.0 ecosystem interoperability |
| [OWASP/wstg](https://github.com/OWASP/wstg) | 10,749 | CSS | `CC-BY-SA-4.0` | 2026-12-25 | Reference checklist concepts; no text copied |
| [schemathesis/schemathesis](https://github.com/schemathesis/schemathesis) | 3,936 | Python | `MIT` | 2026-12-25 | OpenAPI validation ecosystem context; `sxrt` remains offline/static |
| [PyCQA/bandit](https://github.com/PyCQA/bandit) | 8,447 | Python | `Apache-2.0` | 2026-12-13 | Reference for Python AST security pattern categories |
| [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) | 4,700 | Python | `Apache-2.0` | 2026-04-02 | Reference for secret redaction & fingerprinting patterns |
| [pypa/pip-audit](https://github.com/pypa/pip-audit) | 1,435 | Python | `Apache-2.0` | 2026-12-23 | Recommended external tool for live PyPI/OSV advisory lookup |
| [doyensec/inql](https://github.com/doyensec/inql) | 1,830 | Kotlin | `Apache-2.0` | 2026-12-12 | GraphQL assessment context; `sxrt` analyzes static SDL only |
| [GerbenJavado/LinkFinder](https://github.com/GerbenJavado/LinkFinder) | 4,490 | Python | `MIT` | 2024-04-13 | JS endpoint-extraction concept; independent minimal regex implementation |
| [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) | 30,338 | — | `AGPL-3.0` | — | Strong copyleft — NOT integrated or copied |
| [semgrep/semgrep](https://github.com/semgrep/semgrep) | 18,497 | — | `LGPL-2.1` | — | External engine only — NOT bundled |
| [ticarpi/jwt_tool](https://github.com/ticarpi/jwt_tool) | 6,858 | — | `GPL-3.0` | — | Strong copyleft — NOT integrated or copied |
| [s0md3v/Arjun](https://github.com/s0md3v/Arjun) | 6,486 | — | `AGPL-3.0` | — | Strong copyleft — NOT integrated or copied |
| [MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | 22,597 | — | `GPL-3.0` | — | Strong copyleft — NOT integrated or copied |
| [armourinfosec/surfacemap](https://github.com/armourinfosec/surfacemap) | 19 | Python | No license file (404) | — | Unlicensed — zero code copied |

## Verified Hugging Face Reference

- **`CIRCL/vulnerability-cwe-patch`**: Publisher license listed as **not stated by the publisher**; schema `{id, cwe, patches: [{url, patch_text_b64, commit_message}]}`. Not integrated as a runtime dependency to avoid licensing ambiguity and unnecessary AI/ML bloat.

## Feature-Gap Matrix: `sentinel-x-toolkit` vs. `sentinel-x-redteam-toolkit`

| Area | `sentinel-x-toolkit` | `sentinel-x-redteam-toolkit` (`sxrt`) |
|---|---|---|
| Structure | Standalone single-file scripts | Installable modular Python package + unified `sxrt` CLI |
| ZAP JSON / Burp XML / SARIF v2.1.0 | Partial standalone helpers | Dedicated unified importer + SARIF exporter/validator pipeline |
| Nuclei template hygiene | Separate script focus | Schema-aware YAML linter (`info`, protocols, matchers) |
| API & auth config review | Individual auditors | Unified OpenAPI/Swagger/Postman/GraphQL & JWT/JWKS/OIDC modules |
| Evidence integrity & reporting | Per-script JSON/text output | Cross-tool dedup, CVSS v3.1, SHA-256 manifest, redacted Markdown + leak gate |
| Response comparison | Per-script checks | Dedicated offline snapshot differential analyzer (`diff-responses`) |
| Platform scope exports & triage | Minimal | H1 CSV, Bugcrowd/Intigriti/YesWeHack JSON, generic CSV, `correlate`, `bounty-check`, `kb-lookup`, `draft-report` |

## Technical Gap Analysis (`sentinel-x-redteam-toolkit` v0.4.0 vs. Requested Platform)

| Requested Capability Area | Current Status | Notes / Limitation |
|---|---|---|
| Multi-platform scope configs & export importers | **Unit Tested** | HackerOne CSV, Bugcrowd JSON, Intigriti JSON, YesWeHack JSON, generic CSV, plus Synack/OBB/self-hosted/local-lab JSON/YAML templates |
| `ScopeGuard` enforcement (wildcards, exclusions, DNS/IP, redirects, rate, budget, stop) | **Unit Tested** | Deterministic enforcement with JSONL audit log; link-local metadata (`169.254.0.0/16`) and private IPs blocked in public mode |
| Loopback-only baseline lab checks (`GET`/`HEAD`/`OPTIONS`) | **Integration Tested (Local Mock)** | Verified against ephemeral `127.0.0.1` `http.server`; NOT yet `Lab Verified` against external OWASP Juice Shop / DVWA / WebGoat / crAPI containers |
| Offline Burp XML/JSON, ZAP JSON, SARIF v2.1.0 & Nuclei YAML linting | **Unit Tested** | Read-only safe parsing (`defusedxml`, `yaml.safe_load`); zero external tool execution |
| Offline OpenAPI/Swagger/Postman/GraphQL, JWT/JWKS/OIDC, CSP/CORS, HAR & JS/sourcemap audits | **Unit Tested** | Static analysis only; secrets/cookies/query values stripped/redacted |
| Cross-tool correlation, CVSS v3.1, local remediation KB, Markdown/HTML/draft reports | **Unit Tested** | Provider-independent local KB (`kb-lookup`); zero remote LLM calls or credential uploads |
| Active web/API vulnerability probing (SQLi, XSS, SSTI, CMDi, LDAP/XPath/CRLF, SSRF, XXE, LFI, upload, smuggling, cache poisoning, race conditions, active IDOR/BOLA/BFLA) | **Not Implemented** | Intentionally excluded from this repository |
| Active recon / fuzzing / offensive scanner wrappers (`sqlmap`, `ffuf`, active `nuclei`/`httpx`/`katana`) | **Not Implemented** | Intentionally excluded; only offline export parsers and YAML template linting are included |
| Remote AI/LLM attack-planning integrations | **Not Implemented** | Replaced by offline deterministic remediation KB & draft skeleton (`kb-lookup`, `draft-report`) |
