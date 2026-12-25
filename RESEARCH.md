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
