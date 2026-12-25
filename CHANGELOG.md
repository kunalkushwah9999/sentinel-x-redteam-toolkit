# Changelog

## 0.1.0 (Batch 1 — Dev Foundation)

- Created modular `sxrt` package with unified CLI (`python3 -m sxrt`).
- Added offline importers/exporters: OWASP ZAP JSON, Burp XML/JSON (`defusedxml`), OASIS SARIF v2.1.0.
- Added offline Nuclei YAML template validator (`lint-nuclei`).
- Added finding deduplication, CWE family mapping, and deterministic FIRST CVSS v3.1 calculator.
- Added scope-policy governance validator and assessment lifecycle tracker.
- Added offline headers/cookies/TLS baseline, OpenAPI/Swagger/Postman/GraphQL analyzer, URL/JS/HAR inventory, JWT/JWKS/OAuth/OIDC config reviewer, Python AST/secret/dependency reviewer, and response snapshot differential analyzer.
- Added SHA-256 evidence manifest and redacted Markdown report builder with secret-leak gate.
- Documented verified upstream references and explicit offline-only boundaries in `README.md` and `RESEARCH.md`.
