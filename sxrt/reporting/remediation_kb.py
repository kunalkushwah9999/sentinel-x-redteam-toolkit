"""Offline, provider-independent remediation knowledge base & bug bounty draft skeleton builder.

Zero external LLM calls, zero API keys required, zero secret uploads, and zero attack payloads.
Strictly preserves verification status (`potential` / `needs_manual_verification` are clearly
marked as requiring manual verification before submission).
"""

from __future__ import annotations

from typing import Any

from sxrt.models import SecurityReport, redact_text

REMEDIATION_KB: dict[str, dict[str, Any]] = {
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "owasp_ref": "WSTG-INPV-01 / WSTG-INPV-02",
        "remediation": "Apply context-aware output encoding, use safe DOM APIs (e.g., textContent), and deploy a nonce/hash-based CSP.",
        "fp_checks": ["Confirm untrusted input actually renders unencoded in an executable browser context.", "Check whether CSP or framework auto-escaping already prevents execution."],
        "evidence_checklist": ["Sanitized reproduction steps", "Observed HTML/DOM context", "Impact explanation without real-user data"],
    },
    "CWE-89": {
        "name": "SQL Injection",
        "owasp_ref": "WSTG-INPV-05",
        "remediation": "Use parameterized queries/prepared statements and strict allowlists for dynamic identifiers.",
        "fp_checks": ["A bare HTTP 500 error is NOT proof of SQL injection.", "Confirm behavior is caused by SQL parsing changes rather than input validation errors."],
        "evidence_checklist": ["Lab/authorized non-destructive evidence", "Affected parameter", "Parameterized fix example"],
    },
    "CWE-200": {
        "name": "Information Exposure",
        "owasp_ref": "WSTG-INFO-05 / API3:2023",
        "remediation": "Strip unnecessary fields from response DTOs, disable production debug output, and review access controls.",
        "fp_checks": ["Verify data is genuinely non-public and sensitive (not intentional public metadata)."],
        "evidence_checklist": ["Redacted field names only (never real user PII)", "Endpoint path", "Security boundary crossed"],
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "owasp_ref": "WSTG-ATHN / API2:2023",
        "remediation": "Enforce modern standards (Auth Code + PKCE S256, MFA, strong session invalidation) and remove legacy flows.",
        "fp_checks": ["Verify whether deprecated flow is actually reachable and enabled on production."],
        "evidence_checklist": ["Flow configuration snippet (secrets redacted)", "Affected client/role"],
    },
    "CWE-295": {
        "name": "Improper Certificate Validation",
        "owasp_ref": "WSTG-CRYP-01",
        "remediation": "Deploy valid CA-signed certificates covering exact hostnames and automate renewal.",
        "fp_checks": ["Self-signed certs on isolated local dev labs are expected and not reportable."],
        "evidence_checklist": ["Protocol/expiration metadata", "Hostname mismatch note"],
    },
    "CWE-306": {
        "name": "Missing Authentication for Critical Function",
        "owasp_ref": "API2:2023 / WSTG-ATHN",
        "remediation": "Require explicit authentication middleware by default (default-deny) across all non-public operations.",
        "fp_checks": ["Confirm the endpoint is not intentionally public (e.g., health check, public catalog, login)."],
        "evidence_checklist": ["HTTP method & normalized path", "Proof of unintended state/data scope on synthetic records"],
    },
    "CWE-319": {
        "name": "Cleartext Transmission of Sensitive Information",
        "owasp_ref": "WSTG-CRYP-01",
        "remediation": "Enforce HTTPS with TLS 1.2+/1.3 and long-duration HSTS across all external endpoints.",
        "fp_checks": ["Localhost/127.0.0.1 HTTP dev URLs are excluded."],
        "evidence_checklist": ["Affected URL/server declaration", "TLS policy recommendation"],
    },
    "CWE-347": {
        "name": "Improper Verification of Cryptographic Signature",
        "owasp_ref": "WSTG-ATHN / API2:2023",
        "remediation": "Enforce strict server-side algorithm allowlists (RS256/ES256/EdDSA), pin trusted JWKS URIs, and verify exp/iss/aud.",
        "fp_checks": ["Config review findings require verifying runtime JWT library defaults."],
        "evidence_checklist": ["Redacted header/claim structure (never live tokens)", "Config snippet"],
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "owasp_ref": "WSTG-SESS-05",
        "remediation": "Require unpredictable CSRF tokens on state-changing cookie-authenticated requests and set SameSite=Lax/Strict.",
        "fp_checks": ["Endpoints using Bearer Authorization headers without ambient cookies are typically not CSRF-vulnerable."],
        "evidence_checklist": ["Auth transport type (cookie vs Bearer)", "State-changing action impacted"],
    },
    "CWE-400": {
        "name": "Uncontrolled Resource Consumption",
        "owasp_ref": "API4:2023",
        "remediation": "Enforce GraphQL depth/complexity/alias limits, pagination caps, and per-operation rate limiting.",
        "fp_checks": ["Cyclic SDL types are safe if runtime depth and cost limits are already enforced."],
        "evidence_checklist": ["Schema cycle path or config snippet (no DoS load testing!)"],
    },
    "CWE-524": {
        "name": "Use of Cache Containing Sensitive Information",
        "owasp_ref": "WSTG-ATHN-06",
        "remediation": "Set `Cache-Control: no-store` on authenticated or user-specific responses.",
        "fp_checks": ["Confirm whether CDN/shared proxy actually caches the response for another user."],
        "evidence_checklist": ["Response cache headers (cookies/tokens redacted)"],
    },
    "CWE-540": {
        "name": "Inclusion of Sensitive Information in Source Code / Sourcemaps",
        "owasp_ref": "WSTG-INFO-05",
        "remediation": "Remove `.map` files and `sourceMappingURL` references from public builds; keep sourcemaps in private error trackers.",
        "fp_checks": ["Public open-source library sourcemaps rarely represent a valid security issue."],
        "evidence_checklist": ["Map path & source-count metadata (no proprietary code dumps)"],
    },
    "CWE-598": {
        "name": "Sensitive Information in Query String",
        "owasp_ref": "WSTG-INFO-05 / API2:2023",
        "remediation": "Move secrets, API keys, and tokens from URL query strings to Authorization headers or POST bodies.",
        "fp_checks": ["Verify parameter carries an actual secret/token rather than a public search term."],
        "evidence_checklist": ["Parameter name only (value stripped/redacted)"],
    },
    "CWE-601": {
        "name": "URL Redirection to Untrusted Site (Open Redirect)",
        "owasp_ref": "WSTG-CLNT-04",
        "remediation": "Validate redirect targets against an exact server-side allowlist of trusted origins or relative paths.",
        "fp_checks": ["Legitimate SSO/IdP or partner redirects may be intentional by design."],
        "evidence_checklist": ["Redirect rule/Location header behavior (without phishing impact claims)"],
    },
    "CWE-614": {
        "name": "Sensitive Cookie Without Secure Attribute",
        "owasp_ref": "WSTG-SESS-02",
        "remediation": "Set the `Secure` attribute on all session and authentication cookies.",
        "fp_checks": ["Verify the cookie carries session/auth state rather than harmless UI preferences."],
        "evidence_checklist": ["Cookie name & flag list only (value discarded)"],
    },
    "CWE-639": {
        "name": "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)",
        "owasp_ref": "API1:2023 / WSTG-ATHZ-04",
        "remediation": "Enforce server-side object ownership and tenant checks derived from the authenticated session.",
        "fp_checks": ["Matching JSON schemas between two sessions only indicate overlap when accessing another account's object."],
        "evidence_checklist": ["Two authorized test accounts & synthetic record IDs only", "Never access real users' data"],
    },
    "CWE-693": {
        "name": "Protection Mechanism Failure",
        "owasp_ref": "WSTG-CONF-07",
        "remediation": "Configure defense-in-depth headers (strict CSP, X-Content-Type-Options: nosniff, frame-ancestors).",
        "fp_checks": ["Most bug bounty programs mark bare missing security headers without concrete impact as Informative/N/A."],
        "evidence_checklist": ["Exact missing header(s) and realistic threat context"],
    },
    "CWE-770": {
        "name": "Allocation of Resources Without Limits or Throttling",
        "owasp_ref": "API4:2023",
        "remediation": "Apply bounded pagination, batch-size caps, and cost-based rate limiting.",
        "fp_checks": ["Verify whether gateway-level limits already protect the operation."],
        "evidence_checklist": ["Schema/config evidence without volumetric load testing"],
    },
    "CWE-798": {
        "name": "Use of Hard-coded Credentials",
        "owasp_ref": "WSTG-INFO-05",
        "remediation": "Move credentials to secret management/environment variables and rotate any exposed keys immediately.",
        "fp_checks": ["Confirm the value is not a public client ID, example placeholder, or revoked key."],
        "evidence_checklist": ["Secret type & SHA-256 prefix only (NEVER include raw secret values)"],
    },
    "CWE-862": {
        "name": "Missing Authorization",
        "owasp_ref": "API5:2023 / WSTG-ATHZ-02",
        "remediation": "Implement centralized default-deny RBAC/ABAC checks at the controller/resolver layer.",
        "fp_checks": ["SDL/OpenAPI omission alone does not prove missing runtime middleware enforcement."],
        "evidence_checklist": ["Role matrix & synthetic test verification note"],
    },
    "CWE-942": {
        "name": "Permissive Cross-Domain Policy (CORS)",
        "owasp_ref": "WSTG-CLNT-07",
        "remediation": "Use exact origin allowlists, avoid `null`/wildcards with credentials, anchor regexes cleanly, and emit `Vary: Origin`.",
        "fp_checks": ["Wildcard ACAO without credentials on strictly public assets is usually intentional."],
        "evidence_checklist": ["Exact ACAO/ACAC/Vary config behavior"],
    },
    "CWE-1004": {
        "name": "Sensitive Cookie Without HttpOnly Attribute",
        "owasp_ref": "WSTG-SESS-02",
        "remediation": "Add `HttpOnly` to session/authentication cookies.",
        "fp_checks": ["Skip intentionally JS-readable double-submit CSRF or UI theme cookies."],
        "evidence_checklist": ["Cookie name & flag list only (value discarded)"],
    },
}


def lookup_cwe(cwe_id: str) -> dict[str, Any]:
    norm = cwe_id.strip().upper()
    if not norm.startswith("CWE-"):
        norm = f"CWE-{norm}"
    entry = REMEDIATION_KB.get(norm)
    if not entry:
        return {"cwe": norm, "found": False, "message": "No local KB entry for this CWE ID."}
    return {"cwe": norm, "found": True, **entry}


def render_bounty_draft_skeleton(report: SecurityReport) -> str:
    """Render an offline, redacted Markdown submission-draft skeleton from an `sxrt` report."""
    lines = [
        f"# Bug Bounty Triage Draft Skeleton — `{report.tool}`",
        "",
        "> **Offline Local Draft (Zero External AI Calls / Zero Secret Uploads)**",
        "> Review every item manually against live program scope and exclusions before submitting.",
        "> Items marked `potential` or `needs_manual_verification` are **NOT** confirmed vulnerabilities.",
        "",
    ]
    if not report.findings:
        lines.append("_No findings available to draft._\n")
        return "\n".join(lines)

    for idx, f in enumerate(report.findings, 1):
        kb = REMEDIATION_KB.get((f.cwe or "").upper(), {})
        verified_flag = "VERIFIED" if f.status == "verified" else "MANUAL VERIFICATION REQUIRED"
        lines.extend(
            [
                f"## {idx}. [{f.severity.upper()} | {verified_flag}] {f.title}",
                "",
                f"- **Rule ID:** `{f.rule_id}` | **CWE:** `{f.cwe or 'UNMAPPED'}` | **Status:** `{f.status}`",
                f"- **Asset / Target:** `{f.target}`",
                f"- **OWASP Reference:** `{kb.get('owasp_ref', 'Review OWASP WSTG / API Top 10')}`",
                "",
                "### Summary",
                f"{f.description}",
                "",
                "### Reproduction Steps (Fill in using authorized test accounts / synthetic data)",
                "1. *(Confirm asset is currently in scope and not excluded.)*",
                "2. *(Document exact minimal request/configuration steps without real user data or secrets.)*",
                "",
                "### False-Positive Verification Checklist",
            ]
        )
        fps = list(kb.get("fp_checks") or [])
        if f.false_positive_notes:
            fps.append(f.false_positive_notes)
        if not fps:
            fps.append("Confirm issue is reproducible and crosses a real security boundary.")
        for item in fps:
            lines.append(f"- [ ] {item}")

        lines.extend(["", "### Recommended Remediation", f"{kb.get('remediation') or f.remediation}", ""])
    return redact_text("\n".join(lines) + "\n")
