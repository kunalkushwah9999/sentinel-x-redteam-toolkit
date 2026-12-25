"""Offline Content-Security-Policy (CSP) & CORS configuration policy evaluator.

Performs deep defensive parsing of local CSP strings and CORS policy/regex configs
(missing directives, unsafe sources, unanchored or unescaped origin regexes, wildcard
with credentials, `null` origin, and missing `Vary: Origin`). Zero network requests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "csp_cors_evaluator"
UNESCAPED_DOT_DOMAIN_RE = re.compile(r"[A-Za-z0-9-]\.[A-Za-z]{2,}")


def parse_csp(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = [t.strip() for t in part.strip().split() if t.strip()]
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def evaluate_csp(policy: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    d = parse_csp(policy)
    if not d:
        return [Finding("CSP-EMPTY", "Content-Security-Policy is empty", "medium", "verified", target, "No CSP directives defined.", "Configure a strict nonce/hash-based CSP.", "CWE-693", "high", TOOL_NAME, vuln_class="CSP Policy")]

    if "default-src" not in d and "script-src" not in d:
        findings.append(Finding("CSP-NO-DEFAULT-OR-SCRIPT-SRC", "CSP omits both default-src and script-src", "medium", "verified", target, "Browser falls back to unrestricted script loading.", "Define `default-src 'none'` or `'self'` and an explicit `script-src`.", "CWE-693", "high", TOOL_NAME, vuln_class="CSP Policy"))

    script_src = d.get("script-src") or d.get("default-src") or []
    s_lower = [t.lower() for t in script_src]
    has_nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in s_lower)

    if "'unsafe-inline'" in s_lower and not (has_nonce_or_hash or "'strict-dynamic'" in s_lower):
        findings.append(Finding("CSP-SCRIPT-UNSAFE-INLINE", "script-src permits 'unsafe-inline' without nonce/hash", "medium", "verified", target, "Inline script execution is permitted, weakening XSS defense-in-depth.", "Adopt per-request nonces or SHA hashes and remove `'unsafe-inline'`.", "CWE-79", "high", TOOL_NAME, vuln_class="CSP Policy"))
    if "'unsafe-eval'" in s_lower:
        findings.append(Finding("CSP-SCRIPT-UNSAFE-EVAL", "script-src permits 'unsafe-eval'", "medium", "verified", target, "Dynamic string evaluation APIs remain allowed by CSP.", "Refactor code to remove dynamic evaluation and drop `'unsafe-eval'`.", "CWE-79", "high", TOOL_NAME, vuln_class="CSP Policy"))
    for risky in ("*", "http:", "https:", "data:", "blob:"):
        if risky in s_lower:
            findings.append(Finding("CSP-SCRIPT-BROAD-SOURCE", f"script-src permits overly broad scheme/wildcard '{risky}'", "medium", "verified", target, "Broad sources allow unintended origins or inline schemes to execute scripts.", "Restrict `script-src` to explicit trusted origins or nonces with `'strict-dynamic'`.", "CWE-79", "high", TOOL_NAME, vuln_class="CSP Policy"))

    if "object-src" not in d:
        findings.append(Finding("CSP-MISSING-OBJECT-SRC", "CSP omits object-src 'none'", "low", "verified", target, "Legacy plugin elements fall back to default-src or unrestricted loading.", "Add `object-src 'none'`.", "CWE-693", "high", TOOL_NAME, vuln_class="CSP Policy"))
    if "base-uri" not in d:
        findings.append(Finding("CSP-MISSING-BASE-URI", "CSP omits base-uri directive", "low", "verified", target, "Unrestricted `<base>` tags may alter relative script/link resolution.", "Add `base-uri 'none'` or `'self'`.", "CWE-693", "medium", TOOL_NAME, vuln_class="CSP Policy"))
    if "frame-ancestors" not in d:
        findings.append(Finding("CSP-MISSING-FRAME-ANCESTORS", "CSP omits frame-ancestors directive", "low", "verified", target, "Clickjacking defense relies solely on legacy headers if present.", "Add `frame-ancestors 'none'` or `'self'`.", "CWE-1021", "medium", TOOL_NAME, vuln_class="CSP Policy"))
    if "upgrade-insecure-requests" not in d:
        findings.append(Finding("CSP-MISSING-UPGRADE-INSECURE", "CSP omits upgrade-insecure-requests", "info", "verified", target, "Mixed-content subresources are not automatically upgraded to HTTPS.", "Consider adding `upgrade-insecure-requests` on HTTPS-only apps.", "CWE-319", "low", TOOL_NAME, vuln_class="CSP Policy"))
    return findings


def evaluate_cors(cors: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    creds = cors.get("allow_credentials") is True
    origins = cors.get("allowed_origins") or []
    if isinstance(origins, str):
        origins = [origins]
    origins_s = [str(o).strip() for o in origins]

    if "*" in origins_s and creds:
        findings.append(Finding("CORS-WILDCARD-CREDENTIALS", "CORS config combines '*' origin with allow_credentials=true", "high", "verified", target, "Combining wildcard origins with credentials violates browser trust boundaries.", "Use an explicit exact-origin allowlist and never pair '*' with credentials.", "CWE-942", "high", TOOL_NAME, vuln_class="CORS Policy"))
    if any(o.lower() == "null" for o in origins_s):
        findings.append(Finding("CORS-ALLOW-NULL-ORIGIN", "CORS allowlist includes 'null' origin", "medium", "verified", target, "Sandboxed frames and local documents emit the 'null' origin.", "Remove `'null'` from `allowed_origins`.", "CWE-942", "high", TOOL_NAME, vuln_class="CORS Policy"))
    if cors.get("reflect_origin") is True and not cors.get("allowlist_enforced"):
        findings.append(Finding("CORS-BLIND-REFLECTION", "CORS config enables Origin reflection without allowlist enforcement", "high", "verified", target, "Reflecting arbitrary Origin headers grants cross-origin read access.", "Compare incoming Origin strictly against an exact allowlist before setting ACAO.", "CWE-942", "high", TOOL_NAME, vuln_class="CORS Policy"))
    for pat in cors.get("origin_regexes") or []:
        ps = str(pat)
        if not (ps.startswith("^") and ps.endswith("$")):
            findings.append(Finding("CORS-UNANCHORED-REGEX", f"CORS origin regex lacks ^/$ anchors: {ps}", "medium", "verified", target, "Unanchored regexes match unintended prefix/suffix domains.", "Anchor origin regexes with both `^` and `$` (or replace with exact string matching).", "CWE-942", "high", TOOL_NAME, vuln_class="CORS Policy"))
        stripped = ps.replace(r"\.", "")
        if UNESCAPED_DOT_DOMAIN_RE.search(stripped):
            findings.append(Finding("CORS-UNESCAPED-DOT-REGEX", f"CORS origin regex has unescaped '.' wildcard: {ps}", "medium", "verified", target, "An unescaped `.` matches any character rather than a literal dot.", "Escape literal dots (`\\.`) or prefer exact hostname allowlists.", "CWE-942", "high", TOOL_NAME, vuln_class="CORS Policy"))
    is_dynamic = bool(
        cors.get("reflect_origin") is True
        or cors.get("origin_regexes")
        or any(o != "*" for o in origins_s)
    )
    if is_dynamic and cors.get("vary_origin") is False:
        findings.append(Finding("CORS-MISSING-VARY-ORIGIN", "Dynamic/allowlisted CORS config omits Vary: Origin", "low", "verified", target, "Shared caches may serve wrong ACAO header across origins without `Vary: Origin`.", "Include `Vary: Origin` on origin-dependent CORS responses.", "CWE-942", "high", TOOL_NAME, vuln_class="CORS Policy"))
    return findings


def evaluate_csp_cors_file(path: Path) -> SecurityReport:
    started = utc_now_iso()
    raw = path.read_text(encoding="utf-8")
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("CSP/CORS policy JSON must be an object.")
        if isinstance(data.get("csp"), str):
            findings.extend(evaluate_csp(data["csp"], str(path)))
            meta["csp_directives"] = sorted(parse_csp(data["csp"]).keys())
        if isinstance(data.get("cors"), dict):
            findings.extend(evaluate_cors(data["cors"], str(path)))
            meta["cors_reviewed"] = True
    else:
        findings.extend(evaluate_csp(raw.strip(), str(path)))
        meta["csp_directives"] = sorted(parse_csp(raw.strip()).keys())

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-csp-cors-evaluation",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata=meta,
        limitations=["Offline policy evaluation only; does not inspect live browser enforcement or CDN header overrides."],
    )
