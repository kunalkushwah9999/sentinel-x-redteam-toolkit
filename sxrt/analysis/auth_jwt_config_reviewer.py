"""Offline JWT, JWKS, OAuth 2.0, OIDC, and auth/authz configuration reviewer.

Inspects local JSON configs or source/metadata files for unsafe algorithm handling,
missing PKCE/state requirements, insecure redirect URIs, permissive JWKS key entries,
and missing authorization defaults. Redacts all secrets and token signatures.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, sha256_prefix, utc_now_iso

TOOL_NAME = "auth_jwt_config_reviewer"
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
WEAK_ALG_SET = {"none", "hs256", "hs384", "hs512"}


def _b64url_json(seg: str) -> dict[str, Any]:
    pad = "=" * ((4 - len(seg) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(seg + pad).decode("utf-8"))


def _review_jwks(data: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, key in enumerate(data.get("keys") or [], 1):
        if not isinstance(key, dict):
            continue
        kty = str(key.get("kty") or "").upper()
        alg = str(key.get("alg") or "").lower()
        kid = str(key.get("kid") or f"key-{idx}")
        if "d" in key or "k" in key:
            findings.append(Finding("JWKS-PRIVATE-MATERIAL", f"JWKS entry '{kid}' exposes private/symmetric key material", "critical", "verified", target, "Public JWKS documents must never expose private exponents (`d`) or symmetric secrets (`k`).", "Remove private/symmetric parameters from published JWKS and rotate keys immediately.", "CWE-798", "high", TOOL_NAME, evidence={"kid": kid, "kty": kty, "secret_redacted": True}))
        if kty == "RSA":
            n_val = str(key.get("n") or "")
            if n_val:
                pad = "=" * ((4 - len(n_val) % 4) % 4)
                n_bytes = len(base64.urlsafe_b64decode(n_val + pad))
                if n_bytes * 8 < 2048:
                    findings.append(Finding("JWKS-WEAK-RSA-KEY", f"JWKS RSA key '{kid}' modulus is {n_bytes * 8} bits (< 2048)", "high", "verified", target, "RSA keys smaller than 2048 bits are weak.", "Rotate to RSA >= 2048-bit or ES256/EdDSA.", "CWE-326", "high", TOOL_NAME))
        if alg == "none":
            findings.append(Finding("JWKS-ALG-NONE", f"JWKS entry '{kid}' declares alg='none'", "critical", "verified", target, "Unsigned JWT algorithm declared in key set.", "Remove alg='none' and enforce explicit asymmetric allowlist.", "CWE-347", "high", TOOL_NAME))
        if not key.get("use"):
            findings.append(Finding("JWKS-MISSING-USE", f"JWKS entry '{kid}' omits 'use' parameter", "low", "verified", target, "Explicitly setting `use: sig` prevents key-role confusion.", "Add `use` and `alg` metadata to each JWK.", "CWE-345", "medium", TOOL_NAME))
    return findings


def _review_oauth_oidc(data: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        val = str(data.get(k) or "")
        if val.lower().startswith("http://") and "localhost" not in val.lower() and "127.0.0.1" not in val:
            findings.append(Finding("OIDC-INSECURE-ENDPOINT", f"OIDC field '{k}' uses non-TLS HTTP", "high", "verified", target, "Identity provider endpoints must use HTTPS outside localhost.", "Switch issuer and endpoints to HTTPS.", "CWE-319", "high", TOOL_NAME))
    algs = [str(a).lower() for a in (data.get("id_token_signing_alg_values_supported") or [])]
    if "none" in algs:
        findings.append(Finding("OIDC-ALG-NONE", "OIDC metadata advertises 'none' signing algorithm", "critical", "verified", target, "Allowing unsigned ID tokens breaks authentication integrity.", "Remove 'none' from supported signing algorithms.", "CWE-347", "high", TOOL_NAME))
    resp_types = [str(r).lower() for r in (data.get("response_types_supported") or data.get("response_types") or [])]
    if any("token" in rt and "code" not in rt for rt in resp_types):
        findings.append(Finding("OAUTH-IMPLICIT-FLOW", "OAuth/OIDC config permits legacy implicit flow", "medium", "verified", target, "Implicit grant exposes tokens in browser URL fragments.", "Use Authorization Code flow with PKCE (`S256`).", "CWE-287", "high", TOOL_NAME))
    pkce = [str(m).lower() for m in (data.get("code_challenge_methods_supported") or [])]
    if pkce and "plain" in pkce:
        findings.append(Finding("OAUTH-PKCE-PLAIN", "OIDC metadata permits PKCE 'plain' challenge method", "low", "verified", target, "`plain` PKCE provides weaker downgrade resilience than `S256`.", "Restrict `code_challenge_methods_supported` to `['S256']`.", "CWE-345", "high", TOOL_NAME))
    redirects = data.get("redirect_uris") or data.get("redirectUris") or []
    for uri in redirects:
        us = str(uri)
        if "*" in us:
            findings.append(Finding("OAUTH-WILDCARD-REDIRECT", f"OAuth client declares wildcard redirect URI: {us}", "high", "verified", target, "Wildcard redirect URIs weaken authorization-code redirect matching.", "Use exact, pre-registered HTTPS redirect URIs.", "CWE-601", "high", TOOL_NAME))
        elif us.lower().startswith("http://") and "localhost" not in us.lower() and "127.0.0.1" not in us:
            findings.append(Finding("OAUTH-HTTP-REDIRECT", f"OAuth client declares non-local HTTP redirect URI: {us}", "medium", "verified", target, "Cleartext redirect URI risks code interception.", "Use HTTPS redirect URIs.", "CWE-319", "high", TOOL_NAME))
    if data.get("state_required") is False or data.get("pkce_required") is False:
        findings.append(Finding("OAUTH-CSRF-PKCE-DISABLED", "OAuth config disables `state` or `pkce` enforcement", "high", "verified", target, "Disabling `state` or PKCE exposes authorization flows to CSRF/code-injection.", "Require cryptographically random `state` and PKCE `S256`.", "CWE-352", "high", TOOL_NAME))
    if data.get("publicClient") is True and data.get("directAccessGrantsEnabled") is True:
        findings.append(Finding("OAUTH-ROPC-PUBLIC-CLIENT", "Public OAuth client enables direct password grant (ROPC)", "medium", "verified", target, "Resource Owner Password Credentials bypasses MFA and browser protections.", "Disable direct access grants and migrate to Auth Code + PKCE.", "CWE-287", "high", TOOL_NAME))
    return findings


def _review_jwt_config(data: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    jwt_sec = data.get("jwt") if isinstance(data.get("jwt"), dict) else data
    algs = jwt_sec.get("algorithms") or ([jwt_sec["algorithm"]] if jwt_sec.get("algorithm") else [])
    if isinstance(algs, str):
        algs = [algs]
    for a in algs:
        al = str(a).lower()
        if al == "none":
            findings.append(Finding("JWT-ALG-NONE", "JWT configuration allows 'none' algorithm", "critical", "verified", target, "Signature verification can be skipped when `none` is accepted.", "Allowlist explicit asymmetric algorithms (e.g., RS256, ES256).", "CWE-347", "high", TOOL_NAME))
        elif al in WEAK_ALG_SET:
            findings.append(Finding("JWT-SYMMETRIC-ALG", f"JWT configuration uses symmetric algorithm '{a}'", "info", "potential", target, "Symmetric HMAC algorithms require strict secret entropy and key-confusion prevention.", "Verify high-entropy secret and explicit algorithm pinning, or prefer RS256/ES256.", "CWE-327", "low", TOOL_NAME))
    if jwt_sec.get("verify_signature") is False or jwt_sec.get("verify_exp") is False or jwt_sec.get("verify_aud") is False:
        findings.append(Finding("JWT-DISABLED-CLAIM-CHECK", "JWT config disables signature, exp, or aud verification", "high", "verified", target, "Skipping JWT claim/signature verification weakens auth integrity.", "Enable signature, `exp`, `iss`, and `aud` validation.", "CWE-347", "high", TOOL_NAME))
    if data.get("require_auth_by_default") is False or data.get("default_role") in {"admin", "superuser", "owner"}:
        findings.append(Finding("AUTHZ-WEAK-DEFAULT", "Auth/authz config disables default-deny or grants privileged default role", "high", "verified", target, "Failing open or assigning privileged default roles causes broken access control.", "Enforce default-deny authorization and least-privilege default roles.", "CWE-862", "high", TOOL_NAME))
    return findings


def _review_jwt_string(token: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    parts = token.split(".")
    hdr = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    tok_fp = sha256_prefix(token, 10)
    alg = str(hdr.get("alg") or "").lower()
    if alg == "none" or not parts[2]:
        findings.append(Finding("JWT-UNSIGNED-TOKEN", "Supplied JWT header uses alg='none' or lacks signature", "critical", "verified", target, "Unsigned token detected (token content redacted).", "Reject unsigned tokens and enforce server-side algorithm allowlist.", "CWE-347", "high", TOOL_NAME, evidence={"token_sha256_prefix": tok_fp, "alg": hdr.get("alg")}))
    for claim in ("exp", "iss", "aud"):
        if claim not in payload:
            findings.append(Finding("JWT-MISSING-CLAIM", f"JWT lacks standard claim '{claim}'", "low", "potential", target, f"Missing `{claim}` claim weakens token scoping/lifetime controls.", f"Include and validate `{claim}` claim server-side.", "CWE-345", "medium", TOOL_NAME, evidence={"token_sha256_prefix": tok_fp, "claims_present": sorted(payload.keys())}))
    if "jwk" in hdr or "jku" in hdr:
        findings.append(Finding("JWT-EMBEDDED-KEY-HEADER", "JWT header embeds 'jwk' or 'jku' pointer", "medium", "potential", target, "Servers must never blindly trust token-supplied key URLs/objects.", "Pin trusted JWKS URIs server-side and ignore untrusted `jwk`/`jku` headers.", "CWE-347", "medium", TOOL_NAME, evidence={"token_sha256_prefix": tok_fp}))
    return findings


def review_auth_file(path: Path) -> SecurityReport:
    started = utc_now_iso()
    raw = path.read_text(encoding="utf-8", errors="ignore").strip()
    findings: list[Finding] = []
    mode = "offline-auth-config-review"
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Auth config JSON must be an object.")
        if isinstance(data.get("keys"), list):
            findings.extend(_review_jwks(data, str(path)))
        findings.extend(_review_oauth_oidc(data, str(path)))
        findings.extend(_review_jwt_config(data, str(path)))
    else:
        for m in JWT_RE.finditer(raw):
            try:
                findings.extend(_review_jwt_string(m.group(0), str(path)))
            except Exception:
                continue
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode=mode,
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"tokens_redacted": True},
        limitations=["Offline configuration/metadata review only; never validates JWT signatures against live IdPs."],
    )
