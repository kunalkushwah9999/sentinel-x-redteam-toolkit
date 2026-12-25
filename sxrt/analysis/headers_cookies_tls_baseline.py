"""Offline HTTP headers, Set-Cookie attributes, and TLS metadata baseline assessor.

Reads local JSON, HAR, or raw header text fixtures. Never sends network requests and
discards all cookie values (inspects cookie names and security flags only).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "headers_cookies_tls_baseline"
LEGACY_TLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3", "SSLv23"}
WEAK_CIPHER_RE = re.compile(r"(RC4|3DES|DES-CBC|NULL|EXPORT|anon|MD5)", re.I)
MAX_AGE_RE = re.compile(r"max-age=(\d+)", re.I)


def _norm_headers(raw: Any) -> tuple[dict[str, str], list[str]]:
    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    if isinstance(raw, dict):
        for k, v in raw.items():
            kl = str(k).lower()
            if kl == "set-cookie":
                if isinstance(v, list):
                    set_cookies.extend(str(item) for item in v)
                else:
                    set_cookies.append(str(v))
            else:
                headers[kl] = str(v[0]) if isinstance(v, list) and v else str(v)
    elif isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            kl = str(item.get("name") or "").lower()
            val = str(item.get("value") or "")
            if not kl:
                continue
            if kl == "set-cookie":
                set_cookies.append(val)
            else:
                headers[kl] = val
    return headers, set_cookies


def _parse_cookie_flags(raw_cookie: str) -> tuple[str, set[str], str]:
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return "unknown", set(), ""
    name = parts[0].split("=", 1)[0].strip() or "unknown"
    flags: set[str] = set()
    samesite = ""
    for attr in parts[1:]:
        al = attr.lower()
        if al == "secure":
            flags.add("secure")
        elif al == "httponly":
            flags.add("httponly")
        elif al.startswith("samesite="):
            samesite = al.split("=", 1)[1].strip()
            flags.add(f"samesite={samesite}")
    return name, flags, samesite


def _assess_headers(headers: dict[str, str], target: str, is_https: bool) -> list[Finding]:
    findings: list[Finding] = []
    if is_https:
        hsts = headers.get("strict-transport-security", "")
        if not hsts:
            findings.append(Finding("HDR-MISSING-HSTS", "Missing Strict-Transport-Security header", "medium", "verified", target, "HTTPS response omits HSTS.", "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`.", "CWE-319", "high", TOOL_NAME))
        else:
            m = MAX_AGE_RE.search(hsts)
            if m and int(m.group(1)) < 15552000:
                findings.append(Finding("HDR-WEAK-HSTS", f"HSTS max-age ({m.group(1)}s) is below 180 days", "low", "verified", target, "Short HSTS duration limits downgrade protection.", "Increase HSTS `max-age` to at least 15552000 (prefer 31536000).", "CWE-319", "high", TOOL_NAME))

    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(Finding("HDR-MISSING-CSP", "Missing Content-Security-Policy header", "medium", "verified", target, "Response defines no CSP defense-in-depth policy.", "Define a strict nonce/hash-based CSP tailored to the app.", "CWE-693", "medium", TOOL_NAME, false_positive_notes="Non-HTML JSON APIs may not require CSP unless serving browser documents."))
    else:
        cl = csp.lower()
        if "unsafe-inline" in cl or "unsafe-eval" in cl:
            findings.append(Finding("HDR-CSP-UNSAFE", "CSP allows 'unsafe-inline' or 'unsafe-eval'", "medium", "verified", target, "Permissive script directives weaken CSP protection.", "Replace unsafe directives with nonces or SHA hashes.", "CWE-79", "high", TOOL_NAME))

    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(Finding("HDR-MISSING-NOSNIFF", "Missing X-Content-Type-Options: nosniff", "low", "verified", target, "MIME-sniffing protection is absent.", "Set `X-Content-Type-Options: nosniff`.", "CWE-693", "high", TOOL_NAME))

    has_fa = "frame-ancestors" in csp.lower()
    if not headers.get("x-frame-options") and not has_fa:
        findings.append(Finding("HDR-MISSING-CLICKJACK", "Missing X-Frame-Options and CSP frame-ancestors", "low", "verified", target, "Browser framing protection is absent.", "Add CSP `frame-ancestors 'none'` or `'self'`.", "CWE-693", "medium", TOOL_NAME))

    if not headers.get("referrer-policy"):
        findings.append(Finding("HDR-MISSING-REFERRER", "Missing Referrer-Policy header", "info", "verified", target, "Default browser referrer handling may leak URL paths.", "Set `Referrer-Policy: strict-origin-when-cross-origin`.", "CWE-200", "medium", TOOL_NAME))

    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(Finding("HDR-CORS-WILDCARD-CREDS", "CORS allows '*' origin with credentials enabled", "high", "verified", target, "Combining wildcard ACAO with ACAC=true indicates broken CORS policy.", "Use an explicit allowlist of trusted origins and set `Vary: Origin`.", "CWE-942", "high", TOOL_NAME))
    elif acao == "*":
        findings.append(Finding("HDR-CORS-WILDCARD", "CORS exposes wildcard Access-Control-Allow-Origin: *", "low", "potential", target, "Wildcard CORS permits any origin to read responses.", "Verify whether the resource is strictly public; otherwise restrict origins.", "CWE-942", "medium", TOOL_NAME, false_positive_notes="Acceptable for genuinely public unauthenticated assets."))

    if headers.get("server") or headers.get("x-powered-by"):
        findings.append(Finding("HDR-TECH-BANNER", "Response exposes Server or X-Powered-By banner", "info", "verified", target, "Technology version headers assist unnecessary fingerprinting.", "Suppress version details in proxy/app config.", "CWE-200", "high", TOOL_NAME))

    return findings


def _assess_cookies(set_cookies: list[str], target: str, is_https: bool) -> list[Finding]:
    findings: list[Finding] = []
    for raw in set_cookies:
        name, flags, samesite = _parse_cookie_flags(raw)
        if is_https and "secure" not in flags:
            findings.append(Finding("COOKIE-MISSING-SECURE", f"Cookie '{name}' omits Secure attribute", "medium", "verified", target, "Cookie may be sent over cleartext HTTP.", "Add `Secure` flag (cookie value discarded by analyzer).", "CWE-614", "high", TOOL_NAME, evidence={"cookie_name": name, "flags": sorted(flags), "value_discarded": True}))
        if "httponly" not in flags:
            findings.append(Finding("COOKIE-MISSING-HTTPONLY", f"Cookie '{name}' omits HttpOnly attribute", "medium", "potential", target, "Client-side scripts can read cookies without HttpOnly.", "Add `HttpOnly` for session/auth cookies (skip only for intentionally JS-readable CSRF/UI cookies).", "CWE-1004", "medium", TOOL_NAME, evidence={"cookie_name": name, "flags": sorted(flags), "value_discarded": True}, false_positive_notes="Non-session preference or double-submit CSRF cookies may omit HttpOnly."))
        if not samesite:
            findings.append(Finding("COOKIE-MISSING-SAMESITE", f"Cookie '{name}' omits SameSite attribute", "low", "verified", target, "Missing SameSite weakens default CSRF defense.", "Set `SameSite=Lax` or `SameSite=Strict` where compatible.", "CWE-352", "medium", TOOL_NAME, evidence={"cookie_name": name, "flags": sorted(flags), "value_discarded": True}))
        elif samesite == "none" and "secure" not in flags:
            findings.append(Finding("COOKIE-SAMESITE-NONE-INSECURE", f"Cookie '{name}' sets SameSite=None without Secure", "medium", "verified", target, "Modern browsers reject SameSite=None cookies lacking Secure.", "Add `Secure` or restrict SameSite.", "CWE-614", "high", TOOL_NAME, evidence={"cookie_name": name, "flags": sorted(flags), "value_discarded": True}))
    return findings


def _assess_tls(tls: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    protocols = tls.get("protocols") or ([tls["protocol"]] if tls.get("protocol") else [])
    for proto in protocols:
        ps = str(proto)
        if ps in LEGACY_TLS:
            findings.append(Finding("TLS-LEGACY-PROTOCOL", f"Legacy TLS/SSL protocol enabled: {ps}", "high", "verified", target, "Deprecated protocols expose traffic to downgrade and cryptographic weaknesses.", "Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1; allow TLS 1.2 and TLS 1.3 only.", "CWE-319", "high", TOOL_NAME))
    ciphers = tls.get("ciphers") or ([tls["cipher"]] if tls.get("cipher") else [])
    for cipher in ciphers:
        cs = str(cipher)
        if WEAK_CIPHER_RE.search(cs):
            findings.append(Finding("TLS-WEAK-CIPHER", f"Weak cipher suite reported: {cs}", "medium", "verified", target, "Cipher matches legacy/weak pattern (RC4/3DES/DES/NULL/EXPORT/MD5/anon).", "Use modern AEAD suites (AES-GCM, CHACHA20-POLY1305) with PFS.", "CWE-319", "high", TOOL_NAME))
    days_left = tls.get("cert_days_remaining")
    if isinstance(days_left, (int, float)):
        if days_left < 0:
            findings.append(Finding("TLS-CERT-EXPIRED", "TLS certificate is expired", "high", "verified", target, f"Reported cert_days_remaining={days_left}.", "Renew and deploy a valid certificate immediately.", "CWE-295", "high", TOOL_NAME))
        elif days_left < 14:
            findings.append(Finding("TLS-CERT-EXPIRING", f"TLS certificate expires in {int(days_left)} day(s)", "medium", "verified", target, "Imminent expiration risks outage.", "Renew certificate via automated ACME/PKI workflow.", "CWE-295", "high", TOOL_NAME))
    if tls.get("self_signed") is True or tls.get("hostname_match") is False:
        findings.append(Finding("TLS-CERT-TRUST", "TLS certificate trust or hostname mismatch reported", "high", "verified", target, "Self-signed or mismatched certificate breaks chain/host validation.", "Deploy CA-signed certificate covering the exact service hostnames.", "CWE-295", "high", TOOL_NAME))
    return findings


def assess_baseline_data(data: dict[str, Any], target: str) -> SecurityReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    entries_checked = 0

    if isinstance(data.get("log"), dict) and isinstance(data["log"].get("entries"), list):
        for idx, entry in enumerate(data["log"]["entries"], 1):
            if not isinstance(entry, dict):
                continue
            url = str((entry.get("request") or {}).get("url") or f"entry-{idx}").split("?", 1)[0]
            resp = entry.get("response") or {}
            hdrs, cookies = _norm_headers(resp.get("headers") or [])
            is_https = url.lower().startswith("https://")
            findings.extend(_assess_headers(hdrs, url, is_https))
            findings.extend(_assess_cookies(cookies, url, is_https))
            entries_checked += 1
    else:
        url = str(data.get("url") or target).split("?", 1)[0]
        is_https = not url.lower().startswith("http://")
        if "headers" in data:
            hdrs, cookies = _norm_headers(data.get("headers"))
            findings.extend(_assess_headers(hdrs, url, is_https))
            findings.extend(_assess_cookies(cookies, url, is_https))
            entries_checked += 1
        if isinstance(data.get("tls"), dict):
            findings.extend(_assess_tls(data["tls"], url))
            entries_checked += 1

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-headers-cookies-tls",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"entries_checked": entries_checked, "cookie_values_discarded": True},
        limitations=["Offline assessment of exported JSON/HAR fixtures only; zero live TLS handshakes or HTTP probes."],
    )


def assess_baseline_file(path: Path) -> SecurityReport:
    return assess_baseline_data(json.loads(path.read_text(encoding="utf-8")), str(path))
