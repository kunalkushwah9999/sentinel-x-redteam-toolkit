"""Offline exported HAR authorization-consistency & excessive-data-exposure analyzer.

Inspects one or two locally saved HAR captures (e.g., two authorized test-account sessions)
after normalizing path IDs (`{int}`, `{uuid}`, `{hex24}`) and discarding all cookie, auth,
and query values. Zero network requests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sxrt import __version__
from sxrt.analysis.endpoint_js_inventory import normalize_path
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "har_authz_matrix"
SENSITIVE_JSON_KEY_RE = re.compile(
    r"(password|passwd|password_?hash|salt|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|ssn|cvv|card_?number)",
    re.I,
)
AUTH_PATH_RE = re.compile(r"/(login|auth|token|session|me|profile|account|admin|user|billing|payment)", re.I)


def _headers_map(raw: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("name"):
                out[str(item["name"]).lower()] = str(item.get("value") or "")
    return out


def _json_keys(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.add(full)
            keys.update(_json_keys(v, full))
    elif isinstance(obj, list):
        for item in obj[:10]:
            keys.update(_json_keys(item, f"{prefix}[]"))
    return keys


def _parse_har(path: Path) -> dict[str, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = (data.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"{path.name}: invalid HAR (missing log.entries list).")
    endpoints: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        parsed = urlparse(str(req.get("url") or ""))
        host = (parsed.hostname or "").lower()
        pnorm = normalize_path(parsed.path or "/")
        ep_key = f"{method} {host}{pnorm}"
        status = int(resp.get("status") or 0)
        rhdrs = _headers_map(resp.get("headers") or [])
        qhdrs = _headers_map(req.get("headers") or [])
        has_auth = ("authorization" in qhdrs) or ("cookie" in qhdrs)
        content_text = str(((resp.get("content") or {}).get("text")) or "")
        mime = str(((resp.get("content") or {}).get("mimeType")) or rhdrs.get("content-type") or "").lower()
        jkeys: set[str] = set()
        if "json" in mime and content_text:
            try:
                jkeys = _json_keys(json.loads(content_text))
            except Exception:
                jkeys = set()
        endpoints[ep_key] = {
            "status": status,
            "path": pnorm,
            "has_auth_header": has_auth,
            "cache_control": rhdrs.get("cache-control", "").lower(),
            "json_keys": jkeys,
        }
    return endpoints


def analyze_har_matrix(primary_har: Path, secondary_har: Path | None = None) -> SecurityReport:
    started = utc_now_iso()
    primary = _parse_har(primary_har)
    secondary = _parse_har(secondary_har) if secondary_har else None
    target = f"{primary_har.name} vs {secondary_har.name}" if secondary_har else primary_har.name
    findings: list[Finding] = []

    for ep, info in sorted(primary.items()):
        sensitive_hits = sorted(k for k in info["json_keys"] if SENSITIVE_JSON_KEY_RE.search(k.split(".")[-1]))
        if sensitive_hits and 200 <= info["status"] < 300:
            findings.append(
                Finding(
                    "HAR-EXCESSIVE-DATA-KEY",
                    f"Sensitive JSON key(s) present in 2xx response: {ep}",
                    "medium",
                    "potential",
                    ep,
                    f"Response JSON exposes sensitive-named field(s): {sensitive_hits[:10]} (all values discarded).",
                    "Review response serializer DTOs and omit passwords, tokens, hashes, and PII unless strictly required.",
                    "CWE-200",
                    "medium",
                    TOOL_NAME,
                    evidence={"sensitive_keys": sensitive_hits[:15], "values_discarded": True},
                    false_positive_notes="Auth/login endpoints legitimately return tokens; verify fields match intended scope.",
                )
            )
        if (AUTH_PATH_RE.search(info["path"]) or info["has_auth_header"]) and 200 <= info["status"] < 300:
            cc = info["cache_control"]
            if "no-store" not in cc and "private" not in cc:
                findings.append(
                    Finding(
                        "HAR-AUTH-CACHEABLE",
                        f"Authenticated/sensitive response omits private/no-store Cache-Control: {ep}",
                        "low",
                        "potential",
                        ep,
                        "Response lacked `Cache-Control: no-store` or `private`.",
                        "Set `Cache-Control: no-store` on authenticated or user-specific API responses.",
                        "CWE-524",
                        "medium",
                        TOOL_NAME,
                        false_positive_notes="Confirm whether CDN/shared proxy caching applies to this route.",
                    )
                )

    shared_2xx = 0
    if secondary is not None:
        for ep in sorted(set(primary) & set(secondary)):
            p, s = primary[ep], secondary[ep]
            if 200 <= p["status"] < 300 and 200 <= s["status"] < 300 and p["json_keys"] and s["json_keys"]:
                shared_2xx += 1
                if p["json_keys"] == s["json_keys"]:
                    findings.append(
                        Finding(
                            "HAR-CROSS-SESSION-SAME-SCHEMA",
                            f"Both HAR captures received 2xx with identical JSON schema: {ep}",
                            "info",
                            "informational",
                            ep,
                            "Two separate captures succeeded with matching JSON structure; verify ownership/tenant scoping manually if the route addresses user-owned objects.",
                            "Confirm server-side authorization enforces object ownership and tenant isolation.",
                            "CWE-639",
                            "low",
                            TOOL_NAME,
                            evidence={"key_count": len(p["json_keys"]), "values_discarded": True},
                            false_positive_notes="Expected for public catalog data or when each session legitimately accessed its own record.",
                        )
                    )
            elif (200 <= p["status"] < 300) != (200 <= s["status"] < 300):
                findings.append(
                    Finding(
                        "HAR-ROLE-STATUS-DELTA",
                        f"Status mismatch across HAR captures ({p['status']} vs {s['status']}): {ep}",
                        "info",
                        "informational",
                        ep,
                        "Sessions produced divergent HTTP statuses; review whether enforcement matches the intended role matrix.",
                        "Validate RBAC/ABAC policy on both authorized and unauthorized roles.",
                        "CWE-862",
                        "medium",
                        TOOL_NAME,
                    )
                )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-har-authz-matrix",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "primary_endpoints": len(primary),
            "secondary_endpoints": len(secondary) if secondary is not None else 0,
            "shared_2xx_json_endpoints": shared_2xx,
            "values_discarded": True,
        },
        limitations=["Offline HAR capture comparison only; strips all cookies, tokens, query values, and response values."],
    )
