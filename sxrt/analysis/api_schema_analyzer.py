"""Offline OpenAPI 3.x, Swagger 2.0, Postman v2.1, and GraphQL SDL security analyzer.

Inspects local specification files for missing auth definitions, risky HTTP scheme servers,
sensitive field exposure hints, deprecated API operations, and GraphQL schema hygiene.
Redacts all Postman auth tokens/values before emitting output.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "api_schema_analyzer"
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
SENSITIVE_NAME_RE = re.compile(r"(password|passwd|secret|token|ssn|credit.?card|cvv|private.?key|api.?key)", re.I)
GQL_TYPE_RE = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:implements[^{]*)?\{([^}]*)\}", re.S)
GQL_FIELD_RE = re.compile(
    r"(?:^|[\s{,])([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:\s*([\[A-Za-z0-9_!\]][A-Za-z0-9_!\[\]]*)"
)
GQL_AUTH_DIR_RE = re.compile(r"@(auth|requiresRole|authenticated|authorize|hasRole|scope)\b", re.I)


def _analyze_openapi(spec: dict[str, Any], target: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    is_v3 = "openapi" in spec
    version = str(spec.get("openapi") or spec.get("swagger") or "unknown")
    servers: list[str] = []
    if is_v3:
        for srv in spec.get("servers") or []:
            if isinstance(srv, dict) and srv.get("url"):
                servers.append(str(srv["url"]))
    elif spec.get("schemes"):
        host = str(spec.get("host") or "")
        for sc in spec.get("schemes") or []:
            servers.append(f"{sc}://{host}")

    for srv in servers:
        if srv.lower().startswith("http://") and not re.search(r"http://(localhost|127\.0\.0\.1)\b", srv.lower()):
            findings.append(Finding("API-INSECURE-SERVER-URL", f"Spec declares non-TLS server URL: {srv}", "medium", "verified", target, "API server uses cleartext HTTP outside localhost.", "Enforce HTTPS server URLs.", "CWE-319", "high", TOOL_NAME))

    sec_schemes = (spec.get("components") or {}).get("securitySchemes") if is_v3 else spec.get("securityDefinitions")
    if not sec_schemes:
        findings.append(Finding("API-NO-SECURITY-SCHEMES", "Specification defines no securitySchemes/securityDefinitions", "medium", "potential", target, "No authentication mechanism is modeled in the API schema.", "Document explicit auth schemes (OAuth2/OIDC/Bearer/APIKey) and verify enforcement.", "CWE-306", "medium", TOOL_NAME, false_positive_notes="Public read-only APIs may omit auth schemes."))

    global_sec = spec.get("security")
    ops = 0
    unauth_ops = 0
    deprecated_ops = 0
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for m, op in item.items():
            ml = m.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            ops += 1
            ep = f"{ml.upper()} {path}"
            if op.get("deprecated") is True:
                deprecated_ops += 1
                findings.append(Finding("API-DEPRECATED-OP", f"Deprecated operation remains in spec: {ep}", "info", "verified", ep, "Deprecated routes risk shadow/zombie API drift.", "Track sunset timeline and remove unused endpoints.", "CWE-1059", "high", TOOL_NAME))
            op_sec = op.get("security")
            eff_sec = global_sec if op_sec is None else op_sec
            if not eff_sec:
                unauth_ops += 1
                sev = "medium" if ml in {"post", "put", "patch", "delete"} else "low"
                findings.append(Finding("API-UNAUTH-OPERATION", f"Operation lacks declared security requirement: {ep}", sev, "potential", ep, "Neither global nor operation-level `security` is declared.", "Confirm whether route is intentionally public; otherwise require explicit auth.", "CWE-306", "medium", TOOL_NAME, false_positive_notes="Health, login, or public catalog routes intentionally omit security."))
            for param in op.get("parameters") or []:
                if isinstance(param, dict):
                    pname = str(param.get("name") or "")
                    if param.get("in") == "query" and SENSITIVE_NAME_RE.search(pname):
                        findings.append(Finding("API-SENSITIVE-QUERY-PARAM", f"Sensitive parameter '{pname}' passed in URL query: {ep}", "medium", "verified", ep, "Secrets/tokens in URL query strings leak via logs and Referer headers.", "Move credentials/tokens to Authorization headers or request bodies.", "CWE-598", "high", TOOL_NAME))

    schemas = ((spec.get("components") or {}).get("schemas") if is_v3 else spec.get("definitions")) or {}
    for sname, sdef in schemas.items():
        if not isinstance(sdef, dict):
            continue
        for prop in (sdef.get("properties") or {}).keys():
            if SENSITIVE_NAME_RE.search(str(prop)):
                findings.append(Finding("API-SENSITIVE-SCHEMA-PROP", f"Schema '{sname}' defines sensitive property '{prop}'", "low", "potential", f"schema:{sname}.{prop}", "Sensitive field name present in schema definition; verify it is never returned in responses or blindly writable.", "Separate read/write DTOs and strip secrets from response serializers.", "CWE-200", "low", TOOL_NAME, false_positive_notes="Expected on write-only login/register DTOs if marked writeOnly."))

    return findings, {"format": "openapi" if is_v3 else "swagger", "spec_version": version, "operations": ops, "unauth_operations": unauth_ops, "deprecated_operations": deprecated_ops}


def _walk_postman_items(items: list[Any], out: list[dict[str, Any]]) -> None:
    for it in items:
        if not isinstance(it, dict):
            continue
        if isinstance(it.get("item"), list):
            _walk_postman_items(it["item"], out)
        elif isinstance(it.get("request"), dict):
            out.append(it)


def _analyze_postman(col: dict[str, Any], target: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    reqs: list[dict[str, Any]] = []
    _walk_postman_items(col.get("item") or [], reqs)
    hardcoded_auth = 0
    for it in reqs:
        req = it.get("request") or {}
        name = str(it.get("name") or "request")
        method = str(req.get("method") or "GET").upper()
        auth = req.get("auth") or {}
        if isinstance(auth, dict) and auth.get("type") in {"bearer", "apikey", "basic"}:
            for entry in auth.get(auth["type"]) or []:
                if isinstance(entry, dict):
                    val = str(entry.get("value") or "")
                    if val and not (val.startswith("{{") and val.endswith("}}")):
                        hardcoded_auth += 1
                        findings.append(Finding("POSTMAN-HARDCODED-AUTH", f"Postman request '{name}' embeds non-variable auth value", "high", "verified", f"{method} {name}", "Embedded auth secret detected in collection JSON (value redacted).", "Replace literals with Postman environment variables `{{token}}` and rotate exposed values.", "CWE-798", "high", TOOL_NAME, evidence={"auth_type": auth["type"], "value_redacted": True}))
        url_obj = req.get("url")
        raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj or "")
        if raw_url.lower().startswith("http://") and "localhost" not in raw_url.lower() and "127.0.0.1" not in raw_url:
            findings.append(Finding("POSTMAN-INSECURE-URL", f"Postman request '{name}' uses cleartext HTTP", "medium", "verified", f"{method} {name}", "Non-local HTTP URL in API collection.", "Switch request URLs to HTTPS.", "CWE-319", "high", TOOL_NAME))
    return findings, {"format": "postman-v2.1", "requests": len(reqs), "hardcoded_auth_count": hardcoded_auth}


def _analyze_graphql_sdl(text: str, target: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    types_seen = 0
    mutations_seen = 0
    unannotated_mutations = 0
    for m in GQL_TYPE_RE.finditer(text):
        tname, body = m.group(1), m.group(2)
        types_seen += 1
        matches = list(GQL_FIELD_RE.finditer(body))
        for idx, fm in enumerate(matches):
            fname, ftype = fm.group(1), fm.group(2).strip()
            chunk_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
            field_chunk = body[fm.start() : chunk_end]
            if tname == "Mutation":
                mutations_seen += 1
                if not GQL_AUTH_DIR_RE.search(field_chunk):
                    unannotated_mutations += 1
                    findings.append(Finding("GQL-MUTATION-NO-AUTH-DIRECTIVE", f"Mutation '{fname}' lacks auth directive in SDL", "low", "potential", f"Mutation.{fname}", "No explicit `@auth`/`@requiresRole`-style directive found on mutation field.", "Verify resolver-level authorization and consider explicit schema directives.", "CWE-862", "low", TOOL_NAME, false_positive_notes="Auth may be enforced in resolver middleware rather than SDL directives."))
            if SENSITIVE_NAME_RE.search(fname):
                findings.append(Finding("GQL-SENSITIVE-FIELD", f"GraphQL type '{tname}' exposes sensitive-named field '{fname}: {ftype}'", "medium", "potential", f"{tname}.{fname}", "Verify field-level authorization and ensure secret fields are not readable.", "Restrict or omit sensitive fields from GraphQL output types.", "CWE-200", "medium", TOOL_NAME))
    return findings, {"format": "graphql-sdl", "types": types_seen, "mutations": mutations_seen, "unannotated_mutations": unannotated_mutations}


def analyze_schema_file(path: Path) -> SecurityReport:
    started = utc_now_iso()
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".graphql", ".gql"}:
        findings, meta = _analyze_graphql_sdl(raw, str(path))
    else:
        data = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
        if not isinstance(data, dict):
            raise ValueError("API schema must parse to a mapping object.")
        if "openapi" in data or "swagger" in data:
            findings, meta = _analyze_openapi(data, str(path))
        elif isinstance(data.get("info"), dict) and "postman" in str(data["info"].get("schema") or "").lower():
            findings, meta = _analyze_postman(data, str(path))
        elif "item" in data and isinstance(data["item"], list):
            findings, meta = _analyze_postman(data, str(path))
        else:
            raise ValueError("Unrecognized API schema format (expected OpenAPI, Swagger, Postman v2.1, or GraphQL SDL).")
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-api-schema-analysis",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata=meta,
        limitations=["Static schema review only; does not verify runtime gateway or resolver enforcement."],
    )
