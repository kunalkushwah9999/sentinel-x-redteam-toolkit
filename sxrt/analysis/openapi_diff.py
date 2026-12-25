"""Offline multi-version OpenAPI 3.x / Swagger 2.0 drift & auth-regression detector.

Compares an older baseline specification against a newer specification to highlight
new/removed endpoints, authentication regressions (previously secured operations becoming
unauthenticated), newly added sensitive query parameters, and server URL downgrades.
Zero network requests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "openapi_diff"
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
SENSITIVE_PARAM_RE = re.compile(r"(password|passwd|secret|token|api[_-]?key|ssn|cvv|credit.?card)", re.I)


def _load_spec(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError(f"{path.name}: expected OpenAPI 3.x or Swagger 2.0 mapping object.")
    return data


def _extract_servers(spec: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    if "openapi" in spec:
        for s in spec.get("servers") or []:
            if isinstance(s, dict) and s.get("url"):
                out.add(str(s["url"]))
    else:
        host = str(spec.get("host") or "")
        for sc in spec.get("schemes") or []:
            out.add(f"{sc}://{host}")
    return out


def _extract_ops(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    global_sec = spec.get("security")
    ops: dict[str, dict[str, Any]] = {}
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_sec = op.get("security")
            eff_sec = global_sec if op_sec is None else op_sec
            query_params = {
                str(p.get("name"))
                for p in (op.get("parameters") or [])
                if isinstance(p, dict) and p.get("in") == "query" and p.get("name")
            }
            all_params = {
                (str(p.get("in") or ""), str(p.get("name") or ""))
                for p in (op.get("parameters") or [])
                if isinstance(p, dict) and p.get("name")
            }
            ops[f"{ml.upper()} {path}"] = {
                "method": ml,
                "secured": bool(eff_sec),
                "deprecated": bool(op.get("deprecated")),
                "query_params": query_params,
                "params": all_params,
            }
    return ops


def diff_openapi_specs(old_path: Path, new_path: Path) -> SecurityReport:
    started = utc_now_iso()
    old_spec = _load_spec(old_path)
    new_spec = _load_spec(new_path)
    old_ops = _extract_ops(old_spec)
    new_ops = _extract_ops(new_spec)
    target = f"{old_path.name} -> {new_path.name}"
    findings: list[Finding] = []

    added_ops = sorted(set(new_ops) - set(old_ops))
    removed_ops = sorted(set(old_ops) - set(new_ops))
    common_ops = sorted(set(old_ops) & set(new_ops))

    for ep in added_ops:
        info = new_ops[ep]
        sev = "medium" if (not info["secured"] and info["method"] in {"post", "put", "patch", "delete"}) else "info"
        desc = "New endpoint introduced in updated specification."
        if not info["secured"]:
            desc += " No `security` requirement declared."
        findings.append(
            Finding(
                "OADIFF-NEW-OPERATION",
                f"New API operation added: {ep}",
                sev,
                "potential" if not info["secured"] else "informational",
                ep,
                desc,
                "Verify authentication, object-level authorization, input validation, and rate limits before exposure.",
                "CWE-306" if not info["secured"] else None,
                "medium",
                TOOL_NAME,
                false_positive_notes="Intentionally public endpoints may omit `security`.",
            )
        )

    for ep in common_ops:
        o_info, n_info = old_ops[ep], new_ops[ep]
        if o_info["secured"] and not n_info["secured"]:
            findings.append(
                Finding(
                    "OADIFF-AUTH-REGRESSION",
                    f"Auth requirement removed on existing operation: {ep}",
                    "high",
                    "potential",
                    ep,
                    "Operation required `security` in the baseline spec but declares none in the newer spec.",
                    "Confirm runtime auth middleware still enforces access control and restore spec `security`.",
                    "CWE-306",
                    "high",
                    TOOL_NAME,
                )
            )
        new_sensitive_q = sorted(p for p in (n_info["query_params"] - o_info["query_params"]) if SENSITIVE_PARAM_RE.search(p))
        for qp in new_sensitive_q:
            findings.append(
                Finding(
                    "OADIFF-NEW-SENSITIVE-QUERY",
                    f"New sensitive query parameter '{qp}' added to {ep}",
                    "medium",
                    "verified",
                    ep,
                    "Sensitive parameters in URL query strings risk disclosure via logs and Referer headers.",
                    "Transmit credentials/tokens in Authorization headers or request bodies instead.",
                    "CWE-598",
                    "high",
                    TOOL_NAME,
                )
            )
        if not o_info["deprecated"] and n_info["deprecated"]:
            findings.append(
                Finding(
                    "OADIFF-NEWLY-DEPRECATED",
                    f"Operation marked deprecated: {ep}",
                    "info",
                    "informational",
                    ep,
                    "Newly deprecated operation may become a shadow/zombie API if left running.",
                    "Schedule decommissioning and monitor usage until removal.",
                    "CWE-1059",
                    "high",
                    TOOL_NAME,
                )
            )

    new_servers = _extract_servers(new_spec) - _extract_servers(old_spec)
    for srv in sorted(new_servers):
        if srv.lower().startswith("http://") and not re.search(r"http://(localhost|127\.0\.0\.1)\b", srv.lower()):
            findings.append(
                Finding(
                    "OADIFF-INSECURE-SERVER-ADDED",
                    f"New non-TLS server URL added: {srv}",
                    "medium",
                    "verified",
                    target,
                    "Updated spec adds a cleartext HTTP server outside localhost.",
                    "Use HTTPS endpoints only.",
                    "CWE-319",
                    "high",
                    TOOL_NAME,
                )
            )

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-openapi-diff",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "old_operations": len(old_ops),
            "new_operations": len(new_ops),
            "added_operations": added_ops,
            "removed_operations": removed_ops,
        },
        limitations=["Compares declared specifications offline; does not verify live gateway or controller behavior."],
    )
