"""Offline GraphQL SDL depth/cycle/pagination & server-configuration security analyzer.

Inspects local `.graphql`/`.gql` schema files and/or GraphQL server configuration JSON files.
Detects cyclic object-type references (unbounded nesting risk), unpaginated list queries,
mutations without auth directives, sensitive fields, and unsafe runtime flags
(introspection/debug/batching/missing depth or complexity limits). Zero network requests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "graphql_security_audit"
SCALARS = {"ID", "String", "Int", "Float", "Boolean"}
PAGINATION_ARG_RE = re.compile(r"\b(first|last|limit|offset|page|after|before|take|skip)\b", re.I)
AUTH_DIR_RE = re.compile(r"@(auth|requiresRole|authenticated|authorize|hasRole|scope)\b", re.I)
SENSITIVE_FIELD_RE = re.compile(r"(password|passwd|hash|salt|secret|token|api[_-]?key|private[_-]?key|ssn|cvv)", re.I)
TYPE_BLOCK_RE = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:implements[^{]*)?\{([^}]*)\}", re.S)
FIELD_DEF_RE = re.compile(
    r"(?:^|[\s{,])([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))?\s*:\s*([\[A-Za-z0-9_!\]][A-Za-z0-9_!\[\]]*)"
)


def _base_type(raw_type: str) -> str:
    return raw_type.replace("[", "").replace("]", "").replace("!", "").strip()


def _find_cycles(edges: dict[str, set[str]]) -> list[list[str]]:
    cycles: list[list[str]] = []
    seen_norm: set[tuple[str, ...]] = set()
    state: dict[str, int] = {}
    stack: list[str] = []

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(edges.get(node, set())):
            if nxt not in edges:
                continue
            st = state.get(nxt, 0)
            if st == 0:
                dfs(nxt)
            elif st == 1:
                idx = stack.index(nxt)
                cyc = stack[idx:] + [nxt]
                core = tuple(cyc[:-1])
                rot = min(core[i:] + core[:i] for i in range(len(core))) if core else core
                if rot not in seen_norm:
                    seen_norm.add(rot)
                    cycles.append(cyc)
        stack.pop()
        state[node] = 2

    for t in sorted(edges):
        if state.get(t, 0) == 0:
            dfs(t)
    return cycles


def _audit_sdl(text: str, target: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    edges: dict[str, set[str]] = {}
    types_count = 0
    unpaginated_lists = 0

    for m in TYPE_BLOCK_RE.finditer(text):
        tname, body = m.group(1), m.group(2)
        types_count += 1
        edges.setdefault(tname, set())
        matches = list(FIELD_DEF_RE.finditer(body))
        for idx, fm in enumerate(matches):
            fname = fm.group(1)
            fargs = fm.group(2) or ""
            ftype = fm.group(3).strip()
            end_pos = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
            chunk = body[fm.start() : end_pos]
            btype = _base_type(ftype)
            if btype not in SCALARS:
                edges[tname].add(btype)

            if tname == "Query" and "[" in ftype and not PAGINATION_ARG_RE.search(fargs):
                unpaginated_lists += 1
                findings.append(
                    Finding(
                        "GQL-UNPAGINATED-LIST",
                        f"Query field '{fname}' returns list '{ftype}' without pagination args",
                        "medium",
                        "potential",
                        f"Query.{fname}",
                        "Unbounded list queries increase excessive data exposure and resource exhaustion risk.",
                        "Add cursor or bounded limit pagination (`first`/`after` or capped `limit`) with server-side maximums.",
                        "CWE-770",
                        "medium",
                        TOOL_NAME,
                        vuln_class="GraphQL Resource Limits",
                        false_positive_notes="Small fixed enum/lookup lists may intentionally omit pagination.",
                    )
                )

            if tname == "Mutation" and not AUTH_DIR_RE.search(chunk):
                findings.append(
                    Finding(
                        "GQL-MUTATION-NO-AUTH-DIRECTIVE",
                        f"Mutation '{fname}' lacks explicit SDL auth directive",
                        "low",
                        "potential",
                        f"Mutation.{fname}",
                        "No `@auth`/`@requiresRole`-style directive found on mutation definition.",
                        "Verify resolver-level authentication and authorization enforcement.",
                        "CWE-862",
                        "low",
                        TOOL_NAME,
                        vuln_class="GraphQL Authorization",
                        false_positive_notes="Auth may be enforced inside middleware/resolvers rather than SDL.",
                    )
                )

            if SENSITIVE_FIELD_RE.search(fname):
                findings.append(
                    Finding(
                        "GQL-SENSITIVE-FIELD",
                        f"Type '{tname}' declares sensitive-named field '{fname}: {ftype}'",
                        "medium",
                        "potential",
                        f"{tname}.{fname}",
                        "Sensitive field exposed in GraphQL schema definition.",
                        "Remove secret/hash fields from output types and enforce field-level authorization.",
                        "CWE-200",
                        "medium",
                        TOOL_NAME,
                        vuln_class="Excessive Data Exposure",
                    )
                )

    cycles = _find_cycles(edges)
    for cyc in cycles:
        chain = " -> ".join(cyc)
        findings.append(
            Finding(
                "GQL-CYCLIC-TYPE-PATH",
                f"Cyclic object-type reference detected: {chain}",
                "medium",
                "verified",
                target,
                "Recursive schema paths enable deeply nested queries unless depth and cost limits are enforced.",
                "Enforce strict query depth limits, query-complexity budgeting, and persisted queries.",
                "CWE-400",
                "high",
                TOOL_NAME,
                vuln_class="GraphQL Depth / Complexity",
                evidence={"cycle": cyc},
                false_positive_notes="Cycles are common in relational graphs and safe only when strict depth/cost limits are active.",
            )
        )

    return findings, {
        "types_analyzed": types_count,
        "cycles_found": len(cycles),
        "unpaginated_list_queries": unpaginated_lists,
    }


def _audit_config(cfg: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    if cfg.get("introspection_enabled") is True and str(cfg.get("environment") or "prod").lower() in {"prod", "production"}:
        findings.append(Finding("GQL-CFG-INTROSPECTION-PROD", "GraphQL introspection enabled in production config", "low", "verified", target, "Public introspection reveals schema structure unnecessarily in production.", "Disable introspection in production or restrict to authenticated internal roles.", "CWE-200", "high", TOOL_NAME, vuln_class="GraphQL Configuration"))
    if cfg.get("debug") is True or cfg.get("include_stacktrace") is True:
        findings.append(Finding("GQL-CFG-DEBUG-STACKTRACE", "GraphQL debug/stacktrace responses enabled", "medium", "verified", target, "Stack traces leak internal paths, libraries, and resolver structure.", "Disable debug mode and return sanitized error codes.", "CWE-209", "high", TOOL_NAME, vuln_class="Error Handling"))
    if cfg.get("max_depth") is None or (isinstance(cfg.get("max_depth"), (int, float)) and cfg["max_depth"] > 10):
        findings.append(Finding("GQL-CFG-DEPTH-LIMIT", f"Missing or permissive max_depth ({cfg.get('max_depth')!r})", "medium", "verified", target, "Unbounded or overly deep query nesting increases server cost.", "Configure strict `max_depth` (typically 5–10) and test legitimate client queries.", "CWE-400", "high", TOOL_NAME, vuln_class="GraphQL Depth / Complexity"))
    if cfg.get("max_complexity") is None:
        findings.append(Finding("GQL-CFG-NO-COMPLEXITY-LIMIT", "GraphQL config omits max_complexity/cost budget", "medium", "verified", target, "Without query-cost limits, wide queries can overload resolvers.", "Enable static query-complexity analysis with explicit cost budgets.", "CWE-400", "high", TOOL_NAME, vuln_class="GraphQL Depth / Complexity"))
    if cfg.get("batching_enabled") is True and cfg.get("max_batch_size") is None:
        findings.append(Finding("GQL-CFG-UNBOUNDED-BATCH", "Query batching enabled without max_batch_size", "medium", "verified", target, "Unbounded batched arrays can bypass naive per-HTTP-request rate limits.", "Disable batching or enforce a tight `max_batch_size` and operation-count rate limits.", "CWE-770", "high", TOOL_NAME, vuln_class="GraphQL Rate Limiting"))
    if cfg.get("max_aliases") is None or (isinstance(cfg.get("max_aliases"), (int, float)) and cfg["max_aliases"] > 15):
        findings.append(Finding("GQL-CFG-ALIAS-LIMIT", f"Missing or high max_aliases ({cfg.get('max_aliases')!r})", "low", "verified", target, "Excessive field aliases multiply resolver executions per request.", "Enforce a strict `max_aliases` limit and cost-based throttling.", "CWE-770", "medium", TOOL_NAME, vuln_class="GraphQL Rate Limiting"))
    return findings


def audit_graphql_path(path: Path) -> SecurityReport:
    started = utc_now_iso()
    raw = path.read_text(encoding="utf-8")
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("GraphQL config JSON must be an object.")
        findings.extend(_audit_config(data, str(path)))
        if isinstance(data.get("sdl"), str):
            sfindings, smeta = _audit_sdl(data["sdl"], str(path))
            findings.extend(sfindings)
            meta.update(smeta)
        meta["config_reviewed"] = True
    else:
        sfindings, smeta = _audit_sdl(raw, str(path))
        findings.extend(sfindings)
        meta.update(smeta)
        meta["config_reviewed"] = False

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-graphql-security-audit",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata=meta,
        limitations=["Offline SDL and configuration analysis only; zero live GraphQL queries or introspection requests."],
    )
