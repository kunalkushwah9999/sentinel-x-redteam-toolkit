"""Offline URL, HAR, JS, HTML, and OpenAPI endpoint/parameter inventory builder.

Normalizes dynamic path segments (`{int}`, `{uuid}`, `{hex24}`), deduplicates endpoints,
records parameter names only (query values stripped), and flags third-party external hosts
without contacting them.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

import yaml

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "endpoint_js_inventory"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX24_RE = re.compile(r"^[0-9a-f]{24}$", re.I)
JS_ROUTE_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|open)\(\s*['"`]((?:/|https?://)[^'"`\s]+)['"`]""", re.I)
JS_PATH_LITERAL_RE = re.compile(r"""['"`](/(?:api|v\d+|graphql|auth|admin|oauth|rest)[/A-Za-z0-9_.:{}-]*)['"`]""", re.I)
HTML_ATTR_RE = re.compile(r"""(?:href|src|action)\s*=\s*['"]([^'"\s]+)['"]""", re.I)
URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[^\s'\"`<>);,]*)?", re.I)


def normalize_path(path: str) -> str:
    segs = []
    for seg in path.split("/"):
        if not seg:
            continue
        if seg.isdigit():
            segs.append("{int}")
        elif UUID_RE.match(seg):
            segs.append("{uuid}")
        elif HEX24_RE.match(seg):
            segs.append("{hex24}")
        else:
            segs.append(seg)
    return "/" + "/".join(segs)


def _record(
    store: dict[str, dict[str, Any]],
    url_or_path: str,
    method: str,
    source: str,
    hosts: Counter[str],
    params: Counter[str],
) -> None:
    raw = url_or_path.strip()
    if not raw or raw.startswith(("#", "javascript:", "mailto:", "data:")):
        return
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    if host:
        hosts[host] += 1
    pnorm = normalize_path(parsed.path or "/")
    pkeys = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    for pk in pkeys:
        params[pk] += 1
    key = f"{method.upper()} {host}{pnorm}"
    entry = store.setdefault(key, {"method": method.upper(), "host": host or "(relative)", "path": pnorm, "params": [], "sources": [], "count": 0})
    entry["count"] += 1
    for pk in pkeys:
        if pk not in entry["params"]:
            entry["params"].append(pk)
    if source not in entry["sources"]:
        entry["sources"].append(source)


def _ingest_file(path: Path, store: dict[str, dict[str, Any]], hosts: Counter[str], params: Counter[str]) -> None:
    suf = path.suffix.lower()
    name = path.name
    if suf == ".har" or (suf == ".json" and "log" in path.read_text(encoding="utf-8", errors="ignore")[:200]):
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = (data.get("log") or {}).get("entries")
        if isinstance(entries, list):
            for e in entries:
                req = (e or {}).get("request") or {}
                _record(store, str(req.get("url") or ""), str(req.get("method") or "GET"), f"har:{name}", hosts, params)
            return
    if suf in {".json", ".yaml", ".yml"}:
        txt = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(txt) if suf == ".json" else yaml.safe_load(txt)
        if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
            for p, item in (data.get("paths") or {}).items():
                if isinstance(item, dict):
                    for m in item.keys():
                        if m.lower() in {"get", "post", "put", "patch", "delete", "options", "head"}:
                            _record(store, str(p), m, f"openapi:{name}", hosts, params)
            return
    text = path.read_text(encoding="utf-8", errors="ignore")
    if suf in {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"}:
        for m in JS_ROUTE_RE.finditer(text):
            _record(store, m.group(1), "GET", f"js-call:{name}", hosts, params)
        for m in JS_PATH_LITERAL_RE.finditer(text):
            _record(store, m.group(1), "GET", f"js-literal:{name}", hosts, params)
        for m in URL_RE.finditer(text):
            _record(store, m.group(0), "GET", f"js-url:{name}", hosts, params)
    elif suf in {".html", ".htm"}:
        for m in HTML_ATTR_RE.finditer(text):
            _record(store, m.group(1), "GET", f"html:{name}", hosts, params)
        for m in JS_PATH_LITERAL_RE.finditer(text):
            _record(store, m.group(1), "GET", f"html-js:{name}", hosts, params)
    else:
        for line in text.splitlines():
            for m in URL_RE.finditer(line):
                _record(store, m.group(0), "GET", f"text:{name}", hosts, params)


def build_inventory(target_path: Path, approved_hosts: list[str] | None = None) -> SecurityReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else sorted(p for p in target_path.rglob("*") if p.is_file() and p.suffix.lower() in {".har", ".json", ".yaml", ".yml", ".js", ".mjs", ".ts", ".html", ".htm", ".txt", ".log"})
    store: dict[str, dict[str, Any]] = {}
    hosts: Counter[str] = Counter()
    params: Counter[str] = Counter()
    errors: list[str] = []

    for fp in files:
        try:
            _ingest_file(fp, store, hosts, params)
        except Exception as exc:
            errors.append(f"{fp.name}: {exc}")

    findings: list[Finding] = []
    allow = {h.lower().strip() for h in (approved_hosts or []) if h.strip()}
    if allow:
        for host in sorted(hosts.keys()):
            if host not in allow and not any(host.endswith("." + a) for a in allow):
                findings.append(Finding("INV-OUT-OF-SCOPE-HOST", f"Discovered unapproved external host: {host}", "info", "informational", host, "Host appeared in supplied artifacts but is not listed in `--allow-host`.", "Do NOT test automatically; confirm program scope before inclusion.", None, "high", TOOL_NAME))

    endpoints = sorted(store.values(), key=lambda e: (e["host"], e["path"], e["method"]))
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-endpoint-inventory",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files),
            "unique_endpoints": len(endpoints),
            "hosts": dict(hosts.most_common(30)),
            "top_params": dict(params.most_common(30)),
            "query_values_stripped": True,
            "endpoints": endpoints[:200],
        },
        limitations=["Static artifact parsing only; query parameter values are discarded and dynamic runtime routes may be missed."],
        errors=errors,
    )
