"""Offline ProjectDiscovery Nuclei YAML template validator & metadata analyzer.

Validates official Nuclei template syntax (`id`, `info.name`, `info.author`, `info.severity`,
`info.description`, `info.tags`, `info.classification`, protocol blocks, `matchers`) safely
via `yaml.safe_load` — **NEVER executes templates or sends network requests**.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "nuclei_template_auditor"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VALID_SEVS = {"info", "low", "medium", "high", "critical"}
PROTO_KEYS = ("http", "requests", "dns", "tcp", "network", "ssl", "websocket", "headless", "file", "whois", "code")
VALID_MATCHER_TYPES = {"status", "word", "regex", "size", "binary", "dsl"}
CWE_RE = re.compile(r"^CWE-\d+$", re.I)


def validate_template_dict(data: dict[str, Any], rel: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    tid = str(data.get("id") or "")
    if not tid:
        findings.append(Finding("NUCLEI-MISSING-ID", "Template missing top-level 'id'", "high", "verified", rel, "Every Nuclei template requires a unique kebab-case `id`.", "Add top-level `id:` field.", None, "high", TOOL_NAME))
    elif not ID_RE.match(tid):
        findings.append(Finding("NUCLEI-INVALID-ID", f"Template id '{tid}' violates lowercase kebab-case convention", "low", "verified", rel, "Nuclei IDs should be lowercase alphanumeric with hyphens/underscores (no spaces).", "Rename `id` to kebab-case.", None, "high", TOOL_NAME))

    info = data.get("info")
    sev = "unknown"
    tags: list[str] = []
    cwe_ids: list[str] = []
    if not isinstance(info, dict):
        findings.append(Finding("NUCLEI-MISSING-INFO", "Template missing 'info' metadata block", "high", "verified", rel, "Missing `info` block breaks categorization and reporting.", "Add `info:` with name, author, severity, description, tags.", None, "high", TOOL_NAME))
    else:
        for req_k in ("name", "author", "severity"):
            if not info.get(req_k):
                findings.append(Finding("NUCLEI-MISSING-INFO-FIELD", f"Template info missing '{req_k}'", "medium", "verified", rel, f"Official template guidelines require `info.{req_k}`.", f"Populate `info.{req_k}`.", None, "high", TOOL_NAME))
        sev = str(info.get("severity") or "").lower()
        if sev and sev not in VALID_SEVS:
            findings.append(Finding("NUCLEI-INVALID-SEVERITY", f"Invalid severity '{sev}'", "medium", "verified", rel, f"Expected one of {sorted(VALID_SEVS)}.", "Use lowercase standard severity.", None, "high", TOOL_NAME))
        raw_tags = info.get("tags")
        if isinstance(raw_tags, str):
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        elif isinstance(raw_tags, list):
            tags = [str(t).strip() for t in raw_tags if str(t).strip()]
        if not info.get("description"):
            findings.append(Finding("NUCLEI-MISSING-DESCRIPTION", "Template info omits 'description'", "low", "verified", rel, "Descriptions reduce triage ambiguity.", "Add concise `info.description`.", None, "high", TOOL_NAME))
        cls_obj = info.get("classification") or {}
        if isinstance(cls_obj, dict) and cls_obj.get("cwe-id"):
            raw_cwe = cls_obj["cwe-id"]
            cwe_list = raw_cwe if isinstance(raw_cwe, list) else str(raw_cwe).split(",")
            for c in cwe_list:
                cs = str(c).strip().upper()
                if cs:
                    cwe_ids.append(cs)
                    if not CWE_RE.match(cs):
                        findings.append(Finding("NUCLEI-INVALID-CWE-ID", f"Malformed CWE ID '{cs}' in classification", "low", "verified", rel, "Expected format `CWE-<number>`.", "Fix `classification.cwe-id` formatting.", None, "high", TOOL_NAME))

    active_protos = [k for k in PROTO_KEYS if k in data]
    if not active_protos:
        findings.append(Finding("NUCLEI-NO-PROTOCOL-BLOCK", "Template defines no protocol block (http/dns/ssl/file/...)", "high", "verified", rel, "Template has no evaluation block.", "Add a valid protocol definition block.", None, "high", TOOL_NAME))
    if "code" in active_protos or "headless" in active_protos:
        findings.append(Finding("NUCLEI-HIGH-RISK-PROTOCOL", f"Template uses high-risk protocol block(s): {[p for p in active_protos if p in {'code', 'headless'}]}", "medium", "verified", rel, "Templates using `code` or `headless` execute local commands or browser scripts; audit carefully before use.", "Require manual security review and sandboxing before running such templates.", "CWE-94", "high", TOOL_NAME))

    matcher_types: list[str] = []
    for pk in active_protos:
        blocks = data.get(pk) or []
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict):
                continue
            matchers = b.get("matchers") or []
            if not matchers:
                findings.append(Finding("NUCLEI-MISSING-MATCHERS", f"Protocol block '{pk}' has no matchers", "medium", "verified", rel, "Requests without matchers produce noisy or ambiguous output.", "Add explicit `matchers:` (prefer `and` condition combining status + body indicator).", None, "high", TOOL_NAME))
            mtypes_here = []
            for m in matchers:
                if isinstance(m, dict):
                    mt = str(m.get("type") or "").lower()
                    mtypes_here.append(mt)
                    matcher_types.append(mt)
                    if mt and mt not in VALID_MATCHER_TYPES:
                        findings.append(Finding("NUCLEI-UNKNOWN-MATCHER-TYPE", f"Unknown matcher type '{mt}'", "medium", "verified", rel, f"Expected one of {sorted(VALID_MATCHER_TYPES)}.", "Fix matcher `type`.", None, "high", TOOL_NAME))
            if mtypes_here and set(mtypes_here) == {"status"}:
                findings.append(Finding("NUCLEI-STATUS-ONLY-MATCHER", f"Protocol block '{pk}' relies solely on HTTP status matcher (high FP risk!)", "medium", "verified", rel, "Status-200-only matchers false-positive heavily on SPA fallbacks and custom error pages.", "Pair `status` matchers with `word`, `regex`, or `dsl` body/header indicators.", None, "high", TOOL_NAME))

    meta = {"id": tid, "severity": sev, "protocols": active_protos, "tags": tags, "cwe_ids": cwe_ids, "matcher_types": sorted(set(matcher_types))}
    return findings, meta


def audit_templates_path(target_path: Path) -> SecurityReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else sorted(list(target_path.rglob("*.yaml")) + list(target_path.rglob("*.yml")))
    findings: list[Finding] = []
    errors: list[str] = []
    sev_counts: Counter[str] = Counter()
    proto_counts: Counter[str] = Counter()
    tag_counts: Counter[str] = Counter()
    templates: list[dict[str, Any]] = []

    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            data = yaml.safe_load(fp.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Template YAML must be a mapping object.")
            fs, meta = validate_template_dict(data, rel)
            findings.extend(fs)
            templates.append(meta)
            sev_counts[meta["severity"]] += 1
            for p in meta["protocols"]:
                proto_counts[p] += 1
            for t in meta["tags"]:
                tag_counts[t] += 1
        except Exception as exc:
            errors.append(f"{fp.name}: {exc}")

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-nuclei-template-audit",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "templates_scanned": len(files),
            "templates_parsed": len(templates),
            "severity_distribution": dict(sev_counts),
            "protocol_distribution": dict(proto_counts),
            "top_tags": dict(tag_counts.most_common(20)),
            "templates": templates[:100],
        },
        limitations=["Offline YAML syntax/hygiene validator only; never runs Nuclei or sends network requests."],
        errors=errors,
    )
