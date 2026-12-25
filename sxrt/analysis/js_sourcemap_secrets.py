"""Offline JavaScript bundle, sourcemap (.map) & frontend security hygiene analyzer.

Detects exposed sourceMappingURL references, embedded `sourcesContent` in `.map` files,
risky DOM sinks, unguarded `postMessage` patterns, browser storage of token-named keys,
and redacted secret fingerprints. Zero network requests; never emits raw secret values.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, sha256_prefix, utc_now_iso

TOOL_NAME = "js_sourcemap_secrets"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"}

SOURCEMAP_REF_RE = re.compile(r"//#\s*sourceMappingURL=([^\s]+)", re.I)
DOM_SINK_RE = re.compile(r"\b(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|eval\s*\(|new\s+Function\s*\()")
POSTMSG_WILDCARD_RE = re.compile(r"\.postMessage\([^,\n]+,\s*['\"]\*['\"]\s*\)")
MSG_LISTENER_RE = re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")
ORIGIN_CHECK_RE = re.compile(r"\.origin\s*(?:===|!==|==|!=)")
TOKEN_STORAGE_RE = re.compile(r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"]([^'\"]*(?:token|jwt|auth|secret|session)[^'\"]*)['\"]", re.I)
SECRET_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("CLIENT_SECRET_LITERAL", re.compile(r"""(?i)\b(client[_-]?secret|api[_-]?secret|private[_-]?key)\s*[:=]\s*['"]([^'"]{12,})['"]""")),
)
PLACEHOLDER_RE = re.compile(r"(example|placeholder|changeme|dummy|your[_-]|xxx)", re.I)


def _scan_js_file(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text = fp.read_text(encoding="utf-8", errors="ignore")
    for m in SOURCEMAP_REF_RE.finditer(text):
        ref = m.group(1)
        if not ref.startswith("data:"):
            findings.append(Finding("JS-SOURCEMAP-REF", f"JavaScript references external sourcemap: {ref}", "low", "potential", rel, "Production sourcemaps can expose original source code and internal route logic.", "Strip `sourceMappingURL` comments from public builds and restrict `.map` files.", "CWE-540", "medium", TOOL_NAME, false_positive_notes="Public open-source libraries often include sourcemap comments harmlessly."))

    for lineno, line in enumerate(text.splitlines(), 1):
        loc = f"{rel}:{lineno}"
        dm = DOM_SINK_RE.search(line)
        if dm:
            findings.append(Finding("JS-DOM-SINK", f"Potentially risky DOM/code sink `{dm.group(1).strip()}`", "medium", "potential", loc, "Unsafe sinks can introduce DOM XSS or code injection if fed untrusted data.", "Use safe DOM APIs (`textContent`), strict sanitization (DOMPurify), or avoid dynamic code execution.", "CWE-79", "low", TOOL_NAME, false_positive_notes="Static match only; safe if input is strictly constant or sanitized."))
        if POSTMSG_WILDCARD_RE.search(line):
            findings.append(Finding("JS-POSTMESSAGE-WILDCARD", "postMessage() uses wildcard targetOrigin '*'", "medium", "verified", loc, "Sending messages with `'*'` permits any framed origin to receive data.", "Specify an exact trusted target origin.", "CWE-345", "high", TOOL_NAME))
        ts = TOKEN_STORAGE_RE.search(line)
        if ts:
            findings.append(Finding("JS-TOKEN-WEB-STORAGE", f"Auth/token-named key '{ts.group(1)}' written to Web Storage", "low", "potential", loc, "Tokens in localStorage/sessionStorage are accessible to any script running on the origin.", "Prefer `HttpOnly; Secure; SameSite` cookies for session credentials where practical.", "CWE-922", "medium", TOOL_NAME))
        for label, pat in SECRET_RES:
            sm = pat.search(line)
            if not sm:
                continue
            val = sm.group(2) if sm.lastindex and sm.lastindex >= 2 else sm.group(0)
            if label == "CLIENT_SECRET_LITERAL" and PLACEHOLDER_RE.search(val):
                continue
            findings.append(Finding("JS-SECRET-FINGERPRINT", f"Potential secret literal in JS ({label})", "high", "potential", loc, "Matched secret pattern in frontend asset (value redacted & hashed).", "Never ship secrets in client-side JS; move server-side and rotate if valid.", "CWE-798", "medium", TOOL_NAME, evidence={"kind": label, "sha256_prefix": sha256_prefix(val, 10), "value_redacted": True}))

    if MSG_LISTENER_RE.search(text) and not ORIGIN_CHECK_RE.search(text):
        findings.append(Finding("JS-MESSAGE-NO-ORIGIN-CHECK", "message event listener without apparent event.origin validation", "medium", "potential", rel, "Handling cross-window messages without origin checks risks unauthorized state updates.", "Validate `event.origin` against an exact allowlist before processing `event.data`.", "CWE-345", "medium", TOOL_NAME))
    return findings


def _scan_sourcemap(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    data = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
    if isinstance(data, dict):
        sources = data.get("sources") or []
        has_content = bool(data.get("sourcesContent"))
        if has_content:
            findings.append(Finding("JS-MAP-SOURCES-CONTENT", f"Sourcemap embeds original sourcesContent ({len(sources)} source entries)", "medium", "verified", rel, "Published `.map` files with `sourcesContent` disclose full unminified source.", "Exclude `.map` files from production static hosting or upload only to private error tracking.", "CWE-540", "high", TOOL_NAME, evidence={"sources_count": len(sources), "content_omitted": True}))
    return findings


def audit_js_path(target_path: Path) -> SecurityReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    errors: list[str] = []
    files = (
        [target_path]
        if target_path.is_file()
        else sorted(
            p for p in target_path.rglob("*")
            if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts)
        )
    )
    scanned = 0
    for fp in files:
        rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
        try:
            if fp.suffix.lower() in JS_EXTS:
                findings.extend(_scan_js_file(fp, rel))
                scanned += 1
            elif fp.suffix.lower() == ".map":
                findings.extend(_scan_sourcemap(fp, rel))
                scanned += 1
        except Exception as exc:
            errors.append(f"{rel}: {exc}")
    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-js-sourcemap-audit",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": scanned, "secrets_redacted": True},
        limitations=["Offline static frontend scan only; manual data-flow review is required to confirm DOM sink reachability."],
        errors=errors,
    )
