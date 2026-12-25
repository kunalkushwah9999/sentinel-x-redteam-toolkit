"""Offline Python AST static security checks, redacted secret detection & dependency hygiene."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, sha256_prefix, utc_now_iso

TOOL_NAME = "source_deps_reviewer"
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("HARDCODED_SECRET", re.compile(r"""(?i)\b(secret[_-]?key|api[_-]?key|password|client[_-]?secret)\s*=\s*['"]([^'"]{10,})['"]""")),
)
PLACEHOLDER_RE = re.compile(r"(example|changeme|placeholder|dummy|your[_-]|xxx|test)", re.I)


def _scan_python_ast(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    tree = ast.parse(fp.read_text(encoding="utf-8", errors="ignore"), filename=rel)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = ""
            if isinstance(node.func, ast.Name):
                fn = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn = f"{getattr(node.func.value, 'id', '')}.{node.func.attr}".lstrip(".")
            loc = f"{rel}:{node.lineno}"
            if fn in {"eval", "exec"}:
                findings.append(Finding("SAST-DANGEROUS-EVAL", f"Dynamic code execution call `{fn}()`", "high", "potential", loc, "Evaluating untrusted strings can enable arbitrary code execution.", "Use safe parsers such as `ast.literal_eval` or explicit dispatch maps.", "CWE-94", "medium", TOOL_NAME))
            elif fn in {"pickle.loads", "pickle.load"}:
                findings.append(Finding("SAST-UNSAFE-PICKLE", f"Unsafe deserialization via `{fn}()`", "high", "potential", loc, "Unpickling untrusted data allows arbitrary code execution.", "Use JSON or validated schema serialization.", "CWE-502", "high", TOOL_NAME))
            elif fn == "yaml.load":
                has_safe = any(isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr for kw in node.keywords if kw.arg == "Loader")
                if not has_safe:
                    findings.append(Finding("SAST-UNSAFE-YAML", "Use of `yaml.load()` without SafeLoader", "high", "verified", loc, "Default/Full YAML loaders may instantiate unsafe objects.", "Switch to `yaml.safe_load()`.", "CWE-502", "high", TOOL_NAME))
            elif fn in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(Finding("SAST-SHELL-TRUE", f"`{fn}(..., shell=True)` invocation", "high", "potential", loc, "Passing shell=True risks command injection when arguments include untrusted input.", "Pass argument lists with `shell=False`.", "CWE-78", "medium", TOOL_NAME))
            elif fn in {"hashlib.md5", "hashlib.sha1"}:
                used_for_sec = not any(kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords)
                if used_for_sec:
                    findings.append(Finding("SAST-WEAK-HASH", f"Legacy hash `{fn}()` without usedforsecurity=False", "low", "potential", loc, "MD5/SHA-1 are unsuitable for password hashing or integrity security.", "Use SHA-256+ for digests and Argon2/bcrypt/scrypt for passwords.", "CWE-327", "low", TOOL_NAME))
    return findings


def _scan_secrets(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text = fp.read_text(encoding="utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pat in SECRET_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            val = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(0)
            if label == "HARDCODED_SECRET" and PLACEHOLDER_RE.search(val):
                continue
            findings.append(Finding("SECRET-POTENTIAL-EXPOSURE", f"Potential hardcoded secret ({label})", "high", "potential", f"{rel}:{lineno}", "Matched secret fingerprint (value redacted & hashed).", "Move secrets to environment variables / secret manager and rotate if real.", "CWE-798", "medium", TOOL_NAME, evidence={"kind": label, "sha256_prefix": sha256_prefix(val, 10), "value_redacted": True}))
    return findings


def _scan_requirements(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, raw in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        pkg, spec = m.group(1), m.group(2).strip()
        if "==" not in spec:
            findings.append(Finding("DEP-UNPINNED-PYTHON", f"Unpinned Python dependency '{pkg}'", "low", "verified", f"{rel}:{lineno}", "Unpinned requirements reduce build reproducibility and supply-chain auditability.", "Pin exact version `==` and consider lockfiles/hashes (`pip-audit`).", "CWE-1104", "high", TOOL_NAME))
    return findings


def _scan_package_json(fp: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    data = json.loads(fp.read_text(encoding="utf-8"))
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for pkg, ver in deps.items():
            vs = str(ver).strip()
            if vs in {"*", "latest"} or vs.startswith(("http://", "git+http://")):
                findings.append(Finding("DEP-RISKY-NPM-SPEC", f"Risky npm version spec '{pkg}: {vs}'", "medium", "verified", f"{rel}:{section}", "Wildcard, `latest`, or cleartext git/http specs weaken integrity.", "Pin version ranges with a committed lockfile over HTTPS.", "CWE-1104", "high", TOOL_NAME))
    return findings


def review_source_path(target_path: Path) -> SecurityReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    errors: list[str] = []
    scanned = 0
    if target_path.is_file():
        files = [target_path]
    else:
        files = sorted(
            p for p in target_path.rglob("*")
            if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts)
        )
    for fp in files:
        rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
        try:
            suf = fp.suffix.lower()
            if suf == ".py":
                findings.extend(_scan_python_ast(fp, rel))
                findings.extend(_scan_secrets(fp, rel))
                scanned += 1
            elif fp.name.startswith("requirements") and suf == ".txt":
                findings.extend(_scan_requirements(fp, rel))
                scanned += 1
            elif fp.name == "package.json":
                findings.extend(_scan_package_json(fp, rel))
                scanned += 1
            elif suf in {".env", ".yaml", ".yml", ".json", ".js", ".ts", ".cfg", ".ini"}:
                findings.extend(_scan_secrets(fp, rel))
                scanned += 1
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="offline-source-deps-review",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": scanned, "secrets_redacted": True},
        limitations=["Local AST/pattern checks only; does not query live CVE/OSV databases (pair with `pip-audit`/OSV)."],
        errors=errors,
    )
