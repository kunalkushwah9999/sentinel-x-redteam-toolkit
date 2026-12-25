"""Unified data models, secret redaction, logging, and safe I/O helpers."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT_ERROR = 2
EXIT_SCOPE_ERROR = 3
EXIT_RUNTIME_ERROR = 4

VALID_SEVERITIES = ("info", "low", "medium", "high", "critical")
VALID_STATUSES = (
    "informational",
    "potential",
    "needs_manual_verification",
    "lab_verified",
    "verified",
    "false_positive",
)

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"), "<REDACTED_JWT>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <REDACTED>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (
        re.compile(
            r"""(?i)\b(api[_-]?key|client[_-]?secret|password|passwd|access[_-]?token|refresh[_-]?token|secret|cookie|set-cookie)\b(\s*[:=]\s*['"]?)([^'"\s;,}]{6,})"""
        ),
        r"\1\2<REDACTED>",
    ),
)

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def strip_html(text: str | None, max_len: int = 400) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"\s+", " ", _HTML_TAG_RE.sub(" ", text)).strip()
    return cleaned[:max_len]


def redact_text(text: str) -> str:
    out = text
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def sha256_prefix(value: str, length: int = 12) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:length]


def configure_logging(name: str, level: str = "WARNING") -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper(), logging.WARNING))
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def atomic_write_text(path: str | Path, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".sxrt_tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str
    target: str
    description: str
    remediation: str
    cwe: str | None = None
    confidence: str = "medium"
    source_tool: str = "sxrt"
    evidence: dict[str, Any] = field(default_factory=dict)
    false_positive_notes: str = ""
    vuln_class: str = ""
    parameter: str | None = None
    detection_method: str = ""
    cvss_vector: str | None = None
    impact: str = ""
    reproduction_steps: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.severity = self.severity.lower() if self.severity.lower() in VALID_SEVERITIES else "info"
        self.status = self.status.lower() if self.status.lower() in VALID_STATUSES else "potential"
        self.title = redact_text(self.title)
        self.description = redact_text(self.description)
        self.remediation = redact_text(self.remediation)
        self.target = redact_text(self.target)
        self.impact = redact_text(self.impact)
        self.reproduction_steps = [redact_text(s) for s in self.reproduction_steps]
        if self.cwe:
            self.cwe = self.cwe.upper() if self.cwe.upper().startswith("CWE-") else f"CWE-{self.cwe}"

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.target}|{self.cwe or ''}"
        return sha256_prefix(raw, 16)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityReport:
    tool: str
    version: str
    mode: str
    target: str
    started_at: str
    finished_at: str
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        counts = {s: 0 for s in VALID_SEVERITIES}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        counts["total"] = len(self.findings)
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "mode": self.mode,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
            "limitations": self.limitations,
            "errors": self.errors,
        }

    def to_text(self) -> str:
        lines = [
            f"SENTINEL-X RED TEAM (Defensive/Offline Engineering) | {self.tool} v{self.version}",
            f"Mode: {self.mode} | Target: {self.target}",
            f"Summary: {self.summary()}",
        ]
        if not self.findings:
            lines.append("Findings: none")
        else:
            for idx, f in enumerate(self.findings, 1):
                cwe_part = f" [{f.cwe}]" if f.cwe else ""
                lines.append(f"  {idx}. [{f.severity.upper()}][{f.status}] {f.rule_id}{cwe_part}: {f.title}")
                lines.append(f"     Target: {f.target}")
                lines.append(f"     Remediation: {f.remediation}")
        if self.limitations:
            lines.append("Limitations:")
            for lim in self.limitations:
                lines.append(f"  - {lim}")
        return "\n".join(lines) + "\n"
