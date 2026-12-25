"""Deterministic, approval-gated offline triage planner (zero LLM calls, zero external probing).

Inspects local artifact filenames and optional program configuration to propose *only*
offline analysis commands — plus loopback-only lab baseline checks if and only if the
program config explicitly specifies `mode == 'self-hosted-lab'` and a loopback host.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.models import utc_now_iso
from sxrt.programs.program_config import load_program_config


def build_offline_plan(
    artifacts_dir: Path,
    program_path: Path | None = None,
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    if not artifacts_dir.exists():
        raise ValueError(f"Artifacts path not found: {artifacts_dir}")

    files = [artifacts_dir] if artifacts_dir.is_file() else sorted(p for p in artifacts_dir.rglob("*") if p.is_file())
    loopback_ready = False
    program_mode = "none"

    if program_path is not None:
        if not program_path.exists():
            raise ValueError(f"Program config not found: {program_path}")
        cfg = load_program_config(program_path)
        program_mode = cfg.mode
        steps.append({"order": len(steps) + 1, "tool": "program-validate", "mode": "offline", "target": str(program_path), "reason": "Verify mode isolation, expiry, exclusions, and rate/budget limits."})
        if cfg.mode == "self-hosted-lab" and any(h in {"127.0.0.1", "localhost", "::1"} for h in cfg.approved_domains):
            loopback_ready = True

    for fp in files:
        name = fp.name.lower()
        suf = fp.suffix.lower()
        if suf == ".xml":
            steps.append({"order": len(steps) + 1, "tool": "import-burp", "mode": "offline", "target": str(fp), "reason": "Import Burp XML safely via defusedxml (omits raw HTTP)."})
        elif suf == ".sarif" or name.endswith(".sarif.json"):
            steps.append({"order": len(steps) + 1, "tool": "import-sarif", "mode": "offline", "target": str(fp), "reason": "Import OASIS SARIF v2.1.0 report as redacted potential findings."})
        elif suf == ".har":
            steps.append({"order": len(steps) + 1, "tool": "audit-har-matrix", "mode": "offline", "target": str(fp), "reason": "Inspect HAR headers, cache policy, and sensitive JSON keys (values discarded)."})
            steps.append({"order": len(steps) + 1, "tool": "inventory", "mode": "offline", "target": str(fp), "reason": "Normalize endpoints and parameter names from HAR."})
        elif suf in {".graphql", ".gql"}:
            steps.append({"order": len(steps) + 1, "tool": "audit-graphql", "mode": "offline", "target": str(fp), "reason": "Check GraphQL SDL cycles, pagination, mutations, and sensitive fields."})
        elif suf in {".js", ".mjs", ".ts", ".map"}:
            steps.append({"order": len(steps) + 1, "tool": "audit-js", "mode": "offline", "target": str(fp), "reason": "Check JS/sourcemap leaks, DOM sinks, and redacted secret fingerprints."})
        elif suf == ".py" or name.startswith("requirements") or name == "package.json":
            steps.append({"order": len(steps) + 1, "tool": "audit-source", "mode": "offline", "target": str(fp), "reason": "Run AST checks, secret fingerprinting, and dependency pinning hygiene."})
        elif suf in {".yaml", ".yml"}:
            steps.append({"order": len(steps) + 1, "tool": "lint-nuclei", "mode": "offline", "target": str(fp), "reason": "Validate YAML template metadata/matchers offline (never executes)."})
        elif suf == ".json":
            try:
                head = json.loads(fp.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(head, dict):
                if "site" in head:
                    steps.append({"order": len(steps) + 1, "tool": "import-zap", "mode": "offline", "target": str(fp), "reason": "Import OWASP ZAP Traditional JSON report (redacted)."})
                elif "openapi" in head or "swagger" in head or "item" in head:
                    steps.append({"order": len(steps) + 1, "tool": "audit-api", "mode": "offline", "target": str(fp), "reason": "Review API specification offline."})
                elif "csp" in head or "cors" in head:
                    steps.append({"order": len(steps) + 1, "tool": "audit-csp-cors", "mode": "offline", "target": str(fp), "reason": "Evaluate CSP directives and CORS allowlist/regex policy."})
                elif "keys" in head or "issuer" in head:
                    steps.append({"order": len(steps) + 1, "tool": "audit-auth", "mode": "offline", "target": str(fp), "reason": "Review JWKS/OIDC/OAuth/JWT config offline."})
                elif "findings" in head:
                    steps.append({"order": len(steps) + 1, "tool": "validate-findings", "mode": "offline", "target": str(fp), "reason": "Validate evidence completeness and status honesty."})

    if loopback_ready and program_path is not None:
        steps.append({
            "order": len(steps) + 1,
            "tool": "lab-check",
            "mode": "loopback-only",
            "target": str(program_path),
            "reason": "Optional loopback-only (127.0.0.1/localhost) safe baseline header/cookie check.",
        })

    return {
        "planner": "sxrt.ai.offline_planner",
        "version": __version__,
        "generated_at": utc_now_iso(),
        "program_mode": program_mode,
        "requires_explicit_approval": True,
        "external_active_scanning_enabled": False,
        "remote_ai_calls": 0,
        "steps_count": len(steps),
        "steps": steps,
    }
