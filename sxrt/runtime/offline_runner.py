"""Approval-gated, in-process OFFLINE execution runtime (`planned` -> `awaiting_approval` -> `running` -> terminal).

Strictly executes ONLY an explicit allowlist of in-process offline `sxrt` Python functions.
- Zero `subprocess`, zero shell invocation, zero `eval`/`exec`, zero network requests.
- Refuses to run without `approved=True`.
- Marks any non-offline or unknown tool step as `blocked_by_scope`.
- Keeps every engagement's plans, runs, and generated reports strictly isolated.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.ai.offline_planner import build_offline_plan
from sxrt.analysis.api_schema_analyzer import analyze_schema_file
from sxrt.analysis.csp_cors_evaluator import evaluate_csp_cors_file
from sxrt.analysis.endpoint_js_inventory import build_inventory
from sxrt.analysis.finding_correlator import correlate_reports
from sxrt.analysis.har_authz_matrix import analyze_har_matrix
from sxrt.analysis.headers_cookies_tls_baseline import assess_baseline_file
from sxrt.analysis.js_sourcemap_secrets import audit_js_path
from sxrt.analysis.graphql_security_audit import audit_graphql_path
from sxrt.analysis.auth_jwt_config_reviewer import review_auth_file
from sxrt.analysis.source_deps_reviewer import review_source_path
from sxrt.importers.burp_importer import import_burp_file
from sxrt.importers.sarif_importer import import_sarif_file
from sxrt.importers.zap_importer import import_zap_file
from sxrt.models import SecurityReport, atomic_write_text, utc_now_iso
from sxrt.programs.program_config import load_program_config, validate_program_config
from sxrt.reporting.executive_report import render_executive_report
from sxrt.runtime.engagement_store import (
    engagement_dir,
    load_context,
    save_context,
    validate_engagement_id,
)
from sxrt.validation.finding_validator import validate_report_findings
from sxrt.validators.nuclei_template_auditor import audit_templates_path

RUN_STATUSES = (
    "planned",
    "awaiting_approval",
    "running",
    "completed",
    "failed",
    "stopped",
    "blocked_by_scope",
)

# Explicit offline-only in-process dispatch allowlist.
# Loopback/network tools (e.g., `lab-check`, `lab-api-check`) and unknown names are intentionally excluded
# and recorded as `blocked_by_scope` by this offline runner.
OFFLINE_DISPATCH: dict[str, Callable[[Path], SecurityReport]] = {
    "program-validate": lambda p: validate_program_config(load_program_config(p), str(p)),
    "import-zap": import_zap_file,
    "import-burp": import_burp_file,
    "import-sarif": import_sarif_file,
    "lint-nuclei": audit_templates_path,
    "audit-api": analyze_schema_file,
    "audit-graphql": audit_graphql_path,
    "audit-csp-cors": evaluate_csp_cors_file,
    "audit-headers": assess_baseline_file,
    "audit-har-matrix": lambda p: analyze_har_matrix(p, None),
    "inventory": lambda p: build_inventory(p, None),
    "audit-js": audit_js_path,
    "audit-auth": review_auth_file,
    "audit-source": review_source_path,
    "validate-findings": validate_report_findings,
}


def create_plan(
    workspace: Path,
    engagement_id: str,
    artifacts_path: Path,
    program_path: Path | None = None,
) -> dict[str, Any]:
    eid = validate_engagement_id(engagement_id)
    ctx = load_context(workspace, eid)
    raw_plan = build_offline_plan(artifacts_path, program_path)
    plan_id = f"plan-{uuid.uuid4().hex[:10]}"
    plan: dict[str, Any] = {
        "plan_id": plan_id,
        "engagement_id": eid,
        "status": "awaiting_approval",
        "created_at": utc_now_iso(),
        "artifacts_path": str(artifacts_path.resolve()),
        "program_path": str(program_path.resolve()) if program_path else None,
        "requires_explicit_approval": True,
        "external_active_scanning_enabled": False,
        "remote_ai_calls": 0,
        "steps": raw_plan["steps"],
    }
    plan_file = engagement_dir(workspace, eid) / "plans" / f"{plan_id}.json"
    atomic_write_text(plan_file, json.dumps(plan, indent=2) + "\n")
    ctx.setdefault("plans", []).append({"plan_id": plan_id, "status": "awaiting_approval", "steps": len(plan["steps"])})
    save_context(workspace, eid, ctx)
    return plan


def load_plan(workspace: Path, engagement_id: str, plan_id: str) -> dict[str, Any]:
    if not plan_id.startswith("plan-") or "/" in plan_id or "\\" in plan_id:
        raise ValueError(f"Invalid plan_id '{plan_id}'.")
    pfile = engagement_dir(workspace, engagement_id) / "plans" / f"{plan_id}.json"
    if not pfile.exists():
        raise ValueError(f"Plan '{plan_id}' not found in engagement '{engagement_id}'.")
    return json.loads(pfile.read_text(encoding="utf-8"))


def execute_plan(
    workspace: Path,
    engagement_id: str,
    plan_id: str,
    *,
    approved: bool,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if not approved:
        raise PermissionError(
            f"Plan '{plan_id}' is awaiting_approval. Re-run with explicit --approved flag to execute offline steps."
        )
    eid = validate_engagement_id(engagement_id)
    ctx = load_context(workspace, eid)
    plan = load_plan(workspace, eid, plan_id)
    edir = engagement_dir(workspace, eid)
    run_id = f"run-{uuid.uuid4().hex[:10]}"
    run_dir = edir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    record: dict[str, Any] = {
        "run_id": run_id,
        "plan_id": plan_id,
        "engagement_id": eid,
        "version": __version__,
        "status": "running",
        "external_active_scanning_enabled": False,
        "started_at": utc_now_iso(),
        "finished_at": None,
        "steps": [],
        "report_paths": {},
    }

    report_files: list[Path] = []
    any_failed = False
    any_blocked = False
    was_stopped = False

    for step in plan.get("steps") or []:
        order = int(step.get("order") or len(record["steps"]) + 1)
        tool = str(step.get("tool") or "")
        target = Path(str(step.get("target") or ""))
        mode = str(step.get("mode") or "")

        if stop_event is not None and stop_event.is_set():
            was_stopped = True
            record["steps"].append({"order": order, "tool": tool, "status": "stopped", "reason": "Stop signal set before step."})
            break

        if mode != "offline" or tool not in OFFLINE_DISPATCH:
            any_blocked = True
            record["steps"].append(
                {
                    "order": order,
                    "tool": tool,
                    "status": "blocked_by_scope",
                    "reason": f"Offline runner blocks non-offline/unallowlisted tool '{tool}' (mode='{mode}').",
                }
            )
            continue

        if not target.exists():
            any_failed = True
            record["steps"].append({"order": order, "tool": tool, "status": "failed", "reason": f"Target missing: {target}"})
            continue

        try:
            rep = OFFLINE_DISPATCH[tool](target)
            out_path = run_dir / f"step_{order:02d}_{tool}.json"
            atomic_write_text(out_path, json.dumps(rep.to_dict(), indent=2) + "\n")
            report_files.append(out_path)
            if tool not in ctx.setdefault("executed_tools", []):
                ctx["executed_tools"].append(tool)
            record["steps"].append(
                {
                    "order": order,
                    "tool": tool,
                    "status": "completed",
                    "findings_count": len(rep.findings),
                    "output_file": str(out_path),
                }
            )
        except Exception as exc:
            any_failed = True
            record["steps"].append({"order": order, "tool": tool, "status": "failed", "reason": str(exc)})

    if report_files:
        corr = correlate_reports(report_files)
        corr_path = run_dir / "correlated.sxrt.json"
        atomic_write_text(corr_path, json.dumps(corr.to_dict(), indent=2) + "\n")
        exec_md, leaks = render_executive_report(corr, "markdown")
        exec_path = run_dir / "executive_summary.md"
        if not leaks:
            atomic_write_text(exec_path, exec_md)
            record["report_paths"]["executive_markdown"] = str(exec_path)
        else:
            record["report_paths"]["executive_markdown_blocked"] = "secret_leak_gate_triggered"
        record["report_paths"]["correlated_json"] = str(corr_path)
        record["total_correlated_clusters"] = len(corr.findings)

    if was_stopped:
        record["status"] = "stopped"
    elif any_failed:
        record["status"] = "failed"
    elif any_blocked and not report_files:
        record["status"] = "blocked_by_scope"
    else:
        record["status"] = "completed"
    record["finished_at"] = utc_now_iso()
    record["has_blocked_steps"] = any_blocked

    atomic_write_text(run_dir / "run_state.json", json.dumps(record, indent=2) + "\n")
    plan["status"] = record["status"]
    atomic_write_text(edir / "plans" / f"{plan_id}.json", json.dumps(plan, indent=2) + "\n")
    ctx.setdefault("runs", []).append(
        {"run_id": run_id, "plan_id": plan_id, "status": record["status"], "finished_at": record["finished_at"]}
    )
    save_context(workspace, eid, ctx)
    return record


def get_run_status(workspace: Path, engagement_id: str, run_id: str) -> dict[str, Any]:
    if not run_id.startswith("run-") or "/" in run_id or "\\" in run_id:
        raise ValueError(f"Invalid run_id '{run_id}'.")
    rfile = engagement_dir(workspace, engagement_id) / "runs" / run_id / "run_state.json"
    if not rfile.exists():
        raise ValueError(f"Run '{run_id}' not found in engagement '{engagement_id}'.")
    return json.loads(rfile.read_text(encoding="utf-8"))
