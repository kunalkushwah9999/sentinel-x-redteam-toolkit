"""Unified CLI entry point for SENTINEL-X (`sxrt`).

All analysis/import/reporting commands operate strictly offline on local exports, schemas,
templates, configs, and source files. `lab-check` is strictly loopback-only (`127.0.0.1` /
`::1` / `localhost`). Zero external live probing, payload injection, or exploitation.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from sxrt import __version__
from sxrt.ai.gemini_triage_adapter import DEFAULT_GEMINI_MODEL, run_gemini_triage
from sxrt.ai.offline_planner import build_offline_plan
from sxrt.ai.tool_registry import get_tool_registry
from sxrt.analysis.api_schema_analyzer import analyze_schema_file
from sxrt.analysis.auth_jwt_config_reviewer import review_auth_file
from sxrt.analysis.csp_cors_evaluator import evaluate_csp_cors_file
from sxrt.analysis.dedup_cwe_cvss import cvss31_base, deduplicate_reports
from sxrt.analysis.endpoint_js_inventory import build_inventory
from sxrt.analysis.finding_correlator import correlate_reports
from sxrt.analysis.graphql_security_audit import audit_graphql_path
from sxrt.analysis.har_authz_matrix import analyze_har_matrix
from sxrt.analysis.headers_cookies_tls_baseline import assess_baseline_file
from sxrt.analysis.js_sourcemap_secrets import audit_js_path
from sxrt.analysis.openapi_diff import diff_openapi_specs
from sxrt.analysis.response_diff import diff_responses
from sxrt.analysis.retest_diff import diff_retest_reports
from sxrt.analysis.scope_matcher import check_scope_targets
from sxrt.analysis.scope_project_tracker import summarize_project, validate_scope_policy
from sxrt.analysis.source_deps_reviewer import review_source_path
from sxrt.importers.burp_importer import import_burp_file
from sxrt.importers.sarif_converter import report_to_sarif, validate_sarif
from sxrt.importers.sarif_importer import import_sarif_file
from sxrt.importers.zap_importer import import_zap_file
from sxrt.checks.baseline_config_checks import run_local_lab_baseline
from sxrt.checks.lab_api_baseline import run_lab_api_baseline
from sxrt.engine.scope_guard import ScopeGuard, ScopeViolationError
from sxrt.models import (
    EXIT_FINDINGS,
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_ERROR,
    Finding,
    SecurityReport,
    atomic_write_text,
    configure_logging,
)
from sxrt.programs.extra_scope_importers import (
    import_generic_csv,
    import_intigriti_json,
    import_yeswehack_json,
)
from sxrt.programs.program_config import (
    import_bugcrowd_json,
    import_hackerone_csv,
    load_program_config,
    validate_program_config,
)
from sxrt.reporting.bounty_readiness import validate_submission
from sxrt.reporting.csv_report import render_csv_report
from sxrt.reporting.executive_report import render_executive_report
from sxrt.reporting.html_report import render_html_report
from sxrt.reporting.remediation_kb import lookup_cwe, render_bounty_draft_skeleton
from sxrt.reporting.report_generator import build_evidence_manifest, render_markdown_report
from sxrt.runtime.engagement_store import init_engagement, list_engagements
from sxrt.runtime.offline_mcp_server import serve_stdio
from sxrt.runtime.offline_runner import create_plan, execute_plan, get_run_status
from sxrt.validation.finding_validator import validate_report_findings
from sxrt.validators.nuclei_template_auditor import audit_templates_path
from sxrt.validators.rapidast_config_auditor import audit_rapidast_file


def _load_report(path: Path) -> SecurityReport:
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = [
        Finding(
            rule_id=str(fd.get("rule_id") or "UNKNOWN"),
            title=str(fd.get("title") or ""),
            severity=str(fd.get("severity") or "info"),
            status=str(fd.get("status") or "potential"),
            target=str(fd.get("target") or ""),
            description=str(fd.get("description") or ""),
            remediation=str(fd.get("remediation") or ""),
            cwe=fd.get("cwe"),
            confidence=str(fd.get("confidence") or "medium"),
            source_tool=str(fd.get("source_tool") or "sxrt"),
            evidence=dict(fd.get("evidence") or {}),
            false_positive_notes=str(fd.get("false_positive_notes") or ""),
        )
        for fd in (data.get("findings") or [])
        if isinstance(fd, dict)
    ]
    return SecurityReport(
        tool=str(data.get("tool") or path.stem),
        version=str(data.get("version") or __version__),
        mode=str(data.get("mode") or "offline"),
        target=str(data.get("target") or str(path)),
        started_at=str(data.get("started_at") or ""),
        finished_at=str(data.get("finished_at") or ""),
        findings=findings,
        metadata=dict(data.get("metadata") or {}),
        limitations=list(data.get("limitations") or []),
        errors=list(data.get("errors") or []),
    )


def _emit(payload: str, output: str | None) -> None:
    if output:
        atomic_write_text(output, payload)
    else:
        sys.stdout.write(payload)


def _format_report(report: SecurityReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2) + "\n"
    if fmt == "sarif":
        return json.dumps(report_to_sarif(report), indent=2) + "\n"
    return report.to_text()


def _add_common_io(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=["text", "json", "sarif"], default="json", help="Output format")
    p.add_argument("--output", help="Optional output file path (atomic write)")
    p.add_argument("--fail-on-findings", action="store_true", help="Exit 1 when any finding is reported")
    p.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sxrt",
        description="SENTINEL-X defensive/offline Web & API security engineering CLI (zero active exploitation).",
    )
    parser.add_argument("--version", action="version", version=f"sxrt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("import-zap", help="Import OWASP ZAP Traditional JSON report (redacted)")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("import-burp", help="Import Burp XML (<issues>/<items>) or JSON (defusedxml, redacted)")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("sarif-export", help="Convert an sxrt JSON report to SARIF v2.1.0")
    p.add_argument("input", type=Path)
    p.add_argument("--output", help="Optional output file path")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("sarif-validate", help="Structurally validate a SARIF v2.1.0 JSON file")
    p.add_argument("input", type=Path)
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("lint-nuclei", help="Offline YAML validator for Nuclei templates (never executes)")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("dedup", help="Deduplicate multiple sxrt JSON reports & map CWE families")
    p.add_argument("inputs", nargs="+", type=Path)
    p.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"], default="info")
    _add_common_io(p)

    p = sub.add_parser("cvss", help="Calculate deterministic FIRST CVSS v3.1 base score")
    p.add_argument("vector", help="CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("validate-scope", help="Validate scope governance policy JSON offline")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("project-status", help="Summarize assessment finding lifecycle JSON")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("audit-headers", help="Assess HTTP headers, Set-Cookie flags & TLS metadata JSON/HAR")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("audit-api", help="Analyze OpenAPI, Swagger, Postman v2.1, or GraphQL SDL offline")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("inventory", help="Build URL/endpoint/JS/param inventory from local artifacts")
    p.add_argument("input", type=Path)
    p.add_argument("--allow-host", action="append", default=[], help="Approved host suffix for scope flagging")
    _add_common_io(p)

    p = sub.add_parser("audit-auth", help="Review JWT/JWKS/OAuth/OIDC config JSON or redacted token fixtures")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("audit-source", help="Run Python AST checks, secret fingerprinting & dep pinning review")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("diff-responses", help="Compare two saved local JSON/text HTTP response snapshots offline")
    p.add_argument("baseline", type=Path)
    p.add_argument("variant", type=Path)
    _add_common_io(p)

    p = sub.add_parser("report", help="Render redacted Markdown report with SHA-256 evidence manifest")
    p.add_argument("input", type=Path)
    p.add_argument("--evidence", nargs="*", type=Path, default=[], help="Artifact files to hash into manifest")
    p.add_argument("--output", help="Optional Markdown output file")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("report-html", help="Render self-contained XSS-escaped HTML report (CSP-locked, zero JS)")
    p.add_argument("input", type=Path)
    p.add_argument("--evidence", nargs="*", type=Path, default=[], help="Artifact files to hash into manifest")
    p.add_argument("--output", help="Optional HTML output file")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("diff-openapi", help="Diff baseline vs. updated OpenAPI/Swagger specs for drift & auth regressions")
    p.add_argument("old_spec", type=Path)
    p.add_argument("new_spec", type=Path)
    _add_common_io(p)

    p = sub.add_parser("audit-har-matrix", help="Analyze 1-2 exported HAR files for sensitive keys, cache headers & role deltas")
    p.add_argument("primary_har", type=Path)
    p.add_argument("--compare", type=Path, default=None, help="Optional secondary test-account HAR export")
    _add_common_io(p)

    p = sub.add_parser("audit-js", help="Inspect local JS bundles & .map sourcemaps for leaks, DOM sinks & secret fingerprints")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("check-scope", help="Classify a local URL/host list against scope policy JSON offline")
    p.add_argument("policy", type=Path)
    p.add_argument("targets", type=Path)
    _add_common_io(p)

    p = sub.add_parser("bounty-check", help="Validate HackerOne/Bugcrowd draft JSON for quality, CVSS, leaks & duplicate risk")
    p.add_argument("draft", type=Path)
    p.add_argument("--existing", type=Path, default=None, help="Optional existing sxrt JSON report for duplicate check")
    _add_common_io(p)

    p = sub.add_parser("program-validate", help="Validate multi-platform program config JSON/YAML (mode isolation, expiry, limits)")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("program-import", help="Normalize documented HackerOne/Bugcrowd/Intigriti/YesWeHack/generic scope export offline")
    p.add_argument("input", type=Path)
    p.add_argument(
        "--source-format",
        choices=["hackerone-csv", "bugcrowd-json", "intigriti-json", "yeswehack-json", "generic-csv"],
        required=True,
    )
    p.add_argument("--name", required=True, help="Program display name")
    p.add_argument("--url", default="", help="Optional program policy URL")
    p.add_argument("--platform", default="self_hosted", help="Platform override for generic-csv")
    p.add_argument("--output", help="Optional normalized program JSON output path")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("scope-eval", help="Dry-run ScopeGuard decision audit for candidate URLs (zero HTTP requests)")
    p.add_argument("program", type=Path)
    p.add_argument("urls", nargs="+", help="Candidate URLs to evaluate")
    p.add_argument("--method", default="GET")
    p.add_argument("--audit-log", type=Path, default=None, help="Optional JSONL audit log path")
    p.add_argument("--skip-dns", action="store_true", help="Evaluate URL rules offline without DNS lookup")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("lab-check", help="Loopback-only baseline header/cookie/CORS/API-doc checks for local labs")
    p.add_argument("program", type=Path)
    p.add_argument("base_url", help="Loopback lab base URL (localhost / 127.0.0.1 / ::1 only)")
    p.add_argument("--path", action="append", default=[], help="Relative path to inspect (repeatable; defaults to /)")
    p.add_argument("--no-docs", action="store_true", help="Skip /openapi.json /swagger.json /v3/api-docs check")
    p.add_argument("--no-options", action="store_true", help="Skip OPTIONS Allow header check")
    p.add_argument("--insecure-local-tls", action="store_true", help="Allow self-signed TLS on local loopback lab only")
    _add_common_io(p)

    p = sub.add_parser("audit-graphql", help="Offline GraphQL SDL cycle/pagination & server-config security audit")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("audit-csp-cors", help="Offline CSP directive & CORS policy/regex security evaluator")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("correlate", help="Correlate multiple sxrt JSON reports by asset/CWE with P1-P4 priority & confidence")
    p.add_argument("inputs", nargs="+", type=Path)
    _add_common_io(p)

    p = sub.add_parser("kb-lookup", help="Look up offline remediation, OWASP ref & false-positive checklist by CWE ID")
    p.add_argument("cwe", help="CWE identifier, e.g. CWE-639 or 639")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("draft-report", help="Render offline redacted Bug Bounty draft Markdown skeleton from sxrt JSON")
    p.add_argument("input", type=Path)
    p.add_argument("--output", help="Optional Markdown output path")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("registry", help="Export machine-readable JSON Schema registry of implemented sxrt tools")
    p.add_argument("--tool", default=None, help="Optional single tool name to inspect")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("plan", help="Generate approval-gated offline triage plan from local artifacts (zero remote AI)")
    p.add_argument("artifacts", type=Path)
    p.add_argument("--program", type=Path, default=None, help="Optional program config JSON/YAML")
    p.add_argument("--output", help="Optional JSON output path")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("import-sarif", help="Import OASIS SARIF v2.1.0 report into redacted sxrt JSON (status potential)")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("retest-diff", help="Compare baseline vs retest sxrt JSON reports offline")
    p.add_argument("baseline", type=Path)
    p.add_argument("retest", type=Path)
    _add_common_io(p)

    p = sub.add_parser("validate-findings", help="Check sxrt JSON report for evidence completeness, secret leaks & verified-status honesty")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("executive-report", help="Render executive summary & status-honesty remediation roadmap (Markdown/JSON)")
    p.add_argument("input", type=Path)
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--output", help="Optional output path")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("lab-api-check", help="Loopback-only HEAD/GET parity, JSON Content-Type/nosniff & GraphQL presence check")
    p.add_argument("program", type=Path)
    p.add_argument("base_url", help="Loopback lab base URL (localhost / 127.0.0.1 / ::1 only)")
    p.add_argument("--path", action="append", default=[], help="Relative path to inspect (repeatable; defaults to /)")
    p.add_argument("--insecure-local-tls", action="store_true", help="Allow self-signed TLS on local loopback lab only")
    _add_common_io(p)

    p = sub.add_parser("engagement-init", help="Initialize an isolated local engagement workspace (rejects raw secrets)")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--id", required=True, dest="engagement_id")
    p.add_argument("--name", required=True)
    p.add_argument("--platform", default="self_hosted")
    p.add_argument("--notes", default="")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("engagement-list", help="List isolated local engagements inside a workspace")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("plan-create", help="Create an approval-gated offline execution plan inside an engagement")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--id", required=True, dest="engagement_id")
    p.add_argument("artifacts", type=Path)
    p.add_argument("--program", type=Path, default=None)
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("run-plan", help="Execute an approved offline plan in-process (zero shell, zero external network)")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--id", required=True, dest="engagement_id")
    p.add_argument("--plan", required=True, dest="plan_id")
    p.add_argument("--approved", action="store_true", help="Explicit approval required to run offline plan steps")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("run-status", help="Inspect status and report paths for an engagement run")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--id", required=True, dest="engagement_id")
    p.add_argument("--run-id", required=True)
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("mcp-serve", help="Run stdlib JSON-RPC 2.0 stdio MCP server for OFFLINE sxrt tools only")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("audit-rapidast", help="Offline hygiene auditor for Red Hat RapiDAST YAML configs (zero execution)")
    p.add_argument("input", type=Path)
    _add_common_io(p)

    p = sub.add_parser("report-csv", help="Export formula-injection-safe, redacted CSV report from sxrt JSON")
    p.add_argument("input", type=Path)
    p.add_argument("--output", help="Optional CSV output path")
    p.add_argument("--log-level", default="WARNING")

    p = sub.add_parser("ai-triage", help="Read-only triage analysis (offline default; optional opt-in GEMINI_API_KEY)")
    p.add_argument("input", type=Path)
    p.add_argument("--send-to-gemini", action="store_true", help="Explicitly send redacted findings JSON to Gemini API")
    p.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    p.add_argument("--output", help="Optional JSON output path")
    p.add_argument("--log-level", default="WARNING")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging("sxrt", getattr(args, "log_level", "WARNING"))
    cmd = args.command

    try:
        if cmd == "cvss":
            _emit(json.dumps(cvss31_base(args.vector), indent=2) + "\n", None)
            return EXIT_OK

        if cmd == "sarif-validate":
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            issues = validate_sarif(json.loads(args.input.read_text(encoding="utf-8")))
            _emit(json.dumps({"valid": not issues, "issues": issues}, indent=2) + "\n", None)
            return EXIT_OK if not issues else EXIT_FINDINGS

        if cmd == "sarif-export":
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            sarif = report_to_sarif(_load_report(args.input))
            _emit(json.dumps(sarif, indent=2) + "\n", args.output)
            return EXIT_OK

        if cmd in {"report", "report-html"}:
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            ev_paths = [p for p in args.evidence if p.exists()]
            manifest = build_evidence_manifest(ev_paths) if ev_paths else None
            renderer = render_html_report if cmd == "report-html" else render_markdown_report
            rendered, leaks = renderer(_load_report(args.input), manifest)
            if leaks:
                logger.error("Secret-leak gate triggered on rendered report: %s", leaks)
                return EXIT_RUNTIME_ERROR
            _emit(rendered, args.output)
            return EXIT_OK

        if cmd == "kb-lookup":
            entry = lookup_cwe(args.cwe)
            _emit(json.dumps(entry, indent=2) + "\n", None)
            return EXIT_OK if entry.get("found") else EXIT_FINDINGS

        if cmd == "draft-report":
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            _emit(render_bounty_draft_skeleton(_load_report(args.input)), args.output)
            return EXIT_OK

        if cmd == "registry":
            reg = get_tool_registry(args.tool)
            _emit(json.dumps(reg, indent=2) + "\n", None)
            if args.tool and not reg.get("found"):
                return EXIT_FINDINGS
            return EXIT_OK

        if cmd == "plan":
            plan = build_offline_plan(args.artifacts, args.program)
            _emit(json.dumps(plan, indent=2) + "\n", args.output)
            return EXIT_OK

        if cmd == "engagement-init":
            ctx = init_engagement(args.workspace, args.engagement_id, name=args.name, platform=args.platform, notes=args.notes)
            _emit(json.dumps(ctx, indent=2) + "\n", None)
            return EXIT_OK

        if cmd == "engagement-list":
            _emit(json.dumps({"engagements": list_engagements(args.workspace)}, indent=2) + "\n", None)
            return EXIT_OK

        if cmd == "plan-create":
            plan = create_plan(args.workspace, args.engagement_id, args.artifacts, args.program)
            _emit(json.dumps(plan, indent=2) + "\n", None)
            return EXIT_OK

        if cmd == "run-plan":
            try:
                rec = execute_plan(args.workspace, args.engagement_id, args.plan_id, approved=args.approved)
            except PermissionError as exc:
                logger.error("%s", exc)
                return EXIT_SCOPE_ERROR
            _emit(json.dumps(rec, indent=2) + "\n", None)
            if rec["status"] == "blocked_by_scope":
                return EXIT_SCOPE_ERROR
            if rec["status"] == "failed":
                return EXIT_RUNTIME_ERROR
            return EXIT_OK

        if cmd == "run-status":
            _emit(json.dumps(get_run_status(args.workspace, args.engagement_id, args.run_id), indent=2) + "\n", None)
            return EXIT_OK

        if cmd == "mcp-serve":
            return serve_stdio(args.workspace)

        if cmd == "report-csv":
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            csv_text, leaks = render_csv_report(_load_report(args.input))
            if leaks:
                logger.error("Secret-leak gate triggered on CSV report: %s", leaks)
                return EXIT_RUNTIME_ERROR
            _emit(csv_text, args.output)
            return EXIT_OK

        if cmd == "ai-triage":
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            triage = run_gemini_triage(
                _load_report(args.input),
                send_to_gemini=args.send_to_gemini,
                model=args.model,
            )
            _emit(json.dumps(triage, indent=2) + "\n", args.output)
            return EXIT_OK

        if cmd == "executive-report":
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            rendered, leaks = render_executive_report(_load_report(args.input), args.format)
            if leaks:
                logger.error("Secret-leak gate triggered on executive report: %s", leaks)
                return EXIT_RUNTIME_ERROR
            _emit(rendered, args.output)
            return EXIT_OK

        if cmd == "program-import":
            if not args.input.exists():
                logger.error("Export file not found: %s", args.input)
                return EXIT_INPUT_ERROR
            fmt = args.source_format
            if fmt == "hackerone-csv":
                cfg = import_hackerone_csv(args.input, args.name, args.url)
            elif fmt == "bugcrowd-json":
                cfg = import_bugcrowd_json(args.input, args.name, args.url)
            elif fmt == "intigriti-json":
                cfg = import_intigriti_json(args.input, args.name, args.url)
            elif fmt == "yeswehack-json":
                cfg = import_yeswehack_json(args.input, args.name, args.url)
            else:
                cfg = import_generic_csv(args.input, args.name, platform=args.platform, program_url=args.url)
            _emit(json.dumps(cfg.to_dict(), indent=2) + "\n", args.output)
            return EXIT_OK

        if cmd == "scope-eval":
            if not args.program.exists():
                logger.error("Program config not found: %s", args.program)
                return EXIT_INPUT_ERROR
            cfg = load_program_config(args.program)
            guard = (
                ScopeGuard(cfg, resolver=None, audit_log_path=args.audit_log)
                if args.skip_dns
                else ScopeGuard(cfg, audit_log_path=args.audit_log)
            )
            results = []
            blocked = 0
            for u in args.urls:
                try:
                    guard.authorize_request(args.method, u)
                    results.append({"url": u.split("?", 1)[0], "allowed": True, "reason": guard.decisions[-1].reason})
                except ScopeViolationError as exc:
                    blocked += 1
                    results.append({"url": u.split("?", 1)[0], "allowed": False, "reason": str(exc)})
            _emit(json.dumps({"mode": cfg.mode, "method": args.method.upper(), "results": results}, indent=2) + "\n", None)
            return EXIT_OK if blocked == 0 else EXIT_SCOPE_ERROR

        report: SecurityReport
        if cmd == "dedup":
            missing = [str(p) for p in args.inputs if not p.exists()]
            if missing:
                logger.error("Missing input file(s): %s", missing)
                return EXIT_INPUT_ERROR
            report = deduplicate_reports(args.inputs, args.min_severity)
        elif cmd == "correlate":
            missing = [str(p) for p in args.inputs if not p.exists()]
            if missing:
                logger.error("Missing input file(s): %s", missing)
                return EXIT_INPUT_ERROR
            report = correlate_reports(args.inputs)
        elif cmd == "retest-diff":
            if not args.baseline.exists() or not args.retest.exists():
                logger.error("Baseline or retest report not found.")
                return EXIT_INPUT_ERROR
            report = diff_retest_reports(args.baseline, args.retest)
        elif cmd == "diff-responses":
            if not args.baseline.exists() or not args.variant.exists():
                logger.error("Baseline or variant snapshot not found.")
                return EXIT_INPUT_ERROR
            report = diff_responses(args.baseline, args.variant)
        elif cmd == "diff-openapi":
            if not args.old_spec.exists() or not args.new_spec.exists():
                logger.error("OpenAPI spec file not found.")
                return EXIT_INPUT_ERROR
            report = diff_openapi_specs(args.old_spec, args.new_spec)
        elif cmd == "audit-har-matrix":
            if not args.primary_har.exists():
                logger.error("Primary HAR file not found.")
                return EXIT_INPUT_ERROR
            if args.compare and not args.compare.exists():
                logger.error("Comparison HAR file not found.")
                return EXIT_INPUT_ERROR
            report = analyze_har_matrix(args.primary_har, args.compare)
        elif cmd == "check-scope":
            if not args.policy.exists() or not args.targets.exists():
                logger.error("Scope policy or target list not found.")
                return EXIT_INPUT_ERROR
            report = check_scope_targets(args.policy, args.targets)
        elif cmd == "bounty-check":
            if not args.draft.exists():
                logger.error("Submission draft not found.")
                return EXIT_INPUT_ERROR
            report = validate_submission(args.draft, args.existing)
        elif cmd == "lab-check":
            if not args.program.exists():
                logger.error("Program config not found.")
                return EXIT_INPUT_ERROR
            cfg = load_program_config(args.program)
            if cfg.mode != "self-hosted-lab":
                logger.error("lab-check requires program.mode == 'self-hosted-lab'.")
                return EXIT_SCOPE_ERROR
            report = run_local_lab_baseline(
                cfg,
                args.base_url,
                paths=args.path or ["/"],
                check_api_docs=not args.no_docs,
                check_options=not args.no_options,
                verify_tls=not args.insecure_local_tls,
            )
        elif cmd == "lab-api-check":
            if not args.program.exists():
                logger.error("Program config not found.")
                return EXIT_INPUT_ERROR
            cfg = load_program_config(args.program)
            if cfg.mode != "self-hosted-lab":
                logger.error("lab-api-check requires program.mode == 'self-hosted-lab'.")
                return EXIT_SCOPE_ERROR
            report = run_lab_api_baseline(
                cfg,
                args.base_url,
                paths=args.path or ["/"],
                verify_tls=not args.insecure_local_tls,
            )
        else:
            if not args.input.exists():
                logger.error("Input not found: %s", args.input)
                return EXIT_INPUT_ERROR
            dispatch: dict[str, Any] = {
                "import-zap": lambda p: import_zap_file(p),
                "import-burp": lambda p: import_burp_file(p),
                "lint-nuclei": lambda p: audit_templates_path(p),
                "validate-scope": lambda p: validate_scope_policy(json.loads(p.read_text(encoding="utf-8")), str(p)),
                "project-status": lambda p: summarize_project(p),
                "audit-headers": lambda p: assess_baseline_file(p),
                "audit-api": lambda p: analyze_schema_file(p),
                "inventory": lambda p: build_inventory(p, args.allow_host),
                "audit-auth": lambda p: review_auth_file(p),
                "audit-source": lambda p: review_source_path(p),
                "audit-js": lambda p: audit_js_path(p),
                "program-validate": lambda p: validate_program_config(load_program_config(p), str(p)),
                "audit-graphql": lambda p: audit_graphql_path(p),
                "audit-csp-cors": lambda p: evaluate_csp_cors_file(p),
                "import-sarif": lambda p: import_sarif_file(p),
                "validate-findings": lambda p: validate_report_findings(p),
                "audit-rapidast": lambda p: audit_rapidast_file(p),
            }
            report = dispatch[cmd](args.input)

        _emit(_format_report(report, args.format), args.output)
        if args.fail_on_findings and report.findings:
            return EXIT_FINDINGS
        return EXIT_OK
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except Exception as exc:
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
