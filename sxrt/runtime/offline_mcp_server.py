"""Stdlib-only JSON-RPC 2.0 stdio MCP server for strictly OFFLINE `sxrt` tools.

Exposes only allowlisted in-process offline analysis, engagement, planning, and validation
tools confined to a configured `--workspace` directory.
- Zero `subprocess`, zero shell invocation, zero `eval`/`exec`, zero network requests.
- Never exposes loopback lab checks, external scanning, or offensive modules.
- Requires explicit `approved: true` on `sxrt_run_plan`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from sxrt import __version__
from sxrt.ai.tool_registry import get_tool_registry
from sxrt.reporting.remediation_kb import lookup_cwe
from sxrt.runtime.engagement_store import init_engagement, list_engagements
from sxrt.runtime.offline_runner import OFFLINE_DISPATCH, create_plan, execute_plan, get_run_status

PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "sxrt_registry",
        "description": "List real implemented sxrt tools and JSON Schemas (offline-only server; external active scanning disabled).",
        "inputSchema": {
            "type": "object",
            "properties": {"tool": {"type": "string", "description": "Optional single tool name."}},
        },
    },
    {
        "name": "sxrt_kb_lookup",
        "description": "Look up offline CWE remediation guidance, OWASP references, and false-positive checks.",
        "inputSchema": {
            "type": "object",
            "required": ["cwe"],
            "properties": {"cwe": {"type": "string", "description": "CWE ID, e.g. CWE-639 or 639."}},
        },
    },
    {
        "name": "sxrt_engagement_init",
        "description": "Initialize an isolated local engagement directory inside the configured workspace (rejects raw secrets).",
        "inputSchema": {
            "type": "object",
            "required": ["engagement_id", "name"],
            "properties": {
                "engagement_id": {"type": "string"},
                "name": {"type": "string"},
                "platform": {"type": "string"},
                "notes": {"type": "string"},
            },
        },
    },
    {
        "name": "sxrt_engagement_list",
        "description": "List isolated local engagements inside the configured workspace.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "sxrt_plan_create",
        "description": "Create an approval-gated offline triage plan from local artifacts (status: awaiting_approval).",
        "inputSchema": {
            "type": "object",
            "required": ["engagement_id", "artifacts_path"],
            "properties": {
                "engagement_id": {"type": "string"},
                "artifacts_path": {"type": "string"},
                "program_path": {"type": "string"},
            },
        },
    },
    {
        "name": "sxrt_run_plan",
        "description": "Execute an approved offline plan in-process (requires approved=true; blocks non-offline tools).",
        "inputSchema": {
            "type": "object",
            "required": ["engagement_id", "plan_id", "approved"],
            "properties": {
                "engagement_id": {"type": "string"},
                "plan_id": {"type": "string"},
                "approved": {"type": "boolean"},
            },
        },
    },
    {
        "name": "sxrt_run_status",
        "description": "Inspect lifecycle status and generated report paths for a local engagement run.",
        "inputSchema": {
            "type": "object",
            "required": ["engagement_id", "run_id"],
            "properties": {
                "engagement_id": {"type": "string"},
                "run_id": {"type": "string"},
            },
        },
    },
    {
        "name": "sxrt_run_offline_tool",
        "description": "Run one allowlisted offline static/export analyzer (OFFLINE_DISPATCH only; zero network).",
        "inputSchema": {
            "type": "object",
            "required": ["tool", "input_path"],
            "properties": {
                "tool": {"type": "string", "enum": sorted(OFFLINE_DISPATCH.keys())},
                "input_path": {"type": "string"},
            },
        },
    },
]


def _ok_result(req_id: Any, payload: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": payload}


def _err_result(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_content(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(payload, indent=2) if not isinstance(payload, str) else payload
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def handle_mcp_request(msg: dict[str, Any], workspace: Path) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _err_result(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid JSON-RPC 2.0 request.")

    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    has_id = "id" in msg
    req_id = msg.get("id")

    # Notifications have no id and receive no response.
    if not has_id:
        return None

    if method == "initialize":
        return _ok_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "sxrt-offline-mcp", "version": __version__},
            },
        )
    if method == "ping":
        return _ok_result(req_id, {})
    if method == "tools/list":
        return _ok_result(req_id, {"tools": MCP_TOOLS})
    if method != "tools/call":
        return _err_result(req_id, -32601, f"Unsupported method: {method}")

    name = str(params.get("name") or "")
    args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}

    try:
        if name == "sxrt_registry":
            return _ok_result(req_id, _tool_content(get_tool_registry(args.get("tool"))))
        if name == "sxrt_kb_lookup":
            if not args.get("cwe"):
                return _ok_result(req_id, _tool_content({"error": "Missing required argument 'cwe'."}, is_error=True))
            return _ok_result(req_id, _tool_content(lookup_cwe(str(args["cwe"]))))
        if name == "sxrt_engagement_init":
            ctx = init_engagement(
                workspace,
                str(args.get("engagement_id") or ""),
                name=str(args.get("name") or ""),
                platform=str(args.get("platform") or "self_hosted"),
                notes=str(args.get("notes") or ""),
            )
            return _ok_result(req_id, _tool_content(ctx))
        if name == "sxrt_engagement_list":
            return _ok_result(req_id, _tool_content({"engagements": list_engagements(workspace)}))
        if name == "sxrt_plan_create":
            prog = Path(str(args["program_path"])) if args.get("program_path") else None
            plan = create_plan(
                workspace,
                str(args.get("engagement_id") or ""),
                Path(str(args.get("artifacts_path") or "")),
                prog,
            )
            return _ok_result(req_id, _tool_content(plan))
        if name == "sxrt_run_plan":
            rec = execute_plan(
                workspace,
                str(args.get("engagement_id") or ""),
                str(args.get("plan_id") or ""),
                approved=bool(args.get("approved") is True),
            )
            return _ok_result(req_id, _tool_content(rec, is_error=rec["status"] in {"failed", "blocked_by_scope"}))
        if name == "sxrt_run_status":
            st = get_run_status(workspace, str(args.get("engagement_id") or ""), str(args.get("run_id") or ""))
            return _ok_result(req_id, _tool_content(st))
        if name == "sxrt_run_offline_tool":
            tname = str(args.get("tool") or "")
            if tname not in OFFLINE_DISPATCH:
                return _ok_result(
                    req_id,
                    _tool_content(
                        {
                            "status": "blocked_by_scope",
                            "error": f"Tool '{tname}' is not in OFFLINE_DISPATCH (network/active/unknown tools are blocked).",
                        },
                        is_error=True,
                    ),
                )
            ip = Path(str(args.get("input_path") or ""))
            if not ip.exists():
                return _ok_result(req_id, _tool_content({"error": f"Input path not found: {ip}"}, is_error=True))
            return _ok_result(req_id, _tool_content(OFFLINE_DISPATCH[tname](ip).to_dict()))
        return _err_result(req_id, -32601, f"Unknown or disallowed MCP tool: {name}")
    except (ValueError, PermissionError, json.JSONDecodeError) as exc:
        return _ok_result(req_id, _tool_content({"error": str(exc)}, is_error=True))
    except Exception as exc:
        return _ok_result(req_id, _tool_content({"error": f"Runtime error: {exc}"}, is_error=True))


def serve_stdio(workspace: Path, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp: dict[str, Any] | None = _err_result(None, -32700, "Parse error.")
        else:
            resp = handle_mcp_request(msg, workspace)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0
