"""Unit & stdio JSON-RPC roundtrip tests for the offline-only `sxrt mcp-serve` MCP server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from sxrt.runtime.offline_mcp_server import handle_mcp_request, serve_stdio


def test_mcp_initialize_list_and_notification(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    init = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, ws)
    assert init is not None
    assert init["result"]["serverInfo"]["name"] == "sxrt-offline-mcp"
    assert init["result"]["protocolVersion"] == "2024-11-05"

    assert handle_mcp_request({"jsonrpc": "2.0", "method": "notifications/initialized"}, ws) is None
    assert handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "ping"}, ws)["result"] == {}

    listing = handle_mcp_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, ws)
    names = {t["name"] for t in listing["result"]["tools"]}
    assert "sxrt_registry" in names
    assert "sxrt_run_plan" in names
    assert "sxrt_run_offline_tool" in names
    assert not any(bad in names for bad in ("lab_check", "lab_api_check", "sqlmap", "scan", "exec_shell"))


def test_mcp_full_offline_workflow_and_blocks(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    art = tmp_path / "art"
    art.mkdir()
    gql = art / "schema.graphql"
    gql.write_text("type User { id: ID! posts: [Post!]! }\ntype Post { id: ID! author: User! }\n", encoding="utf-8")

    # 1. Registry + KB lookup
    r_reg = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sxrt_registry", "arguments": {}}}, ws)
    assert json.loads(r_reg["result"]["content"][0]["text"])["external_active_scanning_enabled"] is False

    r_kb = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sxrt_kb_lookup", "arguments": {"cwe": "CWE-639"}}}, ws)
    assert json.loads(r_kb["result"]["content"][0]["text"])["found"] is True

    # 2. Init engagement + reject secret
    r_eng = handle_mcp_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sxrt_engagement_init", "arguments": {"engagement_id": "mcp-demo", "name": "MCP Demo"}}}, ws)
    assert r_eng["result"]["isError"] is False

    r_leak = handle_mcp_request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "sxrt_engagement_init", "arguments": {"engagement_id": "mcp-leak", "name": "Leak", "notes": "AKIA1234567890ABCDEF"}}}, ws)
    assert r_leak["result"]["isError"] is True

    # 3. Create plan -> reject without approved=True -> execute with approved=True -> check status
    r_plan = handle_mcp_request({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sxrt_plan_create", "arguments": {"engagement_id": "mcp-demo", "artifacts_path": str(art)}}}, ws)
    plan_id = json.loads(r_plan["result"]["content"][0]["text"])["plan_id"]

    r_deny = handle_mcp_request({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "sxrt_run_plan", "arguments": {"engagement_id": "mcp-demo", "plan_id": plan_id, "approved": False}}}, ws)
    assert r_deny["result"]["isError"] is True

    r_run = handle_mcp_request({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "sxrt_run_plan", "arguments": {"engagement_id": "mcp-demo", "plan_id": plan_id, "approved": True}}}, ws)
    run_data = json.loads(r_run["result"]["content"][0]["text"])
    assert run_data["status"] == "completed"

    r_st = handle_mcp_request({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "sxrt_run_status", "arguments": {"engagement_id": "mcp-demo", "run_id": run_data["run_id"]}}}, ws)
    assert json.loads(r_st["result"]["content"][0]["text"])["run_id"] == run_data["run_id"]

    # 4. Direct offline tool execution works; non-offline / unknown tools are blocked
    r_ok = handle_mcp_request({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "sxrt_run_offline_tool", "arguments": {"tool": "audit-graphql", "input_path": str(gql)}}}, ws)
    assert r_ok["result"]["isError"] is False
    assert json.loads(r_ok["result"]["content"][0]["text"])["metadata"]["cycles_found"] == 1

    r_blk = handle_mcp_request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "sxrt_run_offline_tool", "arguments": {"tool": "lab-check", "input_path": str(gql)}}}, ws)
    assert r_blk["result"]["isError"] is True
    assert "blocked_by_scope" in r_blk["result"]["content"][0]["text"]

    r_unk = handle_mcp_request({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {}}}, ws)
    assert r_unk["error"]["code"] == -32601


def test_mcp_serve_stdio_roundtrip_and_parse_error(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    stdin = io.StringIO(
        "not valid json\n"
        + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}) + "\n"
    )
    stdout = io.StringIO()
    assert serve_stdio(ws, stdin=stdin, stdout=stdout) == 0
    lines = [json.loads(ln) for ln in stdout.getvalue().strip().splitlines()]
    assert len(lines) == 3
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["result"] == {}
    assert lines[2]["error"]["code"] == -32601
