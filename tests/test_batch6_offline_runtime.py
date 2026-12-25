"""Tests for isolated engagement store, approval-gated offline runtime, stop flag & scope blocking."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from sxrt.cli import main
from sxrt.models import atomic_write_text
from sxrt.runtime.engagement_store import init_engagement, list_engagements, load_context
from sxrt.runtime.offline_runner import create_plan, execute_plan, get_run_status


def test_engagement_isolation_traversal_and_secret_rejection(tmp_path: Path) -> None:
    ws = tmp_path / "workspaces"
    init_engagement(ws, "acme-a", name="ACME A", platform="hackerone")
    init_engagement(ws, "globex-b", name="Globex B", platform="bugcrowd")
    assert {e["engagement_id"] for e in list_engagements(ws)} == {"acme-a", "globex-b"}

    with pytest.raises(ValueError, match="Invalid engagement_id"):
        init_engagement(ws, "../escape", name="Bad")

    with pytest.raises(ValueError, match="secret"):
        init_engagement(
            ws,
            "leaky-c",
            name="Leaky",
            notes="token=AKIA1234567890ABCDEF",
        )


def test_approval_gate_offline_execution_and_reports(tmp_path: Path, capsys) -> None:
    ws = tmp_path / "workspaces"
    art = tmp_path / "artifacts"
    art.mkdir()
    (art / "zap.json").write_text(
        json.dumps(
            {
                "@version": "2.15.0",
                "site": [
                    {
                        "@name": "https://demo.example.test",
                        "alerts": [
                            {
                                "pluginid": "10021",
                                "alert": "Missing Header",
                                "riskcode": "1",
                                "confidence": "2",
                                "cweid": "693",
                                "instances": [{"uri": "https://demo.example.test/api", "method": "GET"}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (art / "schema.graphql").write_text(
        "type User { id: ID! posts: [Post!]! }\ntype Post { id: ID! author: User! }\n",
        encoding="utf-8",
    )
    prog = tmp_path / "lab.json"
    prog.write_text(
        json.dumps(
            {
                "program_name": "Local Lab",
                "platform": "local_lab",
                "mode": "self-hosted-lab",
                "approved_domains": ["127.0.0.1"],
                "allowed_schemes": ["http"],
                "allowed_ports": [3000],
                "last_verified_at": "2026-12-25T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )

    assert main(["engagement-init", "--workspace", str(ws), "--id", "eng-1", "--name", "Demo Eng", "--platform", "local_lab"]) == 0
    capsys.readouterr()

    assert main(["plan-create", "--workspace", str(ws), "--id", "eng-1", str(art), "--program", str(prog)]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "awaiting_approval"
    plan_id = plan["plan_id"]

    # Refuses without --approved (exit 3)
    assert main(["run-plan", "--workspace", str(ws), "--id", "eng-1", "--plan", plan_id]) == 3

    # Executes in-process offline steps; loopback `lab-check` step is strictly `blocked_by_scope` in offline runner
    assert main(["run-plan", "--workspace", str(ws), "--id", "eng-1", "--plan", plan_id, "--approved"]) == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["status"] == "completed"
    assert rec["external_active_scanning_enabled"] is False
    assert rec["has_blocked_steps"] is True
    assert any(s["tool"] == "lab-check" and s["status"] == "blocked_by_scope" for s in rec["steps"])
    assert Path(rec["report_paths"]["correlated_json"]).exists()
    assert Path(rec["report_paths"]["executive_markdown"]).exists()

    assert main(["run-status", "--workspace", str(ws), "--id", "eng-1", "--run-id", rec["run_id"]]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["run_id"] == rec["run_id"]

    # Confirm second engagement remains isolated
    init_engagement(ws, "eng-2", name="Other Client")
    assert load_context(ws, "eng-2")["executed_tools"] == []
    assert "import-zap" in load_context(ws, "eng-1")["executed_tools"]


def test_stop_event_and_unknown_tool_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "workspaces"
    art = tmp_path / "art"
    art.mkdir()
    (art / "a.js").write_text("el.innerHTML = x;\n", encoding="utf-8")
    init_engagement(ws, "eng-s", name="Stop Test")
    plan = create_plan(ws, "eng-s", art)
    ev = threading.Event()
    ev.set()
    rec = execute_plan(ws, "eng-s", plan["plan_id"], approved=True, stop_event=ev)
    assert rec["status"] == "stopped"
    assert get_run_status(ws, "eng-s", rec["run_id"])["status"] == "stopped"

    # Injecting an arbitrary unknown tool into a plan must be blocked_by_scope, never executed
    pfile = ws / "eng-s" / "plans" / f"{plan['plan_id']}.json"
    tampered = {**plan, "steps": [{"order": 1, "tool": "sqlmap", "mode": "active", "target": "https://evil.invalid"}]}
    atomic_write_text(pfile, json.dumps(tampered))
    brec = execute_plan(ws, "eng-s", plan["plan_id"], approved=True)
    assert brec["status"] == "blocked_by_scope"
    assert brec["steps"][0]["status"] == "blocked_by_scope"
