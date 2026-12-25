"""Unit tests for multi-platform ProgramConfig, scope export importers, and strict ScopeGuard."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sxrt.engine.scope_guard import ScopeGuard, ScopeViolationError
from sxrt.programs.program_config import (
    ProgramConfig,
    import_bugcrowd_json,
    import_hackerone_csv,
    load_program_config,
    validate_program_config,
)


def _public_cfg(**overrides) -> ProgramConfig:
    base = {
        "program_name": "Demo Public Program",
        "platform": "hackerone",
        "mode": "bug-bounty-program",
        "authorization_ref": "DEMO-REF-1",
        "approved_domains": ["app.example.test"],
        "wildcard_domains": ["*.sandbox.example.test"],
        "excluded_domains": ["payments.sandbox.example.test"],
        "excluded_paths": ["/logout", "/admin/delete"],
        "allowed_schemes": ["https"],
        "allowed_ports": [443],
        "allowed_methods": ["GET", "HEAD", "OPTIONS"],
        "rate_limit_rps": 2.0,
        "max_requests": 3,
        "timeout_seconds": 5.0,
        "last_verified_at": "2026-12-25T00:00:00Z",
    }
    base.update(overrides)
    return ProgramConfig.from_dict(base)


def test_program_config_validation_and_mode_separation(tmp_path: Path) -> None:
    now = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
    bad = _public_cfg(
        approved_domains=["127.0.0.1"],
        wildcard_domains=["*.example.test"],
        excluded_domains=[],
        excluded_paths=[],
        allowed_methods=["GET", "DELETE"],
        allow_private_lab_ips=True,
        rate_limit_rps=50,
        expires_at=(now - timedelta(days=1)).isoformat(),
        last_verified_at=(now - timedelta(days=45)).isoformat(),
    )
    rep = validate_program_config(bad, "bad.json", now=now)
    rules = {f.rule_id for f in rep.findings}
    assert {
        "PROG-PUBLIC-ALLOWS-PRIVATE-IP",
        "PROG-PRIVATE-HOST-IN-PUBLIC-MODE",
        "PROG-WILDCARD-NO-EXCLUSIONS",
        "PROG-STATE-CHANGING-METHODS",
        "PROG-RATE-LIMIT-REVIEW",
        "PROG-EXPIRED",
        "PROG-STALE-SCOPE",
    } <= rules

    for ex in sorted((Path(__file__).resolve().parent.parent / "examples" / "programs").iterdir()):
        cfg = load_program_config(ex)
        erep = validate_program_config(cfg, ex.name, now=now)
        assert not [f for f in erep.findings if f.severity == "high"], f"{ex.name} had high issue: {erep.findings}"


def test_hackerone_csv_and_bugcrowd_json_importers(tmp_path: Path) -> None:
    h1 = tmp_path / "h1.csv"
    h1.write_text(
        "identifier,asset_type,eligible_for_submission\n"
        "app.example.test,URL,true\n"
        "*.sub.example.test,WILDCARD,true\n"
        "out.example.test,URL,false\n",
        encoding="utf-8",
    )
    hcfg = import_hackerone_csv(h1, "H1 Demo", "https://hackerone.com/demo")
    assert hcfg.platform == "hackerone"
    assert hcfg.approved_domains == ["app.example.test"]
    assert hcfg.wildcard_domains == ["*.sub.example.test"]
    assert hcfg.excluded_domains == ["out.example.test"]

    bc = tmp_path / "bc.json"
    bc.write_text(
        json.dumps(
            {
                "targets": {
                    "in_scope": [{"target": "api.example.test"}, {"target": "*.dev.example.test"}],
                    "out_of_scope": [{"target": "billing.dev.example.test"}],
                }
            }
        ),
        encoding="utf-8",
    )
    bcfg = import_bugcrowd_json(bc, "BC Demo")
    assert bcfg.platform == "bugcrowd"
    assert "api.example.test" in bcfg.approved_domains
    assert "*.dev.example.test" in bcfg.wildcard_domains
    assert "billing.dev.example.test" in bcfg.excluded_domains


def test_scope_guard_precedence_wildcards_ports_redirects_and_dns(tmp_path: Path) -> None:
    audit_log = tmp_path / "audit.jsonl"
    dns_map = {
        "app.example.test": ["93.184.216.34"],
        "a.sandbox.example.test": ["93.184.216.34"],
        "evil-rebind.sandbox.example.test": ["127.0.0.1"],
        "meta.sandbox.example.test": ["169.254.169.254"],
        "priv.sandbox.example.test": ["10.0.0.5"],
    }
    guard = ScopeGuard(
        _public_cfg(max_requests=20),
        resolver=lambda h, _p: dns_map.get(h, ["93.184.216.34"]),
        audit_log_path=audit_log,
    )

    guard.authorize_request("GET", "https://app.example.test/api")
    guard.authorize_request("HEAD", "https://a.sandbox.example.test/status")
    assert guard.validate_redirect("https://app.example.test/", "/docs") == "https://app.example.test/docs"

    with pytest.raises(ScopeViolationError, match="excluded_domain"):
        guard.authorize_request("GET", "https://payments.sandbox.example.test/pay")
    with pytest.raises(ScopeViolationError, match="excluded_path"):
        guard.authorize_request("GET", "https://app.example.test/logout")
    with pytest.raises(ScopeViolationError, match="not_approved"):
        guard.authorize_request("GET", "https://sandbox.example.test/")
    with pytest.raises(ScopeViolationError, match="scheme_allowlist"):
        guard.authorize_request("GET", "http://app.example.test/")
    with pytest.raises(ScopeViolationError, match="port_allowlist"):
        guard.authorize_request("GET", "https://app.example.test:8443/")
    with pytest.raises(ScopeViolationError, match="method_allowlist"):
        guard.authorize_request("DELETE", "https://app.example.test/item")
    with pytest.raises(ScopeViolationError, match="not_approved"):
        guard.validate_redirect("https://app.example.test/", "https://external.invalid/evil")
    with pytest.raises(ScopeViolationError, match="ip_private_blocked"):
        guard.authorize_request("GET", "https://evil-rebind.sandbox.example.test/")
    with pytest.raises(ScopeViolationError, match="ip_link_local_blocked"):
        guard.authorize_request("GET", "https://meta.sandbox.example.test/")
    with pytest.raises(ScopeViolationError, match="ip_private_blocked"):
        guard.authorize_request("GET", "https://priv.sandbox.example.test/")

    lines = [json.loads(ln) for ln in audit_log.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == len(guard.decisions)
    assert any(not d["allowed"] and d["rule"] == "ip_link_local_blocked" for d in lines)


def test_scope_guard_rate_limit_budget_stop_and_opt_in() -> None:
    clock_val = [10.0]
    sleeps: list[float] = []

    def fake_clock() -> float:
        return clock_val[0]

    def fake_sleep(dur: float) -> None:
        sleeps.append(round(dur, 3))
        clock_val[0] += dur

    stop_ev = threading.Event()
    guard = ScopeGuard(
        _public_cfg(rate_limit_rps=2.0, max_requests=2, allowed_methods=["GET", "POST"]),
        resolver=lambda _h, _p: ["93.184.216.34"],
        clock=fake_clock,
        sleeper=fake_sleep,
        stop_event=stop_ev,
        allow_state_changing_opt_in=False,
    )
    with pytest.raises(ScopeViolationError, match="safe_methods_default"):
        guard.authorize_request("POST", "https://app.example.test/items")

    guard.authorize_request("GET", "https://app.example.test/1")
    guard.authorize_request("GET", "https://app.example.test/2")
    assert sleeps == [0.5]

    with pytest.raises(ScopeViolationError, match="max_requests"):
        guard.authorize_request("GET", "https://app.example.test/3")

    stop_ev.set()
    with pytest.raises(ScopeViolationError, match="stop_flag"):
        guard.authorize_request("GET", "https://app.example.test/4")
