"""Real local loopback mock-server integration tests (zero external network traffic)."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sxrt.checks.baseline_config_checks import run_local_lab_baseline
from sxrt.cli import main
from sxrt.engine.http_models import HttpRequest
from sxrt.engine.local_lab_client import LocalLabHttpClient
from sxrt.engine.scope_guard import ScopeGuard, ScopeViolationError
from sxrt.programs.program_config import ProgramConfig


class _MockLabHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE, PUT")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/account/profile":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=LOCAL_SECRET_COOKIE_VAL; SameSite=Lax")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b'{"user":"demo"}')
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "https://outside.invalid/phish")
            self.end_headers()
        elif self.path == "/boom":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"internal error")
        elif self.path == "/slow":
            time.sleep(1.2)
            self.send_response(200)
            self.end_headers()
        elif self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi":"3.0.3","info":{"title":"Mock Lab"}}')
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>ok</html>")


@pytest.fixture()
def mock_lab_url():
    server = HTTPServer(("127.0.0.1", 0), _MockLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_local_lab_client_blocks_external_and_public_mode() -> None:
    pub = ProgramConfig.from_dict(
        {
            "program_name": "Public",
            "platform": "hackerone",
            "mode": "bug-bounty-program",
            "authorization_ref": "REF",
            "approved_domains": ["example.test"],
            "allowed_schemes": ["https"],
            "allowed_ports": [443],
        }
    )
    with pytest.raises(ScopeViolationError, match="self-hosted-lab"):
        LocalLabHttpClient(ScopeGuard(pub, resolver=None)).send(HttpRequest("GET", "https://example.test/"))

    lab = ProgramConfig.from_dict(
        {
            "program_name": "Lab",
            "platform": "local_lab",
            "mode": "self-hosted-lab",
            "approved_domains": ["example.test"],
            "allowed_schemes": ["https"],
            "allowed_ports": [443],
        }
    )
    with pytest.raises(ScopeViolationError, match="non-loopback"):
        LocalLabHttpClient(ScopeGuard(lab, resolver=None)).send(HttpRequest("GET", "https://example.test/"))


def test_baseline_checks_against_local_mock_server(mock_lab_url) -> None:
    base_url, port = mock_lab_url
    cfg = ProgramConfig.from_dict(
        {
            "program_name": "Local Mock Lab",
            "platform": "local_lab",
            "mode": "self-hosted-lab",
            "approved_domains": ["127.0.0.1"],
            "allowed_schemes": ["http"],
            "allowed_ports": [port],
            "rate_limit_rps": 50.0,
            "max_requests": 30,
            "timeout_seconds": 3.0,
        }
    )
    rep = run_local_lab_baseline(cfg, base_url, paths=["/", "/account/profile", "/redir", "/boom"])
    dumped = json.dumps(rep.to_dict())
    assert "LOCAL_SECRET_COOKIE_VAL" not in dumped
    rules = {f.rule_id for f in rep.findings}
    assert {
        "HDR-MISSING-CSP",
        "HDR-CORS-WILDCARD-CREDS",
        "COOKIE-MISSING-HTTPONLY",
        "LAB-AUTH-CACHE-CONTROL",
        "LAB-REDIRECT-OUT-OF-SCOPE",
        "LAB-SERVER-ERROR",
        "LAB-OPTIONS-ALLOW-METHODS",
        "LAB-EXPOSED-API-DOCS",
    } <= rules
    assert all(f.status != "verified" for f in rep.findings)
    assert rep.metadata["loopback_only_enforced"] is True


def test_local_lab_timeout_and_cli_commands(mock_lab_url, tmp_path: Path, capsys) -> None:
    base_url, port = mock_lab_url
    prog = tmp_path / "lab.json"
    prog.write_text(
        json.dumps(
            {
                "program_name": "CLI Mock Lab",
                "platform": "local_lab",
                "mode": "self-hosted-lab",
                "approved_domains": ["127.0.0.1"],
                "allowed_schemes": ["http"],
                "allowed_ports": [port],
                "rate_limit_rps": 50.0,
                "max_requests": 10,
                "timeout_seconds": 0.5,
                "last_verified_at": "2026-12-25T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    t_rep = run_local_lab_baseline(
        ProgramConfig.from_dict(json.loads(prog.read_text(encoding="utf-8"))),
        base_url,
        paths=["/slow"],
        check_api_docs=False,
        check_options=False,
    )
    assert t_rep.errors and any("Request error" in e for e in t_rep.errors)

    assert main(["program-validate", str(prog)]) == 0
    assert main(["scope-eval", str(prog), f"{base_url}/", "https://external.invalid/", "--skip-dns"]) == 3
    capsys.readouterr()
    assert main(["lab-check", str(prog), base_url, "--no-docs"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["metadata"]["loopback_only_enforced"] is True
