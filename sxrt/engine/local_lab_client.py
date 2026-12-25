"""Loopback-only HTTP client for local mock servers & self-hosted labs (127.0.0.1 / ::1 / localhost).

Hard-locked against external targets: physically refuses any non-loopback hostname or resolved IP
and any program whose `mode` is not `self-hosted-lab`. Never auto-follows redirects.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urlparse

from sxrt.engine.http_models import HttpRequest, HttpResponse
from sxrt.engine.scope_guard import ScopeGuard, ScopeViolationError

MAX_BODY_BYTES = 131_072
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


def _assert_loopback_only(guard: ScopeGuard, url: str) -> tuple[str, str, int, str]:
    if guard.program.mode != "self-hosted-lab":
        raise ScopeViolationError("LocalLabHttpClient requires program.mode == 'self-hosted-lab'.")
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().strip("[]")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if host not in LOOPBACK_NAMES:
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_loopback:
                raise ScopeViolationError(f"LocalLabHttpClient blocks non-loopback host '{host}'.")
        except ValueError as exc:
            raise ScopeViolationError(f"LocalLabHttpClient blocks non-loopback host '{host}'.") from exc
    if host == "localhost":
        for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            ip_str = str(info[4][0])
            if not ipaddress.ip_address(ip_str).is_loopback:
                raise ScopeViolationError(f"LocalLabHttpClient blocked non-loopback resolution '{ip_str}' for localhost.")
    return scheme, host, port, path


class LocalLabHttpClient:
    """Concurrency-1, strict-timeout, zero-auto-redirect client strictly restricted to loopback labs."""

    def __init__(self, guard: ScopeGuard, *, verify_tls: bool = True) -> None:
        self.guard = guard
        self.verify_tls = verify_tls

    def send(self, req: HttpRequest) -> HttpResponse:
        scheme, host, port, path = _assert_loopback_only(self.guard, req.url)
        self.guard.authorize_request(req.method, req.url)

        timeout = max(0.5, min(float(self.guard.program.timeout_seconds), 30.0))
        start = time.monotonic()
        conn: http.client.HTTPConnection | http.client.HTTPSConnection
        if scheme == "https":
            ctx = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        try:
            safe_headers = {"User-Agent": "SENTINEL-X-LocalLab/0.3", **req.headers}
            conn.request(req.method, path, headers=safe_headers)
            resp = conn.getresponse()
            raw_pairs = resp.getheaders()
            headers: dict[str, str] = {}
            set_cookies: list[str] = []
            for k, v in raw_pairs:
                if k.lower() == "set-cookie":
                    set_cookies.append(v)
                else:
                    headers[k] = v
            raw_body = resp.read(MAX_BODY_BYTES + 1)
            elapsed_ms = (time.monotonic() - start) * 1000.0
            body_preview = raw_body[:4096].decode("utf-8", errors="replace")
            return HttpResponse(
                url=req.url,
                status=resp.status,
                headers=headers,
                set_cookies=set_cookies,
                body_preview=body_preview,
                body_length=len(raw_body),
                elapsed_ms=elapsed_ms,
            )
        finally:
            conn.close()
