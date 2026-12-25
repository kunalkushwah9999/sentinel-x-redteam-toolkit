"""Strict deterministic ScopeGuard enforcement middleware (exclusions-first, DNS/IP/redirect/rate/budget).

Audits every decision with zero network calls when given an injectable resolver/clock.
Enforces strict separation between `bug-bounty-program` mode and `self-hosted-lab` mode.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urljoin, urlparse

from sxrt.models import utc_now_iso
from sxrt.programs.program_config import ProgramConfig

ResolverFn = Callable[[str, int], list[str]]
METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
METADATA_V6 = ipaddress.ip_network("fe80::/10")


class ScopeViolationError(PermissionError):
    """Raised when a candidate request or redirect violates program scope or safety limits."""


@dataclass
class ScopeDecision:
    timestamp: str
    method: str
    target: str
    allowed: bool
    reason: str
    rule: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos if info[4]})


def _host_matches(host: str, pattern: str) -> bool:
    h = host.lower().strip("[]").strip(".")
    p = pattern.lower().strip("[]").strip(".")
    if not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return h.endswith("." + base) and h != base
    return h == p


def _ip_is_link_local(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip in METADATA_NET or ip in METADATA_V6 or ip.is_link_local


def _ip_is_non_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


class ScopeGuard:
    """Validates every request & redirect before execution, maintaining an auditable decision log."""

    def __init__(
        self,
        program: ProgramConfig,
        *,
        resolver: ResolverFn | None = _default_resolver,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        stop_event: threading.Event | None = None,
        audit_log_path: Path | None = None,
        allow_state_changing_opt_in: bool = False,
    ) -> None:
        self.program = program
        self._resolver = resolver
        self._clock = clock
        self._sleeper = sleeper
        self._stop_event = stop_event or threading.Event()
        self._audit_log_path = audit_log_path
        self._allow_state_changing_opt_in = allow_state_changing_opt_in
        self._requests_used = 0
        self._last_request_ts: float | None = None
        self.decisions: list[ScopeDecision] = []

    def stop(self) -> None:
        self._stop_event.set()

    @property
    def requests_used(self) -> int:
        return self._requests_used

    def _record(self, method: str, url: str, allowed: bool, reason: str, rule: str) -> ScopeDecision:
        clean = url.split("?", 1)[0]
        dec = ScopeDecision(
            timestamp=utc_now_iso(),
            method=method.upper(),
            target=clean,
            allowed=allowed,
            reason=reason,
            rule=rule,
        )
        self.decisions.append(dec)
        if self._audit_log_path is not None:
            self._audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._audit_log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(dec.to_dict()) + "\n")
        return dec

    def _deny(self, method: str, url: str, reason: str, rule: str) -> None:
        self._record(method, url, False, reason, rule)
        raise ScopeViolationError(f"[{rule}] {reason} ({url.split('?', 1)[0]})")

    def _check_url_rules(self, method: str, url: str) -> None:
        m = method.upper().strip()
        if self._stop_event.is_set():
            self._deny(m, url, "Execution stopped via cancellation flag.", "stop_flag")

        if self._requests_used >= self.program.max_requests:
            self._deny(m, url, f"Request budget exhausted ({self.program.max_requests}).", "max_requests")

        safe_defaults = {"GET", "HEAD", "OPTIONS"}
        allowed_methods = set(self.program.allowed_methods)
        if m not in allowed_methods:
            self._deny(m, url, f"HTTP method '{m}' not in allowed_methods.", "method_allowlist")
        if m not in safe_defaults and not self._allow_state_changing_opt_in:
            self._deny(m, url, f"Method '{m}' requires explicit opt-in.", "safe_methods_default")

        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        if scheme not in set(self.program.allowed_schemes):
            self._deny(m, url, f"Scheme '{scheme}' not allowed.", "scheme_allowlist")
        if not host:
            self._deny(m, url, "URL missing hostname.", "invalid_host")

        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in set(self.program.allowed_ports):
            self._deny(m, url, f"Port {port} not in allowed_ports.", "port_allowlist")

        # 1. EXCLUSIONS FIRST (precedence over all approvals!)
        for ex_dom in self.program.excluded_domains:
            if _host_matches(host, ex_dom):
                self._deny(m, url, f"Host '{host}' matched excluded_domains '{ex_dom}'.", "excluded_domain")
        for ex_path in self.program.excluded_paths:
            if ex_path and path.startswith(ex_path):
                self._deny(m, url, f"Path '{path}' matched excluded_paths '{ex_path}'.", "excluded_path")

        # 2. APPROVAL CHECK
        matched_rule = ""
        for u in self.program.approved_urls:
            up = urlparse(u)
            if (up.hostname or "").lower() == host and path.startswith(up.path or "/"):
                matched_rule = f"approved_url:{u}"
                break
        if not matched_rule:
            for ad in self.program.approved_domains:
                if _host_matches(host, ad):
                    matched_rule = f"approved_domain:{ad}"
                    break
        if not matched_rule:
            for wd in self.program.wildcard_domains:
                if _host_matches(host, wd):
                    matched_rule = f"wildcard_domain:{wd}"
                    break
        if not matched_rule:
            self._deny(m, url, f"Host '{host}' matched no approval rule.", "not_approved")

        # 3. DNS / IP RESTRICTIONS
        ips: list[str] = []
        try:
            ipaddress.ip_address(host.strip("[]"))
            ips = [host.strip("[]")]
        except ValueError:
            if self._resolver is not None:
                try:
                    ips = self._resolver(host, port)
                except OSError as exc:
                    self._deny(m, url, f"DNS resolution failed for '{host}': {exc}", "dns_error")

        for ip_str in ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                self._deny(m, url, f"Invalid resolved IP '{ip_str}'.", "ip_invalid")
            if _ip_is_link_local(ip_obj):
                self._deny(m, url, f"Blocked link-local/metadata IP '{ip_str}'.", "ip_link_local_blocked")
            if self.program.mode == "bug-bounty-program":
                if _ip_is_non_public(ip_obj):
                    self._deny(m, url, f"Blocked non-public IP '{ip_str}' in bug-bounty-program mode.", "ip_private_blocked")
            else:
                if not ip_obj.is_loopback and not self.program.allow_private_lab_ips:
                    self._deny(m, url, f"Non-loopback IP '{ip_str}' requires allow_private_lab_ips=true.", "lab_ip_restricted")

        self._record(m, url, True, f"Allowed by {matched_rule}", matched_rule)

    def authorize_request(self, method: str, url: str) -> None:
        self._check_url_rules(method, url)
        # Rate limiting (single-threaded / concurrency=1)
        if self.program.rate_limit_rps > 0:
            min_interval = 1.0 / self.program.rate_limit_rps
            now = self._clock()
            if self._last_request_ts is not None:
                wait = min_interval - (now - self._last_request_ts)
                if wait > 0:
                    self._sleeper(wait)
                    now = self._clock()
            self._last_request_ts = now
        self._requests_used += 1

    def validate_redirect(self, current_url: str, location: str, method: str = "GET") -> str:
        next_url = urljoin(current_url, location.strip())
        self._check_url_rules(method, next_url)
        return next_url
