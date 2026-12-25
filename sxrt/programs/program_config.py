"""Platform-independent program configuration schema, validator, and scope-export importers.

Supports HackerOne, Bugcrowd, Intigriti, YesWeHack, Synack, Open Bug Bounty, self-hosted
bug bounty platforms, own apps/APIs, and local vulnerable labs. Performs zero scraping and
zero network requests. Separates `bug-bounty-program` mode from `self-hosted-lab` mode.
"""

from __future__ import annotations

import csv
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from sxrt import __version__
from sxrt.models import Finding, SecurityReport, utc_now_iso

TOOL_NAME = "program_config"
SUPPORTED_PLATFORMS = (
    "hackerone",
    "bugcrowd",
    "intigriti",
    "yeswehack",
    "synack",
    "openbugbounty",
    "self_hosted",
    "own_app",
    "local_lab",
)
VALID_MODES = ("bug-bounty-program", "self-hosted-lab")
SAFE_METHODS_DEFAULT = ("GET", "HEAD", "OPTIONS")
LAB_PLATFORMS = {"self_hosted", "own_app", "local_lab"}


def _is_ip_private_or_loopback(host: str) -> bool:
    h = host.lower().strip("[]").lstrip("*.")
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


@dataclass
class ProgramConfig:
    program_name: str
    platform: str
    mode: str
    authorization_ref: str = ""
    program_url: str = ""
    approved_domains: list[str] = field(default_factory=list)
    approved_urls: list[str] = field(default_factory=list)
    wildcard_domains: list[str] = field(default_factory=list)
    excluded_domains: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    allowed_schemes: list[str] = field(default_factory=lambda: ["https"])
    allowed_ports: list[int] = field(default_factory=lambda: [443])
    allowed_methods: list[str] = field(default_factory=lambda: list(SAFE_METHODS_DEFAULT))
    rate_limit_rps: float = 1.0
    max_requests: int = 50
    timeout_seconds: float = 5.0
    allow_private_lab_ips: bool = False
    testing_restrictions: list[str] = field(default_factory=list)
    auth_requirements: str = ""
    notes: str = ""
    expires_at: str | None = None
    last_verified_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProgramConfig:
        if not isinstance(data, dict):
            raise ValueError("Program config must be a mapping object.")
        platform = str(data.get("platform") or "self_hosted").lower()
        mode = str(
            data.get("mode") or ("self-hosted-lab" if platform in LAB_PLATFORMS else "bug-bounty-program")
        ).lower()
        return cls(
            program_name=str(data.get("program_name") or data.get("name") or "").strip(),
            platform=platform,
            mode=mode,
            authorization_ref=str(data.get("authorization_ref") or "").strip(),
            program_url=str(data.get("program_url") or "").strip(),
            approved_domains=[str(x).strip() for x in (data.get("approved_domains") or []) if str(x).strip()],
            approved_urls=[str(x).strip() for x in (data.get("approved_urls") or []) if str(x).strip()],
            wildcard_domains=[str(x).strip() for x in (data.get("wildcard_domains") or []) if str(x).strip()],
            excluded_domains=[str(x).strip() for x in (data.get("excluded_domains") or []) if str(x).strip()],
            excluded_paths=[str(x).strip() for x in (data.get("excluded_paths") or []) if str(x).strip()],
            allowed_schemes=[str(x).lower().strip() for x in (data.get("allowed_schemes") or ["https"]) if str(x).strip()],
            allowed_ports=[int(p) for p in (data.get("allowed_ports") or [443])],
            allowed_methods=[str(m).upper().strip() for m in (data.get("allowed_methods") or SAFE_METHODS_DEFAULT)],
            rate_limit_rps=float(data.get("rate_limit_rps", 1.0)),
            max_requests=int(data.get("max_requests", 50)),
            timeout_seconds=float(data.get("timeout_seconds", 5.0)),
            allow_private_lab_ips=bool(data.get("allow_private_lab_ips", False)),
            testing_restrictions=[str(x).strip() for x in (data.get("testing_restrictions") or []) if str(x).strip()],
            auth_requirements=str(data.get("auth_requirements") or "").strip(),
            notes=str(data.get("notes") or "").strip(),
            expires_at=str(data["expires_at"]).strip() if data.get("expires_at") else None,
            last_verified_at=str(data["last_verified_at"]).strip() if data.get("last_verified_at") else None,
        )


def load_program_config(path: Path) -> ProgramConfig:
    raw = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw) if path.suffix.lower() in {".yaml", ".yml"} else json.loads(raw)
    return ProgramConfig.from_dict(data)


def validate_program_config(
    cfg: ProgramConfig,
    target: str,
    now: datetime | None = None,
) -> SecurityReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []

    if not cfg.program_name:
        findings.append(Finding("PROG-MISSING-NAME", "Program configuration omits program_name", "medium", "verified", target, "Missing program identifier makes audit logs ambiguous.", "Set `program_name`.", None, "high", TOOL_NAME))
    if cfg.platform not in SUPPORTED_PLATFORMS:
        findings.append(Finding("PROG-UNKNOWN-PLATFORM", f"Unsupported platform '{cfg.platform}'", "medium", "verified", target, f"Expected one of {SUPPORTED_PLATFORMS}.", "Use a supported platform identifier.", None, "high", TOOL_NAME))
    if cfg.mode not in VALID_MODES:
        findings.append(Finding("PROG-INVALID-MODE", f"Invalid mode '{cfg.mode}'", "high", "verified", target, f"Expected one of {VALID_MODES}.", "Set `mode` to `bug-bounty-program` or `self-hosted-lab`.", None, "high", TOOL_NAME))
    if cfg.mode == "bug-bounty-program" and not (cfg.authorization_ref or cfg.program_url):
        findings.append(Finding("PROG-NO-AUTH-REF", "Bug bounty program omits authorization_ref and program_url", "high", "verified", target, "A config file alone never establishes authorization.", "Link live `program_url` or written `authorization_ref`.", None, "high", TOOL_NAME))

    all_hosts = list(cfg.approved_domains) + list(cfg.wildcard_domains)
    for u in cfg.approved_urls:
        parsed = urlparse(u)
        if parsed.hostname:
            all_hosts.append(parsed.hostname)
    if not all_hosts:
        findings.append(Finding("PROG-EMPTY-SCOPE", "Program lists zero approved domains, wildcards, or URLs", "high", "verified", target, "No approved assets configured.", "Add explicit `approved_domains`, `wildcard_domains`, or `approved_urls`.", None, "high", TOOL_NAME))

    if cfg.mode == "bug-bounty-program":
        if cfg.allow_private_lab_ips:
            findings.append(Finding("PROG-PUBLIC-ALLOWS-PRIVATE-IP", "Public bug-bounty mode enables allow_private_lab_ips", "high", "verified", target, "Private/loopback lab flags must remain separated from public bug bounty configs.", "Set `allow_private_lab_ips: false` or switch dedicated lab config to `self-hosted-lab` mode.", None, "high", TOOL_NAME))
        for h in all_hosts:
            if _is_ip_private_or_loopback(h):
                findings.append(Finding("PROG-PRIVATE-HOST-IN-PUBLIC-MODE", f"Private/loopback target '{h}' appears in bug-bounty-program mode", "high", "verified", target, "Keep localhost/private labs separate from public bug bounty authorization.", "Move local targets into a separate `self-hosted-lab` config.", None, "high", TOOL_NAME))

    if cfg.wildcard_domains and not (cfg.excluded_domains or cfg.excluded_paths):
        findings.append(Finding("PROG-WILDCARD-NO-EXCLUSIONS", "Wildcard domains lack explicit exclusions", "high", "verified", target, "Broad wildcards without exclusions increase out-of-scope risk.", "Add `excluded_domains` and/or `excluded_paths`.", None, "high", TOOL_NAME))

    unsafe_methods = [m for m in cfg.allowed_methods if m not in SAFE_METHODS_DEFAULT]
    if unsafe_methods:
        findings.append(Finding("PROG-STATE-CHANGING-METHODS", f"Config permits non-default methods: {unsafe_methods}", "medium", "verified", target, "Default safe scope allows GET, HEAD, and OPTIONS only.", "Remove state-changing methods unless explicitly authorized for disposable test records.", None, "high", TOOL_NAME))

    if cfg.rate_limit_rps <= 0 or cfg.rate_limit_rps > 5:
        findings.append(Finding("PROG-RATE-LIMIT-REVIEW", f"Review rate_limit_rps={cfg.rate_limit_rps}", "low", "verified", target, "Keep rates conservative (0 < rps <= 5).", "Set explicit conservative `rate_limit_rps`.", None, "high", TOOL_NAME))
    if cfg.max_requests <= 0 or cfg.max_requests > 500:
        findings.append(Finding("PROG-MAX-REQUESTS-REVIEW", f"Review max_requests={cfg.max_requests}", "low", "verified", target, "Unbounded or excessive budgets risk violating program limits.", "Set explicit conservative `max_requests`.", None, "high", TOOL_NAME))
    if cfg.timeout_seconds <= 0 or cfg.timeout_seconds > 30:
        findings.append(Finding("PROG-TIMEOUT-REVIEW", f"Review timeout_seconds={cfg.timeout_seconds}", "low", "verified", target, "Strict timeouts prevent stalled runs.", "Use timeout between 1 and 30 seconds.", None, "high", TOOL_NAME))

    exp = _parse_iso_utc(cfg.expires_at)
    if exp is not None and exp < ref_now:
        findings.append(Finding("PROG-EXPIRED", f"Program scope expired at {cfg.expires_at}", "high", "verified", target, "Expired configs must not be used without re-verification.", "Re-verify program policy and update `expires_at` / `last_verified_at`.", None, "high", TOOL_NAME))
    lv = _parse_iso_utc(cfg.last_verified_at)
    if lv is None:
        findings.append(Finding("PROG-NO-LAST-VERIFIED", "Program omits last_verified_at timestamp", "medium", "verified", target, "Program scopes change frequently.", "Record ISO-8601 UTC `last_verified_at`.", None, "high", TOOL_NAME))
    elif (ref_now - lv).days > 30:
        findings.append(Finding("PROG-STALE-SCOPE", f"Program scope last verified {(ref_now - lv).days} days ago (>30d)", "medium", "verified", target, "Scope may have changed since last manual review.", "Re-check live program scope and update `last_verified_at`.", None, "high", TOOL_NAME))

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode=f"offline-program-validation:{cfg.mode}",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "program_name": cfg.program_name,
            "platform": cfg.platform,
            "mode": cfg.mode,
            "approved_domains_count": len(cfg.approved_domains),
            "wildcard_domains_count": len(cfg.wildcard_domains),
            "excluded_domains_count": len(cfg.excluded_domains),
            "authorization_notice": "A local program config never grants authorization by itself.",
        },
        limitations=["Offline configuration validation only; does not query private platform APIs."],
    )


def import_hackerone_csv(csv_path: Path, program_name: str, program_url: str = "") -> ProgramConfig:
    """Parse a documented HackerOne scope CSV export (`identifier,asset_type,eligible_for_submission`)."""
    approved: list[str] = []
    wildcards: list[str] = []
    excluded: list[str] = []
    approved_urls: list[str] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            ident = str(row.get("identifier") or "").strip()
            atype = str(row.get("asset_type") or "").upper().strip()
            elig = str(row.get("eligible_for_submission") or "").lower().strip()
            if not ident or atype not in {"URL", "WILDCARD", "API", "DOMAIN", "OTHER"}:
                continue
            if elig in {"false", "0", "no"}:
                excluded.append(ident)
            elif ident.startswith("*."):
                wildcards.append(ident)
            elif "://" in ident:
                approved_urls.append(ident)
            else:
                approved.append(ident)
    return ProgramConfig(
        program_name=program_name,
        platform="hackerone",
        mode="bug-bounty-program",
        program_url=program_url,
        approved_domains=sorted(set(approved)),
        approved_urls=sorted(set(approved_urls)),
        wildcard_domains=sorted(set(wildcards)),
        excluded_domains=sorted(set(excluded)),
        last_verified_at=utc_now_iso(),
        notes="Imported offline from CSV export; manually review restrictions before use.",
    )


def import_bugcrowd_json(json_path: Path, program_name: str, program_url: str = "") -> ProgramConfig:
    """Parse a documented Bugcrowd-style JSON scope export (`in_scope` / `out_of_scope` target arrays)."""
    data = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Bugcrowd scope export must be a JSON object.")
    approved: list[str] = []
    wildcards: list[str] = []
    approved_urls: list[str] = []
    excluded: list[str] = []

    targets = data.get("targets") or data
    for entry in (targets.get("in_scope") or []) if isinstance(targets, dict) else []:
        ident = str(entry.get("target") or entry.get("uri") or entry.get("name") or "").strip() if isinstance(entry, dict) else str(entry).strip()
        if not ident:
            continue
        if ident.startswith("*."):
            wildcards.append(ident)
        elif "://" in ident:
            approved_urls.append(ident)
        else:
            approved.append(ident)

    for entry in (targets.get("out_of_scope") or []) if isinstance(targets, dict) else []:
        ident = str(entry.get("target") or entry.get("uri") or entry.get("name") or "").strip() if isinstance(entry, dict) else str(entry).strip()
        if ident:
            excluded.append(ident)

    return ProgramConfig(
        program_name=program_name,
        platform="bugcrowd",
        mode="bug-bounty-program",
        program_url=program_url,
        approved_domains=sorted(set(approved)),
        approved_urls=sorted(set(approved_urls)),
        wildcard_domains=sorted(set(wildcards)),
        excluded_domains=sorted(set(excluded)),
        last_verified_at=utc_now_iso(),
        notes="Imported offline from Bugcrowd-style JSON; manually verify current policy.",
    )
