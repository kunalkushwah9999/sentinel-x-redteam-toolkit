"""Additional offline bug bounty platform scope-export importers (zero scraping, zero network).

Supports documented Intigriti JSON, YesWeHack JSON, and generic self-hosted CSV exports.
All imported configurations remain strictly subject to manual verification before use.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from sxrt.models import utc_now_iso
from sxrt.programs.program_config import ProgramConfig


def _bucket_asset(
    ident: str,
    *,
    is_out: bool,
    approved: list[str],
    wildcards: list[str],
    approved_urls: list[str],
    excluded: list[str],
) -> None:
    s = ident.strip()
    if not s:
        return
    if is_out:
        excluded.append(s)
    elif s.startswith("*."):
        wildcards.append(s)
    elif "://" in s:
        approved_urls.append(s)
    else:
        approved.append(s)


def import_intigriti_json(json_path: Path, program_name: str, program_url: str = "") -> ProgramConfig:
    """Parse an Intigriti-style scope JSON (`domains[]` with `endpoint`, `type`, `tier`/`in_scope`)."""
    data = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Intigriti scope JSON must be an object.")

    entries = data.get("domains")
    if not isinstance(entries, list):
        content = data.get("content")
        entries = content if isinstance(content, list) else data.get("assets")
    if not isinstance(entries, list):
        raise ValueError("Intigriti scope JSON missing 'domains' or 'assets' list.")

    approved: list[str] = []
    wildcards: list[str] = []
    approved_urls: list[str] = []
    excluded: list[str] = []

    for row in entries:
        if not isinstance(row, dict):
            continue
        ident = str(row.get("endpoint") or row.get("value") or row.get("domain") or "").strip()
        if not ident:
            continue
        tier = row.get("tier")
        tier_id = tier.get("id") if isinstance(tier, dict) else tier
        tier_str = str(tier_id or "").lower()
        is_out = (
            row.get("in_scope") is False
            or row.get("out_of_scope") is True
            or tier_str in {"5", "out_of_scope", "out-of-scope"}
        )
        _bucket_asset(
            ident,
            is_out=is_out,
            approved=approved,
            wildcards=wildcards,
            approved_urls=approved_urls,
            excluded=excluded,
        )

    return ProgramConfig(
        program_name=program_name,
        platform="intigriti",
        mode="bug-bounty-program",
        program_url=program_url,
        approved_domains=sorted(set(approved)),
        approved_urls=sorted(set(approved_urls)),
        wildcard_domains=sorted(set(wildcards)),
        excluded_domains=sorted(set(excluded)),
        last_verified_at=utc_now_iso(),
        notes="Imported offline from Intigriti-style JSON export; manually verify live rules before use.",
    )


def import_yeswehack_json(json_path: Path, program_name: str, program_url: str = "") -> ProgramConfig:
    """Parse a YesWeHack-style scope JSON (`scopes[]` + optional `out_of_scope[]`)."""
    data = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("YesWeHack scope JSON must be an object.")
    scopes = data.get("scopes")
    if not isinstance(scopes, list):
        raise ValueError("YesWeHack scope JSON missing 'scopes' list.")

    approved: list[str] = []
    wildcards: list[str] = []
    approved_urls: list[str] = []
    excluded: list[str] = []

    for row in scopes:
        if isinstance(row, dict):
            ident = str(row.get("scope") or row.get("target") or "").strip()
            is_out = row.get("out_of_scope") is True or row.get("eligible") is False
        else:
            ident = str(row).strip()
            is_out = False
        _bucket_asset(
            ident,
            is_out=is_out,
            approved=approved,
            wildcards=wildcards,
            approved_urls=approved_urls,
            excluded=excluded,
        )

    for row in data.get("out_of_scope") or []:
        ident = str(row.get("scope") or row.get("target") or "").strip() if isinstance(row, dict) else str(row).strip()
        if ident:
            excluded.append(ident)

    return ProgramConfig(
        program_name=program_name,
        platform="yeswehack",
        mode="bug-bounty-program",
        program_url=program_url,
        approved_domains=sorted(set(approved)),
        approved_urls=sorted(set(approved_urls)),
        wildcard_domains=sorted(set(wildcards)),
        excluded_domains=sorted(set(excluded)),
        last_verified_at=utc_now_iso(),
        notes="Imported offline from YesWeHack-style JSON export; manually verify live rules before use.",
    )


def import_generic_csv(
    csv_path: Path,
    program_name: str,
    platform: str = "self_hosted",
    mode: str | None = None,
    program_url: str = "",
) -> ProgramConfig:
    """Parse a generic scope CSV (`identifier,scope` where `scope` is `in`/`out`)."""
    approved: list[str] = []
    wildcards: list[str] = []
    approved_urls: list[str] = []
    excluded: list[str] = []
    notes_seen: list[str] = []

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "identifier" not in {f.strip().lower() for f in reader.fieldnames}:
            raise ValueError("Generic CSV must include an 'identifier' column header.")
        for raw_row in reader:
            row: dict[str, Any] = {str(k).strip().lower(): str(v or "").strip() for k, v in raw_row.items() if k}
            ident = row.get("identifier", "")
            scope_flag = row.get("scope", "in").lower()
            is_out = scope_flag in {"out", "excluded", "false", "0", "no", "oos"}
            _bucket_asset(
                ident,
                is_out=is_out,
                approved=approved,
                wildcards=wildcards,
                approved_urls=approved_urls,
                excluded=excluded,
            )
            if row.get("notes"):
                notes_seen.append(row["notes"])

    eff_mode = mode or ("self-hosted-lab" if platform in {"self_hosted", "own_app", "local_lab"} else "bug-bounty-program")
    return ProgramConfig(
        program_name=program_name,
        platform=platform,
        mode=eff_mode,
        program_url=program_url,
        approved_domains=sorted(set(approved)),
        approved_urls=sorted(set(approved_urls)),
        wildcard_domains=sorted(set(wildcards)),
        excluded_domains=sorted(set(excluded)),
        last_verified_at=utc_now_iso(),
        notes="; ".join(notes_seen[:5]) or "Imported offline from generic CSV; manually verify authorization.",
    )
