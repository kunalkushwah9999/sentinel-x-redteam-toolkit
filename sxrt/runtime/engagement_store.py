"""Engagement-isolated local workspace store with strict ID validation & secret rejection.

Keeps every client/program assessment isolated inside `<workspace>/<engagement_id>/`.
Prevents path traversal, never merges contexts across engagements, and rejects/redacts
credentials before persisting metadata. Zero network requests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sxrt.models import atomic_write_text, redact_text, utc_now_iso

ENGAGEMENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
SECRET_DETECT_RE = re.compile(
    r"(\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b|\bAKIA[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9_]{30,}\b)"
)


def validate_engagement_id(engagement_id: str) -> str:
    eid = engagement_id.strip().lower()
    if not ENGAGEMENT_ID_RE.match(eid):
        raise ValueError(
            f"Invalid engagement_id '{engagement_id}'. Use 2-49 lowercase alphanumeric chars, '-' or '_'."
        )
    return eid


def _ensure_no_raw_secrets(obj: Any) -> None:
    if SECRET_DETECT_RE.search(json.dumps(obj)):
        raise ValueError("Refusing to persist unredacted secret/JWT/AWS key/private key in engagement store.")


def engagement_dir(workspace: Path, engagement_id: str) -> Path:
    eid = validate_engagement_id(engagement_id)
    base = workspace.resolve()
    target = (base / eid).resolve()
    if base not in target.parents:
        raise ValueError("Engagement path escaped workspace root.")
    return target


def init_engagement(
    workspace: Path,
    engagement_id: str,
    *,
    name: str,
    platform: str = "self_hosted",
    notes: str = "",
) -> dict[str, Any]:
    edir = engagement_dir(workspace, engagement_id)
    (edir / "plans").mkdir(parents=True, exist_ok=True)
    (edir / "runs").mkdir(parents=True, exist_ok=True)
    ctx_path = edir / "context.json"
    if ctx_path.exists():
        return json.loads(ctx_path.read_text(encoding="utf-8"))
    _ensure_no_raw_secrets({"name": name, "notes": notes})
    ctx: dict[str, Any] = {
        "engagement_id": edir.name,
        "name": redact_text(name.strip() or edir.name),
        "platform": platform.strip().lower(),
        "notes": redact_text(notes.strip()),
        "created_at": utc_now_iso(),
        "updated_at": utc_now_iso(),
        "executed_tools": [],
        "plans": [],
        "runs": [],
    }
    atomic_write_text(ctx_path, json.dumps(ctx, indent=2) + "\n")
    return ctx


def load_context(workspace: Path, engagement_id: str) -> dict[str, Any]:
    ctx_path = engagement_dir(workspace, engagement_id) / "context.json"
    if not ctx_path.exists():
        raise ValueError(f"Engagement '{engagement_id}' not initialized in {workspace}.")
    return json.loads(ctx_path.read_text(encoding="utf-8"))


def save_context(workspace: Path, engagement_id: str, ctx: dict[str, Any]) -> None:
    _ensure_no_raw_secrets(ctx)
    ctx["updated_at"] = utc_now_iso()
    ctx_path = engagement_dir(workspace, engagement_id) / "context.json"
    atomic_write_text(ctx_path, json.dumps(ctx, indent=2) + "\n")


def list_engagements(workspace: Path) -> list[dict[str, Any]]:
    if not workspace.exists():
        return []
    out: list[dict[str, Any]] = []
    for child in sorted(workspace.iterdir()):
        ctx_path = child / "context.json"
        if child.is_dir() and ctx_path.exists():
            try:
                data = json.loads(ctx_path.read_text(encoding="utf-8"))
                out.append(
                    {
                        "engagement_id": data.get("engagement_id", child.name),
                        "name": data.get("name", ""),
                        "platform": data.get("platform", ""),
                        "plans_count": len(data.get("plans") or []),
                        "runs_count": len(data.get("runs") or []),
                        "updated_at": data.get("updated_at", ""),
                    }
                )
            except Exception:
                continue
    return out
