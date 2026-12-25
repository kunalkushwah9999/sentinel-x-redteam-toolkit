"""Typed HTTP request/response models with automatic header/cookie redaction."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: ("<REDACTED>" if k.lower() in SENSITIVE_HEADER_NAMES else v)
        for k, v in headers.items()
    }


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.method = self.method.upper().strip()

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url.split("?", 1)[0],
            "headers": redact_headers(self.headers),
        }


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    body_preview: str
    body_length: int
    elapsed_ms: float

    def header(self, name: str) -> str:
        nl = name.lower()
        for k, v in self.headers.items():
            if k.lower() == nl:
                return v
        return ""

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "url": self.url.split("?", 1)[0],
            "status": self.status,
            "headers": redact_headers(self.headers),
            "set_cookie_count": len(self.set_cookies),
            "body_length": self.body_length,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }
