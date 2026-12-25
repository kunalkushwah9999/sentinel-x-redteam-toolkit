"""Loopback-only API baseline checks (`HEAD`/`GET` parity, JSON `Content-Type`/`nosniff`, GraphQL presence).

Strictly restricted to `mode == 'self-hosted-lab'` and loopback hosts (`127.0.0.1`, `::1`,
`localhost`) via `LocalLabHttpClient`. Sends zero queries, zero mutations, and zero payloads.
"""

from __future__ import annotations

from urllib.parse import urljoin

from sxrt import __version__
from sxrt.engine.http_models import HttpRequest
from sxrt.engine.local_lab_client import LocalLabHttpClient
from sxrt.engine.scope_guard import ScopeGuard, ScopeViolationError
from sxrt.models import Finding, SecurityReport, utc_now_iso
from sxrt.programs.program_config import ProgramConfig

TOOL_NAME = "lab_api_baseline"
GQL_PRESENCE_PATHS = ("/graphql", "/graphiql", "/api/graphql")


def run_lab_api_baseline(
    program: ProgramConfig,
    base_url: str,
    *,
    paths: list[str] | None = None,
    verify_tls: bool = True,
) -> SecurityReport:
    started = utc_now_iso()
    guard = ScopeGuard(program)
    client = LocalLabHttpClient(guard, verify_tls=verify_tls)
    target_paths = paths or ["/"]
    findings: list[Finding] = []
    errors: list[str] = []

    for rel in target_paths:
        url = urljoin(base_url.rstrip("/") + "/", rel.lstrip("/")) if rel != "/" else base_url
        try:
            g = client.send(HttpRequest("GET", url))
            h = client.send(HttpRequest("HEAD", url))
            if g.status != h.status and h.status != 405:
                findings.append(
                    Finding(
                        "LABAPI-HEAD-GET-PARITY",
                        f"GET ({g.status}) and HEAD ({h.status}) returned different status codes",
                        "info",
                        "needs_manual_verification",
                        url,
                        "Inconsistent GET vs HEAD status handling may indicate route-handler drift.",
                        "Ensure HEAD shares authorization and routing semantics with GET.",
                        None,
                        "medium",
                        TOOL_NAME,
                        detection_method="loopback-get-head-parity",
                        vuln_class="HTTP Method Consistency",
                        evidence={"get_status": g.status, "head_status": h.status},
                    )
                )
            ct = g.header("content-type").lower()
            if g.body_preview.lstrip().startswith(("{", "[")) and "json" not in ct:
                findings.append(
                    Finding(
                        "LABAPI-JSON-CONTENT-TYPE",
                        "JSON-like response lacks application/json Content-Type header",
                        "low",
                        "lab_verified",
                        url,
                        f"Observed Content-Type: {ct or '(missing)'}.",
                        "Set `Content-Type: application/json; charset=utf-8` on JSON API responses.",
                        "CWE-436",
                        "medium",
                        TOOL_NAME,
                        detection_method="loopback-get-content-type",
                        vuln_class="Content-Type Hygiene",
                        evidence={"content_type": ct or None},
                    )
                )
            if "json" in ct and g.header("x-content-type-options").lower() != "nosniff":
                findings.append(
                    Finding(
                        "LABAPI-JSON-MISSING-NOSNIFF",
                        "JSON API response omits X-Content-Type-Options: nosniff",
                        "low",
                        "lab_verified",
                        url,
                        "Missing nosniff allows legacy MIME-sniffing ambiguity.",
                        "Set `X-Content-Type-Options: nosniff` on API responses.",
                        "CWE-693",
                        "high",
                        TOOL_NAME,
                        detection_method="loopback-get-header-inspection",
                        vuln_class="Security Headers",
                    )
                )
        except ScopeViolationError as exc:
            errors.append(f"Scope blocked {url}: {exc}")
        except Exception as exc:
            errors.append(f"Request error {url}: {exc}")

    for gp in GQL_PRESENCE_PATHS:
        gurl = urljoin(base_url.rstrip("/") + "/", gp.lstrip("/"))
        try:
            resp = client.send(HttpRequest("GET", gurl))
            if resp.status == 200 and ("graphql" in resp.body_preview.lower() or "graphiql" in resp.body_preview.lower()):
                findings.append(
                    Finding(
                        "LABAPI-GRAPHQL-UI-PRESENT",
                        f"GraphQL/GraphiQL endpoint responded 200 to plain GET at {gp}",
                        "low",
                        "lab_verified",
                        gurl,
                        "Plain GET returned GraphQL/GraphiQL content (no queries or introspection sent).",
                        "Disable GraphiQL/playground UI in production and enforce auth and query limits.",
                        "CWE-200",
                        "high",
                        TOOL_NAME,
                        detection_method="loopback-get-presence-check",
                        vuln_class="API Endpoint Exposure",
                    )
                )
        except ScopeViolationError:
            continue
        except Exception as exc:
            errors.append(f"GraphQL presence check error {gurl}: {exc}")

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="self-hosted-lab-loopback-api",
        target=base_url.split("?", 1)[0],
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "requests_sent": guard.requests_used,
            "loopback_only_enforced": True,
            "audit_decisions_count": len(guard.decisions),
        },
        limitations=[
            "Strictly loopback-only (127.0.0.1 / ::1 / localhost) safe GET/HEAD baseline checks.",
            "Sends zero GraphQL queries/mutations, zero payloads, and zero external requests.",
        ],
        errors=errors,
    )
