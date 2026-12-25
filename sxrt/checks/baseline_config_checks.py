"""Loopback-only baseline security-configuration checks (zero payloads, zero external requests).

Checks security headers, cookie flags (values discarded), CORS headers, Cache-Control on
auth-named routes, redirect scope hygiene (without following external redirects), safe
OPTIONS method advertisements, and optional OpenAPI/Swagger doc exposure on local labs.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urljoin

from sxrt import __version__
from sxrt.analysis.headers_cookies_tls_baseline import _assess_cookies, _assess_headers
from sxrt.engine.http_models import HttpRequest
from sxrt.engine.local_lab_client import LocalLabHttpClient
from sxrt.engine.scope_guard import ScopeGuard, ScopeViolationError
from sxrt.models import Finding, SecurityReport, utc_now_iso
from sxrt.programs.program_config import ProgramConfig

TOOL_NAME = "baseline_config_checks"
AUTH_PATH_RE = re.compile(r"/(login|auth|token|session|me|profile|account|admin|user)", re.I)
DOC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs")


def run_local_lab_baseline(
    program: ProgramConfig,
    base_url: str,
    *,
    paths: list[str] | None = None,
    check_api_docs: bool = True,
    check_options: bool = True,
    verify_tls: bool = True,
) -> SecurityReport:
    started = utc_now_iso()
    guard = ScopeGuard(program)
    client = LocalLabHttpClient(guard, verify_tls=verify_tls)
    target_paths = paths or ["/"]
    findings: list[Finding] = []
    errors: list[str] = []
    checked_urls: list[str] = []

    for rel in target_paths:
        url = urljoin(base_url.rstrip("/") + "/", rel.lstrip("/")) if rel != "/" else base_url
        try:
            resp = client.send(HttpRequest("GET", url))
            checked_urls.append(url.split("?", 1)[0])
            hdr_lower = {k.lower(): v for k, v in resp.headers.items()}
            is_https = url.lower().startswith("https://")

            for f in _assess_headers(hdr_lower, url, is_https):
                f.source_tool = TOOL_NAME
                f.detection_method = "loopback-get-header-inspection"
                f.vuln_class = "Security Misconfiguration"
                f.status = "lab_verified" if f.status == "verified" else "needs_manual_verification"
                f.reproduction_steps = [f"Send GET {url.split('?', 1)[0]} to the local lab and inspect response headers."]
                findings.append(f)

            for f in _assess_cookies(resp.set_cookies, url, is_https):
                f.source_tool = TOOL_NAME
                f.detection_method = "loopback-set-cookie-flag-inspection"
                f.vuln_class = "Session Management"
                f.status = "lab_verified" if f.status == "verified" else "needs_manual_verification"
                f.reproduction_steps = [f"Send GET {url.split('?', 1)[0]} to the local lab and inspect Set-Cookie flags."]
                findings.append(f)

            if AUTH_PATH_RE.search(url) and 200 <= resp.status < 300:
                cc = hdr_lower.get("cache-control", "").lower()
                if "no-store" not in cc and "private" not in cc:
                    findings.append(
                        Finding(
                            "LAB-AUTH-CACHE-CONTROL",
                            "Auth-named endpoint omits private/no-store Cache-Control",
                            "low",
                            "needs_manual_verification",
                            url,
                            "Local lab returned 2xx without `Cache-Control: no-store` or `private`.",
                            "Set `Cache-Control: no-store` on authenticated or user-specific responses.",
                            "CWE-524",
                            "medium",
                            TOOL_NAME,
                            detection_method="loopback-get-header-inspection",
                            vuln_class="Cache Configuration",
                            reproduction_steps=[f"Send GET {url.split('?', 1)[0]} and inspect Cache-Control header."],
                            false_positive_notes="Public login pages may intentionally be cacheable if containing no session/CSRF tokens.",
                        )
                    )

            if 300 <= resp.status < 400 and hdr_lower.get("location"):
                loc = hdr_lower["location"]
                try:
                    guard.validate_redirect(url, loc, "GET")
                except ScopeViolationError as exc:
                    findings.append(
                        Finding(
                            "LAB-REDIRECT-OUT-OF-SCOPE",
                            "Redirect Location points outside approved lab scope (not followed)",
                            "medium",
                            "needs_manual_verification",
                            url,
                            f"Response redirected ({resp.status}) to blocked target: {exc}. Redirect was NOT followed.",
                            "Verify redirect target allowlisting and confirm whether redirect is intentionally external.",
                            "CWE-601",
                            "medium",
                            TOOL_NAME,
                            evidence={"status": resp.status, "followed": False},
                            detection_method="loopback-redirect-header-check",
                            vuln_class="Redirect Handling",
                            reproduction_steps=[f"Send GET {url.split('?', 1)[0]} without following redirects and inspect Location header."],
                            false_positive_notes="SSO/IdP login redirects to trusted domains can be intentional.",
                        )
                    )

            if resp.status >= 500:
                findings.append(
                    Finding(
                        "LAB-SERVER-ERROR",
                        f"Local lab returned HTTP {resp.status} on baseline GET",
                        "info",
                        "needs_manual_verification",
                        url,
                        "Server error observed on plain GET (never treated as SQLi or injection).",
                        "Inspect local lab logs for unhandled exceptions or misconfigured routes.",
                        None,
                        "high",
                        TOOL_NAME,
                        detection_method="loopback-get-status-check",
                        vuln_class="Error Handling",
                        false_positive_notes="Transient startup or missing fixture errors are common in local labs.",
                    )
                )

            if check_options:
                oresp = client.send(HttpRequest("OPTIONS", url))
                allow = oresp.header("allow")
                risky = [m for m in ("TRACE", "PUT", "DELETE") if m in allow.upper()]
                if risky:
                    findings.append(
                        Finding(
                            "LAB-OPTIONS-ALLOW-METHODS",
                            f"OPTIONS advertises potentially sensitive methods: {risky}",
                            "info",
                            "needs_manual_verification",
                            url,
                            f"Allow header reported: {allow}. No non-safe methods were sent.",
                            "Disable unused HTTP methods (`TRACE`) and enforce authz on state-changing methods.",
                            "CWE-749",
                            "low",
                            TOOL_NAME,
                            detection_method="loopback-options-header-check",
                            vuln_class="HTTP Method Configuration",
                            false_positive_notes="REST endpoints commonly advertise PUT/DELETE legitimately when authenticated.",
                        )
                    )
        except ScopeViolationError as exc:
            errors.append(f"Scope blocked {url}: {exc}")
        except Exception as exc:
            errors.append(f"Request error {url}: {exc}")

    if check_api_docs:
        for dp in DOC_PATHS:
            doc_url = urljoin(base_url.rstrip("/") + "/", dp.lstrip("/"))
            try:
                dresp = client.send(HttpRequest("GET", doc_url))
                if dresp.status == 200 and ("openapi" in dresp.body_preview.lower() or "swagger" in dresp.body_preview.lower()):
                    try:
                        parsed = json.loads(dresp.body_preview)
                        is_spec = isinstance(parsed, dict) and ("openapi" in parsed or "swagger" in parsed)
                    except json.JSONDecodeError:
                        is_spec = True
                    if is_spec:
                        findings.append(
                            Finding(
                                "LAB-EXPOSED-API-DOCS",
                                f"Unauthenticated API specification exposed at {dp}",
                                "low",
                                "lab_verified",
                                doc_url,
                                "Local lab served an OpenAPI/Swagger JSON document without authentication.",
                                "Decide whether API documentation is intentionally public; restrict in production if internal.",
                                "CWE-200",
                                "high",
                                TOOL_NAME,
                                detection_method="loopback-get-doc-check",
                                vuln_class="API Documentation Exposure",
                                reproduction_steps=[f"Send GET {doc_url} without auth headers."],
                                false_positive_notes="Public developer APIs intentionally expose OpenAPI documentation.",
                            )
                        )
            except ScopeViolationError:
                continue
            except Exception as exc:
                errors.append(f"API doc check error {doc_url}: {exc}")

    return SecurityReport(
        tool=TOOL_NAME,
        version=__version__,
        mode="self-hosted-lab-loopback",
        target=base_url.split("?", 1)[0],
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "requests_sent": guard.requests_used,
            "checked_urls": checked_urls,
            "audit_decisions_count": len(guard.decisions),
            "audit_decisions": [d.to_dict() for d in guard.decisions],
            "loopback_only_enforced": True,
        },
        limitations=[
            "Strictly loopback-only (127.0.0.1 / ::1 / localhost) safe GET/HEAD/OPTIONS baseline checks.",
            "Zero attack payloads, zero reflection probing, zero open-redirect probing, zero IDOR/BOLA probing.",
            "Does not follow redirects; cookie values and sensitive headers are discarded.",
        ],
        errors=errors,
    )
