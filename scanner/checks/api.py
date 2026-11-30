"""Advanced API security checklist checks (v1.4.0, IDs 110-123).

Every request goes through the shared scope-guarded, evidence-capturing HTTP
client. Multi-user and state-changing checks require explicit engagement
authorization, an active testing window, explicit scope, two configured test
accounts and a disposable test resource. Findings carry OWASP API Security Top
10 2023 references and are only CONFIRMED when content/state proof exists.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from scanner.api.discovery import (
    api_finding, artifact_ref, bounded_request, load_spec_document,
    operations_from_observations, parse_graphql_introspection, parse_openapi,
    write_api_artifact,
)
from scanner.api.probes import (
    INJECTION_MARKERS, active_context_confirmed, graphql_query, introspection_body,
    probe_body, response_json, response_text, workflow_steps, write_exchange,
)
from scanner.checks import register
from scanner.checks.authorization import _role_headers
from scanner.context import ScanContext
from scanner.evidence.redaction import redact_text, SENSITIVE_HEADERS

FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_INTROSPECTION_SUMMARY = "schema_content_confirmed"


def _api_cfg(ctx: ScanContext):
    return getattr(ctx.config, "api", None)


def _limit(ctx: ScanContext, name: str, default: int, ceiling: int) -> int:
    value = getattr(_api_cfg(ctx), name, default)
    try:
        return max(1, min(int(value or default), ceiling))
    except (TypeError, ValueError):
        return default


def _roles(ctx: ScanContext) -> List[Tuple[str, dict]]:
    return [(str(name), dict(role)) for name, role in (ctx.engagement.roles.items() if ctx.engagement else [])]


def _two_roles(ctx: ScanContext) -> Tuple[Tuple[str, dict], Tuple[str, dict]] | None:
    roles = _roles(ctx)
    return (roles[0], roles[1]) if len(roles) >= 2 else None


def _resource_url(ctx: ScanContext) -> str:
    value = str(getattr(_api_cfg(ctx), "disposable_resource", "") or "").strip()
    if not value:
        return ""
    url = value if value.startswith(("http://", "https://")) else urljoin(ctx.target.rstrip("/") + "/", value.lstrip("/"))
    return url if ctx.allowed(url) else ""


def _marker(ctx: ScanContext) -> str:
    return str(getattr(_api_cfg(ctx), "resource_marker", "") or "").strip()


def _api_operations(ctx: ScanContext) -> List[Dict[str, Any]]:
    cached = ctx.recon.get("api_endpoints")
    if isinstance(cached, list) and cached:
        return [op for op in cached if isinstance(op, dict) and ctx.allowed(str(op.get("url", "")))]
    operations = operations_from_observations(ctx)
    ctx.recon["api_endpoints"] = operations
    return operations


def _safe_operations(ctx: ScanContext, ceiling: int = 10) -> List[Dict[str, Any]]:
    """Return read-only operations only; state-changing probes use configured resources."""
    result = []
    for op in _api_operations(ctx):
        method = str(op.get("method") or "GET").upper()
        if method not in ("GET", "HEAD", "OPTIONS"):
            continue
        url = str(op.get("url") or "")
        if not ctx.allowed(url):
            continue
        result.append(op)
        if len(result) >= ceiling:
            break
    return result


async def _body(response: Any) -> str:
    return await response_text(response)


def _status(response: Any) -> int:
    try:
        return int(getattr(response, "status_code", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _success(status: int) -> bool:
    return 200 <= status < 300


async def _role_request(ctx: ScanContext, op: Dict[str, Any], role: Optional[dict],
                        *, method: Optional[str] = None, headers: Optional[Dict[str, str]] = None,
                        json_body: Optional[Dict[str, Any]] = None,
                        params: Optional[Dict[str, str]] = None) -> Any:
    url = str(op.get("url") or "")
    extra = _role_headers(ctx, role or {}) if role is not None else {
        key: "" for key in SENSITIVE_HEADERS
    }
    if headers:
        extra.update(headers)
    return await bounded_request(
        ctx, method or str(op.get("method") or "GET"), url,
        headers=extra, json_body=json_body, params=params,
    )


def _info(ctx: ScanContext, check_id: str, *, title: str, name: str,
          description: str, url: str = "", artifact: str = "",
          category: str = "api_inventory", severity: str = "info",
          **extra: Any) -> Dict[str, Any]:
    finding = api_finding(
        category,
        type="api_spec_review" if check_id == "api_spec_review" else "api_surface",
        name=name,
        severity=severity,
        description=redact_text(description, limit=500),
        url=url or ctx.target,
        recommendation="Review the API surface against the authorized contract and hardening baseline.",
    )
    finding["check_id"] = check_id
    if artifact:
        finding["evidence_refs"] = [artifact_ref(ctx, artifact, description)]
    finding.update(extra)
    return finding


@register("api_surface_discovery", 110,
          "API surface discovery from REST/GraphQL observations",
          needs=("api", "api_authorization"), safety="P")
async def api_surface_discovery(ctx: ScanContext) -> List[Dict[str, Any]]:
    prefixes = list(getattr(_api_cfg(ctx), "api_prefixes", []) or [])
    operations = _api_operations(ctx)
    summary = {
        "operation_count": len(operations),
        "rest": sum(1 for op in operations if op.get("kind") != "graphql"),
        "graphql": sum(1 for op in operations if op.get("kind") == "graphql"),
        "methods": sorted({str(op.get("method")) for op in operations}),
        "configured_prefixes": prefixes,
        "truncated": len(operations) >= _limit(ctx, "max_operations", 25, 200),
    }
    artifact = write_api_artifact(ctx, "api_surface", summary, description="Redacted discovered API operation inventory")
    ctx.recon["api"] = summary
    return [] if not operations else [_info(
        ctx, "api_surface_discovery", title="API surface inventory",
        name=f"Discovered {len(operations)} API operation(s)",
        description=(
            f"The authorized crawl/browser observations contained {len(operations)} API operation(s) "
            f"across {len(summary['methods'])} method(s). This is reconnaissance only."
        ),
        artifact=artifact,
    )]


@register("api_spec_review", 111, "OpenAPI/Swagger contract ingestion and schema review",
          needs=("api", "api_authorization", "api_spec"), safety="P")
async def api_spec_review(ctx: ScanContext) -> List[Dict[str, Any]]:
    cfg = _api_cfg(ctx)
    findings: List[Dict[str, Any]] = []
    all_ops: List[Dict[str, Any]] = []
    summaries: List[Dict[str, Any]] = []
    seen = set()
    for source in list(getattr(cfg, "spec_paths", []) or [])[:5]:
        try:
            document, artifact = await load_spec_document(ctx, source, timeout=int(getattr(cfg, "timeout", 10)))
            operations, metadata = parse_openapi(
                document, ctx.target, max_operations=_limit(ctx, "max_operations", 25, 200)
            )
        except Exception as exc:
            ctx.record_error("api_spec_review", exc, kind="api_spec_error")
            continue
        for op in operations:
            url = str(op.get("url") or "")
            key = (url, str(op.get("method") or ""))
            if ctx.allowed(url) and key not in seen:
                seen.add(key)
                all_ops.append(op)
        metadata["source"] = redact_text(str(source), limit=300)
        summaries.append(metadata)
        findings.append(api_finding(
            "api_misconfiguration",
            type="api_spec_review",
            name="OpenAPI contract ingested for review",
            severity="info",
            description=(
                f"Parsed {metadata.get('path_count', 0)} contract path(s) from "
                f"{metadata.get('openapi') or metadata.get('swagger') or 'OpenAPI/Swagger'}."
            ),
            url=ctx.target,
            evidence_refs=[artifact_ref(ctx, artifact, "Redacted OpenAPI contract artifact")],
            recommendation="Keep contract documentation current and restrict it to authorized environments.",
            **{key: value for key, value in metadata.items() if key != "source"},
        ))
        if not metadata.get("global_security") and not metadata.get("security_schemes"):
            findings.append(api_finding(
                "api_misconfiguration",
                type="api_spec_review",
                name="No authentication scheme declared in API contract",
                severity="medium",
                description=(
                    "The reviewed contract declares no global security requirement and no "
                    "security schemes; runtime enforcement was not verified by this observation."
                ),
                url=ctx.target,
                evidence_refs=[artifact_ref(ctx, artifact, "Contract security review evidence")],
                recommendation="Declare and enforce an explicit authentication scheme for protected operations.",
                content_verified=False,
                state_verified=False,
            ))
    if all_ops:
        merged = ctx.recon.get("api_endpoints") or []
        existing = {(str(op.get("url")), str(op.get("method"))) for op in merged if isinstance(op, dict)}
        for op in all_ops:
            key = (str(op.get("url")), str(op.get("method")))
            if key not in existing:
                merged.append(op)
                existing.add(key)
        ctx.recon["api_endpoints"] = merged[:_limit(ctx, "max_operations", 25, 200)]
    ctx.recon["api_specs"] = summaries
    ctx.recon["api_spec_summaries"] = summaries
    return findings


@register("api_auth_coverage", 112, "API authentication coverage by configured role",
          needs=("api", "api_authorization", "roles"), safety="S")
async def api_auth_coverage(ctx: ScanContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    role_pair = _two_roles(ctx)
    marker = _marker(ctx)
    if not role_pair:
        ctx.record_skip("api_auth_coverage", "at least two configured roles are required")
        return []
    role_name, role = role_pair[0]
    matrix: List[Dict[str, Any]] = []
    for op in _safe_operations(ctx, ceiling=8):
        response = await _role_request(ctx, op, role)
        status = _status(response)
        if not _success(status):
            continue
        matrix.append({"url": str(op.get("url")), "method": str(op.get("method")), "role_status": status})
    ctx.recon["api_auth_matrix"] = matrix
    if not matrix:
        return []
    artifact = write_api_artifact(ctx, "api_auth_matrix", {
        "role": redact_text(role_name, limit=80), "operations": matrix,
    }, description="Redacted API authentication coverage matrix")
    unverified = [
        row for row in matrix if not _success(int(row.get("anonymous_status", 0) or 0))
    ]
    for row in matrix[:5]:
        op = {"url": row["url"], "method": row["method"]}
        anon = await _role_request(ctx, op, None)
        row["anonymous_status"] = _status(anon)
        body = await _body(anon)
        content_verified = bool(marker and marker in body)
        ref = write_exchange(
            ctx, f"api_auth_{len(findings)}", role="unauthenticated", url=row["url"],
            method=row["method"], status=row["anonymous_status"], body=body, marker=marker,
        )
        if _success(row["anonymous_status"]):
            findings.append(api_finding(
                "api_authentication",
                type="api_auth_coverage",
                name="Protected API operation accessible without authentication",
                severity="high",
                description=(
                    "An unauthenticated request returned a successful HTTP status for an "
                    "operation that succeeded for a configured test role. Content proof was "
                    + ("preserved." if content_verified else "not established; status alone is insufficient.")
                ),
                url=row["url"],
                evidence_refs=[ref, artifact_ref(ctx, artifact, "Authenticated role matrix")],
                roles_compared=[role_name, "unauthenticated"],
                unauthenticated_access_confirmed=bool(content_verified and marker),
                content_verified=content_verified,
                operation_id=str(op.get("operation_id") or ""),
                recommendation="Require and verify the authenticated identity before dispatch on every protected operation.",
            ))
    if unverified and not findings:
        ctx.notes[112] = "Authenticated operations were observed; unauthenticated status alone was not treated as proof"
    artifact2 = write_api_artifact(ctx, "api_auth_matrix_final", {
        "role": redact_text(role_name, limit=80), "operations": matrix,
    }, description="Redacted final API authentication matrix")
    ctx.recon["api_auth_matrix"] = matrix
    for finding in findings:
        finding["evidence_refs"].append(artifact_ref(ctx, artifact2, "Final authentication matrix"))
    return findings


@register("api_bola", 113, "Two-user BOLA / object-level authorization",
          needs=("api", "api_multi_user", "disposable_resource"), safety="S")
async def api_bola(ctx: ScanContext) -> List[Dict[str, Any]]:
    roles = _two_roles(ctx)
    url = _resource_url(ctx)
    marker = _marker(ctx)
    if not roles or not url:
        ctx.record_skip("api_bola", "two roles and an authorized disposable resource are required")
        return []
    (owner_name, owner), (other_name, other) = roles
    op = {"url": url, "method": "GET"}
    owner_response = await _role_request(ctx, op, owner)
    other_response = await _role_request(ctx, op, other)
    owner_body, other_body = await _body(owner_response), await _body(other_response)
    marker_confirmed = bool(
        marker and _success(_status(owner_response)) and _success(_status(other_response))
        and marker in owner_body and marker in other_body
    )
    owner_ref = write_exchange(
        ctx, "bola_owner", role=owner_name, url=url, method="GET",
        status=_status(owner_response), body=owner_body, marker=marker,
    )
    other_ref = write_exchange(
        ctx, "bola_second_user", role=other_name, url=url, method="GET",
        status=_status(other_response), body=other_body, marker=marker,
    )
    artifact = write_api_artifact(ctx, "bola_comparison", {
        "owner_status": _status(owner_response),
        "second_user_status": _status(other_response),
        "owner_marker_present": bool(marker and marker in owner_body),
        "second_user_marker_present": bool(marker and marker in other_body),
        "roles": [owner_name, other_name],
    }, description="Redacted cross-principal BOLA comparison")
    return [api_finding(
        "api_authorization",
        type="bola",
        name="Potential broken object-level authorization (two-user)",
        severity="high" if marker_confirmed else "medium",
        description=(
            "The second configured principal requested the first principal's disposable "
            "resource. "
            + ("Both responses contained the configured protected-resource marker."
               if marker_confirmed else
               "Status codes alone were not treated as proof of unauthorized object access.")
        ),
        url=url,
        evidence_refs=[owner_ref, other_ref, artifact_ref(ctx, artifact, "BOLA role comparison")],
        roles_compared=[owner_name, other_name],
        object_marker_confirmed=marker_confirmed,
        disposable_resource=url,
        recommendation="Enforce object-level authorization on every request using the authenticated principal and object owner.",
    )]


@register("api_bfla", 114, "BFLA / function-level authorization",
          needs=("api", "api_multi_user", "disposable_resource", "admin_paths"), safety="S")
async def api_bfla(ctx: ScanContext) -> List[Dict[str, Any]]:
    roles = _two_roles(ctx)
    url = _resource_url(ctx)
    marker = _marker(ctx)
    if not roles or not url:
        ctx.record_skip("api_bfla", "two roles and an authorized disposable resource are required")
        return []
    (owner_name, owner), (low_name, low) = roles
    findings: List[Dict[str, Any]] = []
    paths = list((ctx.engagement.admin_paths or [])[:5]) if ctx.engagement else []
    for index, path in enumerate(paths):
        target = path if path.startswith(("http://", "https://")) else urljoin(ctx.target.rstrip("/") + "/", str(path).lstrip("/"))
        if not ctx.allowed(target):
            continue
        op = {"url": target, "method": "GET"}
        owner_response = await _role_request(ctx, op, owner)
        low_response = await _role_request(ctx, op, low)
        owner_body, low_body = await _body(owner_response), await _body(low_response)
        content_verified = bool(
            marker and _success(_status(owner_response)) and _success(_status(low_response))
            and marker in owner_body and marker in low_body
        )
        owner_ref = write_exchange(
            ctx, f"bfla_admin_{index}", role=owner_name, url=target, method="GET",
            status=_status(owner_response), body=owner_body, marker=marker,
        )
        low_ref = write_exchange(
            ctx, f"bfla_low_{index}", role=low_name, url=target, method="GET",
            status=_status(low_response), body=low_body, marker=marker,
        )
        findings.append(api_finding(
            "api_authorization",
            type="bfla",
            name="Potential broken function-level authorization",
            severity="high" if content_verified else "medium",
            description=(
                "A lower-privilege principal was compared with an administrator principal "
                "on a configured privileged path. "
                + ("Both responses contained the configured protected-resource marker."
                   if content_verified else "HTTP status differences alone were not treated as proof.")
            ),
            url=target,
            evidence_refs=[owner_ref, low_ref],
            roles_compared=[owner_name, low_name],
            content_verified=content_verified,
            state_verified=False,
            disposable_resource=url,
            recommendation="Enforce function-level authorization independently on every privileged API operation.",
        ))
    return findings


@register("api_mass_assignment", 115, "Mass assignment / property authorization",
          needs=("api", "api_multi_user", "disposable_resource", "intrusive"), safety="I")
async def api_mass_assignment(ctx: ScanContext) -> List[Dict[str, Any]]:
    prop = str(getattr(_api_cfg(ctx), "restricted_property", "") or "").strip()
    url = _resource_url(ctx)
    marker = _marker(ctx) or "vapt-property-marker"
    if not url or not FIELD_RE.fullmatch(prop):
        ctx.record_skip("api_mass_assignment", "a safe restricted_property and disposable resource are required")
        return []
    roles = _two_roles(ctx)
    role = roles[0][1] if roles else None
    before = await _role_request(ctx, {"url": url, "method": "GET"}, role)
    before_body = await _body(before)
    write = await _role_request(
        ctx, {"url": url, "method": "PATCH"}, role,
        json_body=probe_body([prop], marker, property_name=prop),
    )
    after = await _role_request(ctx, {"url": url, "method": "GET"}, role)
    after_body = await _body(after)
    state_verified = bool(
        marker in after_body and marker not in before_body and _success(_status(write))
    )
    artifact = write_api_artifact(ctx, "mass_assignment", {
        "property": prop,
        "write_status": _status(write),
        "before_marker_present": marker in before_body,
        "after_marker_present": marker in after_body,
        "state_verified": state_verified,
    }, description="Redacted mass-assignment state comparison")
    return [api_finding(
        "api_property_authorization",
        type="mass_assignment",
        name="Possible mass assignment on disposable resource",
        severity="high" if state_verified else "medium",
        description=(
            "A single benign test value was submitted for a configured restricted property "
            "and the disposable resource state was compared. "
            + ("The value was persisted after the write." if state_verified else
               "Persistence was not verified; status code alone is insufficient.")
        ),
        url=url,
        evidence_refs=[artifact_ref(ctx, artifact, "Mass-assignment comparison")],
        payload=marker,
        state_verified=state_verified,
        disposable_resource=url,
        restricted_property=prop,
        recommendation="Bind only an explicit allow-list of client-writable properties and derive privileged fields server-side.",
    )]


@register("api_injection", 116, "Safe API injection probes (JSON/query/header)",
          needs=("api", "api_authorization"), safety="S")
async def api_injection(ctx: ScanContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    marker = f"{INJECTION_MARKERS[0]}-{ctx.scan_id or 'probe'}"
    operations = _safe_operations(ctx, ceiling=6)
    for index, op in enumerate(operations[:6]):
        url = str(op.get("url") or "")
        method = str(op.get("method") or "GET").upper()
        if method == "GET":
            params = {str((op.get("parameters") or ["vapt_probe"])[0]): marker}
            response = await _role_request(ctx, op, None, params=params)
        else:
            body = probe_body(op.get("body_properties") or [], marker)
            response = await _role_request(ctx, op, None, method="POST", json_body=body)
        text = await _body(response)
        if marker not in text:
            continue
        header_response = await _role_request(
            ctx, op, None, headers={"X-Vapt-Probe": marker}
        )
        header_text = await _body(header_response)
        active = active_context_confirmed(text, marker) or active_context_confirmed(header_text, marker)
        ref = write_exchange(
            ctx, f"api_injection_{index}", role="unauthenticated", url=url,
            method=method, status=_status(response), body=text, marker=marker,
        )
        findings.append(api_finding(
            "api_injection",
            type="api_injection",
            name="Benign API marker reflected by endpoint",
            severity="medium" if active else "low",
            description=(
                "A benign non-command marker was reflected in an API response. "
                + ("An active output context was observed." if active else
                   "No active interpreter/browser context was proven.")
            ),
            url=url,
            evidence_refs=[ref],
            payload=marker,
            active_context_confirmed=active,
            operation_id=str(op.get("operation_id") or ""),
            recommendation="Validate and context-encode all API input and avoid dangerous output contexts.",
        ))
    return findings


@register("api_rate_limit", 117, "Bounded API rate-limit observation",
          needs=("api", "api_authorization"), safety="S")
async def api_rate_limit(ctx: ScanContext) -> List[Dict[str, Any]]:
    url = _resource_url(ctx) or ctx.target
    if not ctx.allowed(url):
        return []
    samples = _limit(ctx, "rate_limit_samples", 5, 20)
    statuses: List[int] = []
    for _ in range(samples):
        response = await bounded_request(ctx, "GET", url)
        statuses.append(_status(response))
        if response is not None:
            await _body(response)
    artifact = write_api_artifact(ctx, "api_rate_limit", {
        "url": redact_text(url, limit=500),
        "client_paced_samples": samples,
        "status_codes": statuses,
        "server_threshold_known": False,
    }, description="Redacted client-paced API rate-limit observation")
    return [api_finding(
        "api_resource_consumption",
        type="api_rate_limit",
        name="Bounded API throttling observation",
        severity="low",
        description=(
            f"A client-paced burst of {samples} request(s) produced status codes "
            f"{statuses}. No server-side threshold was configured or inferred."
        ),
        url=url,
        evidence_refs=[artifact_ref(ctx, artifact, "Rate-limit observation")],
        recommendation="Configure per-principal and per-operation quotas with explicit 429 responses.",
    )]


@register("api_graphql_introspection", 118, "GraphQL introspection exposure",
          needs=("graphql", "api_authorization"), safety="P")
async def api_graphql_introspection(ctx: ScanContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    endpoints = list(getattr(_api_cfg(ctx), "graphql_endpoints", []) or [])[:3]
    for index, endpoint in enumerate(endpoints):
        url = endpoint if endpoint.startswith(("http://", "https://")) else urljoin(ctx.target.rstrip("/") + "/", str(endpoint).lstrip("/"))
        if not ctx.allowed(url):
            continue
        response = await bounded_request(
            ctx, "POST", url, headers={"Content-Type": "application/json"},
            json_body=introspection_body(),
        )
        payload = await response_json(response)
        summary = parse_graphql_introspection(payload)
        artifact = write_api_artifact(ctx, f"graphql_introspection_{index}", {
            "endpoint": redact_text(url, limit=500),
            "status": _status(response),
            "summary": summary,
        }, description="Redacted GraphQL introspection response summary")
        ctx.recon.setdefault("api_graphql", {})["introspection"] = summary
        schema_confirmed = bool(summary.get(_INTROSPECTION_SUMMARY))
        finding = api_finding(
            "api_inventory",
            type="graphql_introspection",
            name="GraphQL introspection response observed" if schema_confirmed else "GraphQL introspection probe inconclusive",
            severity="medium" if schema_confirmed else "low",
            description=(
                f"Introspection returned {len(summary.get('types') or [])} type(s) and "
                f"{len(summary.get('fields') or [])} field(s)."
                if schema_confirmed else
                "The introspection probe did not return usable schema content; status alone is not proof."
            ),
            url=url,
            evidence_refs=[artifact_ref(ctx, artifact, "GraphQL introspection evidence")],
        )
        finding.update(summary)
        finding["schema_content_confirmed"] = schema_confirmed
        findings.append(finding)
    return findings


@register("api_graphql_complexity", 119,
          "Bounded GraphQL depth/batch/complexity probes",
          needs=("graphql", "api_authorization", "disposable_resource"), safety="S")
async def api_graphql_complexity(ctx: ScanContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    endpoints = list(getattr(_api_cfg(ctx), "graphql_endpoints", []) or [])[:2]
    for index, endpoint in enumerate(endpoints):
        url = endpoint if endpoint.startswith(("http://", "https://")) else urljoin(ctx.target.rstrip("/") + "/", str(endpoint).lstrip("/"))
        if not ctx.allowed(url):
            continue
        result: List[Dict[str, Any]] = []
        for label, body in (
            ("single", graphql_query("{ __typename }")),
            ("depth_two", graphql_query("{ __schema { queryType { name } } }")),
            ("batch_two", [graphql_query("{ __typename }"), graphql_query("{ __typename }")]),
        ):
            response = await bounded_request(
                ctx, "POST", url, headers={"Content-Type": "application/json"}, json_body=body,
            )
            result.append({"probe": label, "status": _status(response), "body_excerpt": redact_text(await _body(response), limit=500)})
        artifact = write_api_artifact(ctx, f"graphql_complexity_{index}", {
            "endpoint": redact_text(url, limit=500), "probes": result,
        }, description="Redacted bounded GraphQL complexity probe")
        findings.append(api_finding(
            "api_resource_consumption",
            type="graphql_complexity",
            name="Bounded GraphQL complexity comparison",
            severity="low",
            description="Three fixed low-cost GraphQL requests were compared; no resource-exhaustion query was sent.",
            url=url,
            evidence_refs=[artifact_ref(ctx, artifact, "GraphQL bounded probe evidence")],
            recommendation="Apply query depth, complexity and batch-size limits per authenticated principal.",
        ))
    return findings


@register("api_graphql_authz", 120, "GraphQL field/object authorization",
          needs=("graphql", "api_multi_user", "disposable_resource"), safety="S")
async def api_graphql_authz(ctx: ScanContext) -> List[Dict[str, Any]]:
    roles = _two_roles(ctx)
    field = str(getattr(_api_cfg(ctx), "restricted_property", "") or "").strip()
    marker = _marker(ctx) or "vapt-graphql-marker"
    if not roles or not FIELD_RE.fullmatch(field):
        ctx.record_skip("api_graphql_authz", "two roles and a valid restricted GraphQL field are required")
        return []
    (owner_name, owner), (other_name, other) = roles
    findings: List[Dict[str, Any]] = []
    body = graphql_query(f"{{ {field} }}")
    for index, endpoint in enumerate(list(getattr(_api_cfg(ctx), "graphql_endpoints", []) or [])[:2]):
        url = endpoint if endpoint.startswith(("http://", "https://")) else urljoin(ctx.target.rstrip("/") + "/", str(endpoint).lstrip("/"))
        if not ctx.allowed(url):
            continue
        responses = []
        refs = []
        for role_name, role in ((owner_name, owner), (other_name, other)):
            response = await _role_request(
                ctx, {"url": url, "method": "POST"}, role,
                headers={"Content-Type": "application/json"}, json_body=body,
            )
            text = await _body(response)
            responses.append({"role": role_name, "status": _status(response)})
            refs.append(write_exchange(
                ctx, f"graphql_authz_{index}_{len(refs)}", role=role_name, url=url,
                method="POST", status=_status(response), body=text, marker=marker,
            ))
        content_verified = bool(
            marker in (await _body(await _role_request(
                ctx, {"url": url, "method": "POST"}, other,
                headers={"Content-Type": "application/json"}, json_body=body,
            )))
        )
        findings.append(api_finding(
            "api_authorization",
            type="graphql_authz",
            name="GraphQL field authorization comparison",
            severity="high" if content_verified else "medium",
            description=(
                "Two configured principals queried the same restricted GraphQL field. "
                + ("The second principal's response contained the configured protected marker."
                   if content_verified else "No content-level authorization proof was established.")
            ),
            url=url,
            evidence_refs=refs,
            roles_compared=[owner_name, other_name],
            content_verified=content_verified,
            state_verified=False,
            recommendation="Authorize every GraphQL field and object using the authenticated principal before resolution.",
        ))
    return findings


@register("api_business_logic", 121, "API business-logic state verification",
          needs=("api", "api_multi_user", "disposable_resource", "workflows", "intrusive"), safety="I")
async def api_business_logic(ctx: ScanContext) -> List[Dict[str, Any]]:
    url = _resource_url(ctx)
    marker = _marker(ctx) or "vapt-flow-marker"
    roles = _two_roles(ctx)
    if not url or not roles or not ctx.engagement:
        ctx.record_skip("api_business_logic", "two roles, workflows and an authorized disposable resource are required")
        return []
    resource_path = urlparse(url).path.rstrip("/")
    findings: List[Dict[str, Any]] = []
    for name, raw_steps in list(ctx.engagement.workflows.items())[:3]:
        steps = workflow_steps(ctx.engagement, name, ctx.target)
        if not steps or len(steps) > 8:
            continue
        if any(not ctx.allowed(step["url"]) or not urlparse(step["url"]).path.startswith(resource_path) for step in steps):
            continue
        role_name, role = roles[0]
        before = await _role_request(ctx, {"url": url, "method": "GET"}, role)
        before_body = await _body(before)
        for _ in range(2):
            for step in steps:
                response = await _role_request(
                    ctx, {"url": step["url"], "method": step["method"]}, role,
                    json_body={"vapt_marker": marker} if step["method"] in ("POST", "PUT", "PATCH") else None,
                )
                await _body(response)
        after = await _role_request(ctx, {"url": url, "method": "GET"}, role)
        after_body = await _body(after)
        state_verified = bool(marker in after_body and marker not in before_body)
        artifact = write_api_artifact(ctx, f"api_business_{len(findings)}", {
            "workflow": redact_text(name, limit=80),
            "steps": [{"url": redact_text(s["url"], limit=300), "method": s["method"]} for s in steps],
            "resource": redact_text(url, limit=300),
            "before_marker_present": marker in before_body,
            "after_marker_present": marker in after_body,
            "state_verified": state_verified,
        }, description="Redacted API workflow state comparison")
        findings.append(api_finding(
            "api_business_flow",
            type="api_business_logic",
            name="Replayed business workflow state comparison",
            severity="high" if state_verified else "medium",
            description=(
                "A configured workflow was replayed twice against the disposable resource. "
                + ("The server-side state contained the test marker after replay."
                   if state_verified else "State verification did not establish a business-logic bypass.")
            ),
            url=url,
            evidence_refs=[artifact_ref(ctx, artifact, "Business workflow evidence")],
            roles_compared=[role_name],
            state_verified=state_verified,
            disposable_resource=url,
            recommendation="Bind workflow identity, order and state server-side and reject replayed or skipped steps.",
        ))
    return findings


def _tool_ref(ctx: ScanContext, result: Any, description: str) -> List[Dict[str, str]]:
    relative = str(getattr(result, "artifact_path", "") or "")
    return [artifact_ref(ctx, relative, description)] if relative else []


@register("api_schemathesis", 122, "Schemathesis schema-based API testing (optional)",
          needs=("api", "api_authorization", "schemathesis", "tool:schemathesis"), safety="A")
async def api_schemathesis(ctx: ScanContext) -> List[Dict[str, Any]]:
    cfg = _api_cfg(ctx)
    specs = list(getattr(cfg, "spec_paths", []) or [])[:1]
    if not specs:
        ctx.record_skip("api_schemathesis", "requires --api-spec")
        return []
    args = [
        "run", str(specs[0]), "--base-url", ctx.target,
        "--max-examples", "5", "--hypothesis-seed", "0", "--checks", "not a failure",
    ]
    try:
        result = await asyncio.to_thread(
            ctx.tools.run, "schemathesis", args, timeout=_limit(ctx, "tool_timeout", 120, 600)
        )
    except Exception as exc:
        ctx.record_error("api_schemathesis", exc, kind="tool_error")
        ctx.record_skip("api_schemathesis", "schemathesis execution failed")
        return []
    if not getattr(result, "ok", False) and getattr(result, "timed_out", False):
        ctx.record_timeout("api_schemathesis", f"schemathesis timed out after {getattr(cfg, 'tool_timeout', 120)}s")
        return []
    if not getattr(result, "artifact_path", ""):
        ctx.record_skip("api_schemathesis", getattr(result, "error", "") or "no schemathesis artifact")
        return []
    return [api_finding(
        "api_tool_finding",
        type="schemathesis_finding",
        name="Schemathesis API test output requires review",
        severity="medium",
        description="Optional Schemathesis output was preserved with a bounded example count; no tool claim was treated as confirmation.",
        url=ctx.target,
        evidence_refs=_tool_ref(ctx, result, "Schemathesis run artifact"),
        tool="schemathesis",
        tool_version=str(getattr(result, "version", "") or ""),
        recommendation="Reproduce each Schemathesis report against the authorized disposable API before accepting it.",
    )]


@register("api_zap", 123, "OWASP ZAP API testing (optional)",
          needs=("api", "api_authorization", "zap", "tool:zap"), safety="A")
async def api_zap(ctx: ScanContext) -> List[Dict[str, Any]]:
    cfg = _api_cfg(ctx)
    specs = list(getattr(cfg, "spec_paths", []) or [])[:1]
    if not specs:
        ctx.record_skip("api_zap", "requires --api-spec")
        return []
    args = ["-t", str(specs[0]), "-f", "openapi", "-I"]
    try:
        result = await asyncio.to_thread(
            ctx.tools.run, "zap", args, timeout=_limit(ctx, "tool_timeout", 120, 600)
        )
    except Exception as exc:
        ctx.record_error("api_zap", exc, kind="tool_error")
        ctx.record_skip("api_zap", "ZAP execution failed")
        return []
    if getattr(result, "timed_out", False):
        ctx.record_timeout("api_zap", f"ZAP timed out after {getattr(cfg, 'tool_timeout', 120)}s")
        return []
    if not getattr(result, "artifact_path", ""):
        ctx.record_skip("api_zap", getattr(result, "error", "") or "no ZAP artifact")
        return []
    return [api_finding(
        "api_tool_finding",
        type="zap_api_finding",
        name="OWASP ZAP API output requires review",
        severity="medium",
        description="Optional OWASP ZAP output was preserved; alerts remain manual until independently reproduced.",
        url=ctx.target,
        evidence_refs=_tool_ref(ctx, result, "OWASP ZAP run artifact"),
        tool="zap",
        tool_version=str(getattr(result, "version", "") or ""),
        recommendation="Reproduce each ZAP alert against the authorized disposable API before accepting it.",
    )]
