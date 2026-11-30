"""Browser-assisted checklist checks (v1.3.0, IDs 106-109).

Playwright/Katana complement the original HTTP crawler. Every navigation and
network request is scope-checked inside the browser runner; discovered
third-party hosts are recorded as reconnaissance only and are never scanned.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from scanner.browser.endpoints import summarize, endpoints_from_events, to_records
from scanner.browser.evidence import (
    attach_evidence, write_browser_artifact,
)
from scanner.browser.katana import (
    katana_available, katana_install_hint, run_katana,
)
from scanner.browser.models import BrowserEvent
from scanner.browser.playwright_runner import (
    playwright_available, playwright_install_hint, run_browser_session,
)
from scanner.browser.scope import browser_allowed
from scanner.checks import register
from scanner.context import ScanContext
from scanner.validation.status import NOT_TESTED


def _seed_urls(ctx: ScanContext, limit: int = 10) -> List[str]:
    seeds = [ctx.target] + list(ctx.urls or [])
    result: List[str] = []
    for url in seeds:
        if browser_allowed(url, ctx) and url not in result:
            result.append(url)
        if len(result) >= limit:
            break
    return result


async def _ensure_session(ctx: ScanContext, check_id: str, *, xss: bool = False) -> Dict[str, Any]:
    """Run (or reuse) a browser session, caching it in shared recon state."""
    key = "browser_session_xss" if xss else "browser_session"
    if key not in ctx.recon:
        if not playwright_available():
            session: Dict[str, Any] = {
                "available": False,
                "reason": playwright_install_hint(),
                "events": [], "visited": [], "proof": None,
                "versions": {}, "third_party": [], "errors": [],
            }
        else:
            role = None
            if getattr(ctx.config.browser, "authenticated", False) and ctx.engagement:
                role = ctx.engagement.browser_role
            session = await run_browser_session(
                ctx, _seed_urls(ctx), xss=xss, role=role,
                crawl=bool(ctx.config.browser.enabled),
            )
        ctx.recon[key] = session
    session = ctx.recon[key]
    if not session.get("available"):
        ctx.record_skip(
            check_id,
            session.get("reason") or "browser session unavailable",
        )
    if session.get("versions"):
        existing = ctx.recon.setdefault("browser_versions", {})
        existing.update(session["versions"])
    if session.get("third_party"):
        ctx.recon["browser_third_party"] = sorted(set(
            list(ctx.recon.get("browser_third_party", [])) + session["third_party"]
        ))
    for error in session.get("errors", []):
        ctx.record_error("browser", error, kind="browser_session_error")
    return session


def _versions(session: Dict[str, Any]) -> Dict[str, str]:
    return session.get("versions") or {}


def _info_finding(name: str, description: str, *, versions: Dict[str, str],
                  artifact: str, ctx: ScanContext, **extra: Any) -> Dict[str, Any]:
    finding: Dict[str, Any] = {
        "type": "browser_recon",
        "name": name,
        "severity": "info",
        "description": description,
        "url": ctx.target,
        "category": "browser",
        "tool": "playwright",
        "tool_version": versions.get("playwright", ""),
        "browser_version": versions.get("browser", ""),
        "validation_status": NOT_TESTED,
        "confidence": 90,
    }
    finding.update(extra)
    return attach_evidence(finding, ctx, artifact, description)


@register("browser_crawl", 106, "Browser-assisted crawling (Playwright/Chromium)",
          needs=("engagement", "browser_authorization", "browser"), safety="P")
async def browser_crawl(ctx: ScanContext):
    if not ctx.config.browser.enabled:
        ctx.record_skip("browser_crawl", "browser crawling requires --browser")
        return []
    session = await _ensure_session(ctx, "browser_crawl")
    if not session.get("available"):
        return []
    visited = session.get("visited") or []
    versions = _versions(session)
    artifact = write_browser_artifact(ctx, "crawl_session", {
        "visited": visited,
        "versions": versions,
        "third_party": session.get("third_party", []),
        "errors": session.get("errors", []),
    })
    ctx.recon["browser"] = {
        "visited": visited,
        "versions": versions,
        "third_party": session.get("third_party", []),
    }
    ctx.urls = list(dict.fromkeys(list(ctx.urls) + visited))
    if not visited:
        ctx.notes[106] = "Browser session started but no in-scope pages were visited"
        return []
    return [_info_finding(
        f"Browser crawl visited {len(visited)} in-scope page(s)",
        (
            f"Playwright/Chromium visited {len(visited)} authorized page(s). "
            f"Third-party hosts were blocked and were not scanned. "
            f"Playwright {versions.get('playwright', 'unknown')}, "
            f"browser {versions.get('browser', 'unknown')}."
        ),
        versions=versions, artifact=artifact, ctx=ctx,
        affected_urls=visited,
    )]


@register("browser_endpoint_discovery", 107,
          "JS/SPA endpoint discovery (REST/GraphQL/WebSocket/XHR/Fetch)",
          needs=("engagement", "browser_authorization", "browser"), safety="P")
async def browser_endpoint_discovery(ctx: ScanContext):
    if not ctx.config.browser.enabled:
        ctx.record_skip("browser_endpoint_discovery", "browser crawling requires --browser")
        return []
    session = await _ensure_session(ctx, "browser_endpoint_discovery")
    if not session.get("available"):
        return []
    events = []
    for row in session.get("events", []):
        try:
            events.append(BrowserEvent(**row))
        except TypeError:
            continue
    endpoints = endpoints_from_events(events, ctx)
    records = to_records(endpoints)
    summary = summarize(endpoints)
    versions = _versions(session)
    ctx.recon["browser_endpoints"] = records
    ctx.recon["browser_endpoint_summary"] = summary
    ctx.recon["browser_events"] = session.get("events", [])
    artifact = write_browser_artifact(ctx, "endpoints", {
        "endpoints": records, "summary": summary,
        "third_party": session.get("third_party", []),
        "versions": versions,
    })
    if not records:
        ctx.notes[107] = "No JS/SPA endpoints were observed in the browser session"
        return []

    findings = [_info_finding(
        f"Discovered {len(records)} browser-observed endpoint(s)",
        (
            "Browser traffic surfaced "
            + ", ".join(f"{count} {kind}" for kind, count in summary.items())
            + " endpoint(s). REST, GraphQL, WebSocket, XHR and Fetch observations "
              "are reconnaissance only and require manual security review."
        ),
        versions=versions, artifact=artifact, ctx=ctx,
        endpoint_summary=summary,
    )]
    sensitive = [item for item in records if item["kind"] in ("graphql", "websocket")]
    if sensitive:
        findings.append(_info_finding(
            f"{len(sensitive)} GraphQL/WebSocket endpoint(s) require review",
            "GraphQL and WebSocket interfaces were observed in browser traffic; "
            "authorization, input validation and rate limiting were not tested.",
            versions=versions, artifact=artifact, ctx=ctx,
            validation_status=NOT_TESTED,
            endpoints=[item["url"] for item in sensitive[:20]],
            recommendation="Review GraphQL/WebSocket authorization and input validation manually.",
        ))
    return findings


@register("katana_crawl", 108, "Katana JS-aware crawling (complementary)",
          needs=("engagement", "browser_authorization", "katana", "tool:katana"), safety="A")
async def katana_crawl(ctx: ScanContext):
    if not ctx.config.browser.katana:
        ctx.record_skip("katana_crawl", "Katana crawling requires --katana")
        return []
    if not katana_available(ctx):
        ctx.record_skip("katana_crawl", f"Katana unavailable: {katana_install_hint(ctx)}")
        return []
    result = await run_katana(ctx, _seed_urls(ctx, limit=5))
    ctx.recon["katana"] = result
    if result.get("third_party"):
        ctx.recon["browser_third_party"] = sorted(set(
            list(ctx.recon.get("browser_third_party", [])) + result["third_party"]
        ))
    records = result.get("endpoints", [])
    if records:
        merged = list(ctx.recon.get("browser_endpoints", []))
        seen = {json.dumps(item, sort_keys=True, default=str) for item in merged}
        for item in records:
            key = json.dumps(item, sort_keys=True, default=str)
            if key not in seen:
                seen.add(key)
                merged.append(item)
        ctx.recon["browser_endpoints"] = merged
    artifact = write_browser_artifact(ctx, "katana", result)
    versions = result.get("versions", {})
    successful = [run for run in result.get("runs", []) if run.get("ok")]
    if not successful or not records:
        ctx.notes[108] = (
            "Katana produced no successful in-scope crawl results"
            if not successful else "Katana found no in-scope endpoints"
        )
        return []
    return [_info_finding(
        f"Katana discovered {len(records)} in-scope endpoint(s)",
        (
            "Katana JS-aware crawling was run alongside (not instead of) the "
            "built-in crawler. Only in-scope URLs were crawled; third-party "
            "results were excluded. "
            f"Katana version: {versions.get('katana', 'unknown')}."
        ),
        versions=versions, artifact=artifact, ctx=ctx,
        tool="katana",
        endpoint_summary=result.get("summary", {}),
    )]


@register("browser_dom_xss", 109, "Runtime DOM XSS verification in browser",
          needs=("engagement", "browser_authorization", "browser_js",
                 "browser_js_execution"), safety="A")
async def browser_dom_xss(ctx: ScanContext):
    if not ctx.config.browser.js_execution:
        ctx.record_skip("browser_dom_xss", "browser JS payload execution requires --browser-js")
        return []
    session = await _ensure_session(ctx, "browser_dom_xss", xss=True)
    if not session.get("available"):
        return []
    proof = session.get("proof") or {}
    versions = _versions(session)
    if not proof.get("executed") or not proof.get("confirmed"):
        ctx.notes[109] = (
            "No browser-executed XSS proof was observed; reflection "
            "without runtime execution stays manual"
        )
        return []
    artifact = write_browser_artifact(ctx, "dom_xss_proof", proof)
    dom_origin = bool(proof.get("source_to_sink"))
    finding: Dict[str, Any] = {
        "type": "dom_xss" if dom_origin else "browser_confirmed_xss",
        "name": (
            "DOM XSS source-to-sink execution in browser context" if dom_origin
            else "Browser-confirmed XSS (DOM origin not established)"
        ),
        "severity": "high",
        "description": (
            (
                "A benign marker payload reached a client-side DOM sink in the "
                "Chromium page context and executed there. The source, sink, "
                "marker and redacted DOM/console evidence were preserved."
            ) if dom_origin else (
                "A benign marker payload executed in the Chromium page context, "
                "but no client-side source-to-sink path was demonstrated. This "
                "is confirmed browser execution of XSS, not confirmed DOM-based "
                "XSS origin."
            )
        ),
        "url": proof.get("url", ctx.target),
        "category": "xss",
        "tool": "playwright",
        "tool_version": versions.get("playwright", ""),
        "browser_version": versions.get("browser", "") or proof.get("browser_version", ""),
        "payload": proof.get("payload", ""),
        "evidence": (
            f"Browser marker {proof.get('marker_name', '')} was set to "
            f"{proof.get('marker_value', '')} after loading the injected URL."
        ),
        "technical_proof": (
            "JavaScript execution was observed inside Chromium: "
            f"window[{proof.get('marker_name', '')!r}] === 1 evaluated true"
            + (
                f"; client-side source {proof.get('source', '')!r} reached sink "
                f"{proof.get('sink', '')!r}."
                if dom_origin else "; no source-to-sink path was proven."
            )
        ),
        "browser_execution_proof": True,
        "confirmed_evidence": True,
        "execution_marker": proof.get("marker_name", ""),
        "xss_origin": proof.get("origin", "unknown"),
        "dom_origin_confirmed": dom_origin,
        "dom_source": proof.get("source", ""),
        "dom_sink": proof.get("sink", ""),
        "server_reflected": bool(proof.get("server_reflected", False)),
        "validation_status": NOT_TESTED,
        "recommendation": (
            "Use safe DOM APIs and context-aware encoding; remove untrusted "
            "sources from HTML/JS sinks and apply a restrictive CSP."
        ),
    }
    return [attach_evidence(finding, ctx, artifact, "browser XSS execution proof")]
