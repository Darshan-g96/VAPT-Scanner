"""Workflow-driven business logic checks (checklist 51-59)."""

import asyncio
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from scanner.checks import register
from scanner.context import ScanContext

MONEY_PARAMS = re.compile(r"price|amount|total|cost|tax|discount|fee|qty|quantity", re.I)
COUPON_PARAMS = re.compile(r"coupon|promo|voucher|discount", re.I)
STATUS_PARAMS = re.compile(r"status|state|approved|paid|verified|role", re.I)


def _resolve(ctx, url):
    return url if url.startswith(("http://", "https://")) else urljoin(ctx.target + "/", str(url).lstrip("/"))


async def _step(ctx, step, headers=None, override=None):
    url = _resolve(ctx, step.get("url", ""))
    if not ctx.allowed(url):
        return None
    method = str(step.get("method", "GET")).upper()
    params = dict(step.get("params") or {})
    if override:
        params.update(override)
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            return await client.request(method, url, params=params if method == "GET" else None,
                                        data=params if method != "GET" else None,
                                        headers=headers, timeout=10.0)
        except Exception:
            return None


async def _run_workflow(ctx, name, headers=None, skip=(), override=None, steps=None):
    steps = steps if steps is not None else ctx.engagement.workflows[name]
    responses = []
    for index, step in enumerate(steps):
        if index in skip:
            continue
        response = await _step(ctx, step, headers, override if index == len(steps) - 1 else None)
        if response is None:
            break
        responses.append(response)
    return responses


def _headers(ctx):
    role = ctx.engagement.role()
    if not role:
        return ctx.headers
    headers = dict(ctx.headers)
    header = role.get("session_header")
    if header and ":" in header:
        key, value = header.split(":", 1)
        headers[key.strip()] = value.strip()
    if role.get("token"):
        headers.setdefault("Authorization", role["token"])
    return headers


@register("logic_replay", 57, "Replay attacks", needs=("workflows",))
async def replay(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:3]:
        first = await _run_workflow(ctx, name, _headers(ctx))
        second = await _run_workflow(ctx, name, _headers(ctx))
        if first and second and first[-1].status_code == second[-1].status_code == 200:
            findings.append({
                "type": "logic_replay", "name": "Workflow step accepted twice",
                "severity": "medium", "description": f"Workflow '{name}' completed successfully on replay",
                "url": _resolve(ctx, ctx.engagement.workflows[name][-1].get("url", "")),
                "recommendation": "Use single-use tokens/ids for state-changing workflow steps",
            })
    return findings


@register("logic_skip", 52, "Step skipping", needs=("workflows", "intrusive"), safety="I")
@register("logic_bypass", 51, "Workflow bypass", needs=("workflows", "intrusive"), safety="I")
async def skip_steps(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:3]:
        steps = ctx.engagement.workflows[name]
        if len(steps) < 3:
            continue
        responses = await _run_workflow(ctx, name, _headers(ctx), skip={len(steps) - 2})
        if responses and responses[-1].status_code in (200, 201, 302):
            findings.append({
                "type": "workflow_bypass", "name": "Workflow step can be skipped",
                "severity": "high", "description": f"Workflow '{name}' completed without a required step",
                "url": _resolve(ctx, steps[-1].get("url", "")),
                "recommendation": "Validate the full state machine server-side",
            })
    return findings


@register("logic_price", 53, "Price/tax/discount manipulation",
          needs=("workflows", "intrusive"), safety="I")
async def price(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:3]:
        steps = ctx.engagement.workflows[name]
        last = steps[-1] if steps else None
        if not last:
            continue
        keys = [k for k in (last.get("params") or {}) if MONEY_PARAMS.search(k)]
        for key in keys[:3]:
            for value in ("0", "-1", "0.01"):
                responses = await _run_workflow(ctx, name, _headers(ctx), override={key: value})
                if responses and responses[-1].status_code in (200, 201):
                    findings.append({
                        "type": "price_manipulation", "name": "Monetary parameter manipulation",
                        "severity": "high", "description": f"'{key}={value}' accepted in workflow '{name}'",
                        "url": _resolve(ctx, last.get("url", "")), "parameter": key, "payload": value,
                        "recommendation": "Recalculate prices server-side; never trust client totals",
                    })
                    break
    return findings


@register("logic_coupon", 54, "Coupon reuse and stacking",
          needs=("workflows", "intrusive"), safety="I")
async def coupon(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:3]:
        steps = ctx.engagement.workflows[name]
        keys = [k for k in (steps[-1].get("params") or {}) if COUPON_PARAMS.search(k)] if steps else []
        for key in keys[:2]:
            first = await _run_workflow(ctx, name, _headers(ctx), override={key: "VAPTTEST"})
            second = await _run_workflow(ctx, name, _headers(ctx), override={key: "VAPTTEST"})
            if first and second and first[-1].status_code == second[-1].status_code == 200:
                findings.append({
                    "type": "coupon_reuse", "name": "Coupon accepted repeatedly",
                    "severity": "medium", "description": f"Coupon parameter '{key}' was accepted twice",
                    "url": _resolve(ctx, steps[-1].get("url", "")),
                    "recommendation": "Enforce single-use and stacking rules server-side",
                })
    return findings


@register("logic_race", 55, "Race condition attacks",
          needs=("workflows", "intrusive"), safety="I")
async def race(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:2]:
        steps = ctx.engagement.workflows[name]
        if not steps:
            continue
        url = _resolve(ctx, steps[-1].get("url", ""))
        if not ctx.allowed(url):
            continue
        step = steps[-1]
        method = str(step.get("method", "GET")).upper()
        await asyncio.gather(*[_step(ctx, step, _headers(ctx)) for _ in range(5)])
        findings.append({
            "type": "race_probe", "name": "Concurrent workflow probe executed",
            "severity": "info", "description": "Five simultaneous requests sent; verify resulting state manually",
            "url": url, "recommendation": "Check for duplicate side effects and use transactional locking",
        })
    return findings


@register("logic_order", 56, "Order manipulation",
          needs=("workflows", "intrusive"), safety="I")
@register("logic_status", 58, "Status manipulation",
          needs=("workflows", "intrusive"), safety="I")
async def manipulate(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:3]:
        steps = ctx.engagement.workflows[name]
        keys = [k for k in (steps[-1].get("params") or {}) if STATUS_PARAMS.search(k)] if steps else []
        for key in keys[:3]:
            responses = await _run_workflow(ctx, name, _headers(ctx), override={key: "approved"})
            if responses and responses[-1].status_code in (200, 201):
                findings.append({
                    "type": "status_manipulation", "name": "Status field manipulation",
                    "severity": "high", "description": f"Status '{key}' accepted a privileged value",
                    "url": _resolve(ctx, steps[-1].get("url", "")), "parameter": key,
                    "recommendation": "Derive state transitions server-side from verified events",
                })
    return findings


@register("logic_role_switch", 31, "Business function abuse via role switching",
          needs=("workflows", "roles", "intrusive"), safety="I")
async def role_switch(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:2]:
        responses = await _run_workflow(ctx, name, _headers(ctx))
        if responses and responses[-1].status_code in (200, 201):
            findings.append({
                "type": "role_switch_hint", "name": "Workflow accessible with configured role",
                "severity": "info", "description": f"Workflow '{name}' executed with the primary role",
                "recommendation": "Compare outcomes across all configured roles manually",
            })
    return findings
