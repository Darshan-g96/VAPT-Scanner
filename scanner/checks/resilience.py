"""Bounded resilience and rate-limiting checks (checklist 89-93)."""

import asyncio
import time
from urllib.parse import parse_qsl, urlparse

from scanner.checks import register
from scanner.context import ScanContext

PAGINATION_PARAMS = ("page", "limit", "size", "per_page", "offset", "count")
BURST = 12


async def _request(ctx, url, *, params=None, method="GET", data=None, timeout=8.0):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            return await client.request(method, url, params=params, data=data, timeout=timeout)
        except Exception:
            return None


@register("resilience_rate_limit", 89, "Rate limiting enforcement")
async def rate_limit(ctx: ScanContext):
    findings = []
    url = ctx.target
    statuses = []
    for _ in range(BURST):
        resp = await _request(ctx, url)
        if resp is not None:
            statuses.append(resp.status_code)
    limited = sum(1 for code in statuses if code in (429, 503))
    if limited == 0:
        findings.append({
            "type": "no_rate_limit", "name": "No rate limiting observed",
            "severity": "low", "description": f"{len(statuses)} rapid requests all accepted",
            "url": url, "evidence": ", ".join(map(str, statuses)),
            "recommendation": "Apply per-client rate limiting and 429 responses",
        })
    else:
        ctx.add_info(89, "Rate limiting observed", f"{limited}/{len(statuses)} requests throttled",
                     evidence=", ".join(map(str, statuses)))
    return findings


@register("resilience_resource", 90, "Resource exhaustion indicators")
async def resource(ctx: ScanContext):
    findings = []
    for url in ctx.urls[:5]:
        resp = await _request(ctx, url)
        if not resp:
            continue
        length = len(resp.content)
        if length > 5_000_000:
            findings.append({
                "type": "large_response", "name": "Unusually large response",
                "severity": "low", "description": f"Response size {length} bytes",
                "url": url, "evidence": f"{length} bytes",
                "recommendation": "Paginate or compress large responses",
            })
    if not findings:
        ctx.add_info(90, "Response sizes within expected bounds", "No oversized responses observed")
    return findings


@register("resilience_redos", 91, "Regex DoS probes", needs=("intrusive",), safety="I")
async def redos(ctx: ScanContext):
    findings = []
    targets = []
    for endpoint in ctx.endpoints[:5]:
        if endpoint.get("parameters"):
            targets.append((endpoint["url"], endpoint["parameters"][0]["name"]))
    if not targets and ctx.forms:
        for form in ctx.forms[:3]:
            if form.get("inputs"):
                targets.append((form["action"], form["inputs"][0]["name"]))
    for url, param in targets:
        baseline = await _request(ctx, url, params={param: "a"})
        if not baseline:
            continue
        start = time.monotonic()
        await _request(ctx, url, params={param: "a" * 20000}, timeout=15.0)
        elapsed = time.monotonic() - start
        if elapsed > 4.0:
            findings.append({
                "type": "redos_indicator", "name": "Possible regex denial of service",
                "severity": "medium", "description": f"Long input to '{param}' took {elapsed:.1f}s",
                "url": url, "parameter": param, "evidence": f"{elapsed:.2f}s",
                "recommendation": "Review regex patterns for catastrophic backtracking",
            })
    return findings


@register("resilience_pagination", 92, "Pagination abuse")
async def pagination(ctx: ScanContext):
    findings = []
    candidates = []
    for url in ctx.urls[:20]:
        keys = [key for key, _ in parse_qsl(urlparse(url).query)
                if key.lower() in PAGINATION_PARAMS]
        if keys:
            candidates.append((url, keys[0]))
    for endpoint in ctx.endpoints[:10]:
        for param in endpoint.get("parameters", []):
            if param["name"].lower() in PAGINATION_PARAMS:
                candidates.append((endpoint["url"], param["name"]))
    for url, param in dict.fromkeys(candidates):
        for value in ("-1", "999999999", "1"):
            resp = await _request(ctx, url, params={param: value})
            if not resp:
                continue
            if resp.status_code >= 500 or len(resp.content) > 5_000_000:
                findings.append({
                    "type": "pagination_abuse", "name": "Pagination parameter abuse",
                    "severity": "medium", "description": f"'{param}={value}' causes excessive or failed response",
                    "url": url, "parameter": param, "payload": value,
                    "evidence": f"HTTP {resp.status_code}, {len(resp.content)} bytes",
                    "recommendation": "Clamp pagination values server-side",
                })
                break
    return findings


@register("resilience_flood", 93, "Non-intrusive API flood measurement")
async def flood(ctx: ScanContext):
    api_urls = [u for u in ctx.urls if "/api/" in u or "/v1/" in u or "/graphql" in u]
    if not api_urls:
        ctx.notes[93] = "No API endpoint crawled; flood measurement skipped"
        return []
    findings = []
    url = api_urls[0]
    statuses = []
    for _ in range(BURST):
        resp = await _request(ctx, url)
        if resp is not None:
            statuses.append(resp.status_code)
    if not any(code in (429, 503) for code in statuses):
        findings.append({
            "type": "api_flooding", "name": "API request threshold not observed",
            "severity": "info", "description": f"{len(statuses)} non-intrusive requests accepted",
            "url": url, "evidence": ", ".join(map(str, statuses)),
            "recommendation": "Confirm API gateway rate limits and monitoring",
        })
    return findings
