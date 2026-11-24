"""Client-side storage and script checks (checklist 60-63)."""

import asyncio
import re
from urllib.parse import urljoin

from scanner.checks import register
from scanner.context import ScanContext

SENSITIVE_KEYS = re.compile(
    r"(token|secret|password|passwd|auth|session|api[_-]?key|credit|ssn|private)", re.I
)
DOM_SOURCES = re.compile(
    r"(location\.hash|location\.search|document\.referrer|window\.name)", re.I
)
DOM_SINKS = re.compile(
    r"(\.innerHTML\s*=|document\.write|eval\(|setTimeout\(\s*['\"]|Function\()", re.I
)


async def _get(ctx, url):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            return await client.get(url, timeout=8.0)
        except Exception:
            return None


@register("client_dom_xss", 60, "DOM-based XSS", needs=("headless",), safety="A")
async def dom_xss(ctx: ScanContext):
    findings = []
    if ctx.tools.available("dalfox"):
        result = await asyncio.to_thread(
            ctx.tools.run, "dalfox", ["url", ctx.target, "--silence", "--format", "json"],
            timeout=120,
        )
        if result.output:
            ctx.recon["dalfox_dom"] = result.output[:6000]
            for line in result.output.splitlines():
                if '"type": "DOM"' in line or '"type":"DOM"' in line:
                    findings.append({
                        "type": "dom_xss", "name": "DOM XSS reported by dalfox",
                        "severity": "high", "description": line[:300], "url": ctx.target,
                        "tool": "dalfox", "recommendation": "Avoid dangerous DOM sinks with untrusted sources",
                    })
    if not findings:
        ctx.notes[60] = "DOM XSS requires a headless browser run; source/sink review recommended"
    return findings


@register("client_js_flaws", 61, "JavaScript security flaws")
async def js_flaws(ctx: ScanContext):
    findings = []
    risky = []
    for url in ctx.js_urls[:10]:
        resp = await _get(ctx, url)
        if not resp or resp.status_code >= 400:
            continue
        body = resp.text[:200000]
        if DOM_SOURCES.search(body) and DOM_SINKS.search(body):
            risky.append(url)
    if risky:
        findings.append({
            "type": "js_source_sink", "name": "Potential DOM source-to-sink flow in JavaScript",
            "severity": "medium", "description": f"Sources and sinks found in {len(risky)} script(s)",
            "url": ctx.target, "evidence": ", ".join(risky[:5]),
            "recommendation": "Manually review data flow from URL/referrer into HTML sinks",
        })
    else:
        ctx.notes[61] = "No obvious source-to-sink patterns; manual JavaScript review still advised"
    return findings


@register("client_storage", 62, "Insecure browser storage usage")
async def storage(ctx: ScanContext):
    findings = []
    for url in ctx.js_urls[:10]:
        resp = await _get(ctx, url)
        if not resp or resp.status_code >= 400:
            continue
        body = resp.text[:200000]
        keys = re.findall(
            r"(?:local|session)Storage\.(?:setItem|getItem)\(\s*['\"]([^'\"]+)", body, re.I
        )
        sensitive = [key for key in keys if SENSITIVE_KEYS.search(key)]
        for key in dict.fromkeys(sensitive):
            findings.append({
                "type": "insecure_storage", "name": "Sensitive key stored in browser storage",
                "severity": "medium", "description": f"JavaScript accesses '{key}' in web storage",
                "url": url, "evidence": key,
                "recommendation": "Move sensitive state to HttpOnly, Secure cookies",
            })
    return findings


@register("client_sensitive_js", 63, "Sensitive data exposure in JavaScript")
async def sensitive_js(ctx: ScanContext):
    findings = []
    for url in ctx.js_urls[:10]:
        resp = await _get(ctx, url)
        if not resp or resp.status_code >= 400:
            continue
        body = resp.text[:200000]
        patterns = {
            "AWS key": r"AKIA[0-9A-Z]{16}",
            "private key": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
            "API token": r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
            "Slack token": r"xox[baprs]-[A-Za-z0-9-]{10,}",
        }
        for label, pattern in patterns.items():
            match = re.search(pattern, body)
            if match:
                findings.append({
                    "type": "js_secret", "name": f"Possible {label} exposed in JavaScript",
                    "severity": "high", "description": f"Secret-like value found in {url}",
                    "url": url, "evidence": match.group(0)[:80],
                    "recommendation": "Remove the secret from client code and rotate it",
                })
    return findings
