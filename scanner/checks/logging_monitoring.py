"""Audit logging and monitoring handoff checks (checklist 86-88)."""

import re
from scanner.checks import register
from scanner.context import ScanContext

LOG_INJECTION_MARKERS = re.compile(
    r"(password|token|authorization|cookie)\s*[:=]", re.I
)


@register("logging_audit", 86, "Missing audit logs")
async def audit(ctx: ScanContext):
    ctx.notes[86] = (
        "Manual verification required: review audit log coverage for authentication, "
        "authorization decisions and state changes"
    )
    return []


@register("logging_injection", 87, "Log injection", needs=("workflows",))
async def injection(ctx: ScanContext):
    findings = []
    for name in list(ctx.engagement.workflows)[:2]:
        for step in ctx.engagement.workflows[name][:3]:
            url = step.get("url", "")
            if url.startswith("/"):
                from urllib.parse import urljoin
                url = urljoin(ctx.target + "/", url.lstrip("/"))
            if not ctx.allowed(url):
                continue
            await ctx.rate_limiter.acquire_async()
            async with ctx.http_client() as client:
                try:
                    await client.get(
                        url,
                        params={"vapt_log": "admin\\r\\nFAKE LOG ENTRY"},
                        timeout=8.0,
                    )
                except Exception:
                    continue
    findings.append({
        "type": "manual_hint", "name": "Log injection probes sent",
        "severity": "info",
        "description": "CRLF log-injection payloads sent; verify sanitization in server logs",
        "recommendation": "Encode CR/LF in all logged user input and review log integrity",
    })
    return findings


@register("logging_monitoring", 88, "Insufficient attack monitoring")
async def monitoring(ctx: ScanContext):
    ctx.notes[88] = (
        "Manual verification required: confirm SOC/alerting for repeated failures, "
        "scan-like traffic and privilege changes during this engagement"
    )
    return []
