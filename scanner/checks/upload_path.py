"""File upload and path-inclusion checks (checklist 42-50)."""

import asyncio
import re
from urllib.parse import urljoin, urlparse

from scanner.checks import register
from scanner.context import ScanContext

TRAVERSAL_PAYLOADS = [
    "../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//etc/passwd", "/etc/passwd%00",
]
FILE_PARAMS = ("file", "path", "filename", "template", "page", "doc", "include", "load")
FILE_CONTENT = re.compile(r"root:x:0:0:|\[boot loader\]|<?php", re.I)


async def _get(ctx, url, params=None):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            return await client.get(url, params=params, timeout=8.0)
        except Exception:
            return None


def _upload_targets(ctx):
    if ctx.engagement and ctx.engagement.upload_endpoints:
        return list(ctx.engagement.upload_endpoints)
    return [ep["url"] for ep in ctx.endpoints if
            re.search(r"upload|file|media|attachment", ep.get("path", ""), re.I)]


@register("upload_unrestricted", 42, "Unrestricted file upload",
          needs=("intrusive", "upload_endpoints"), safety="I")
@register("upload_mime", 43, "MIME type bypass",
          needs=("intrusive", "upload_endpoints"), safety="I")
@register("upload_extension", 44, "Double extension bypass",
          needs=("intrusive", "upload_endpoints"), safety="I")
@register("upload_size", 45, "File size restriction bypass",
          needs=("intrusive", "upload_endpoints"), safety="I")
async def uploads(ctx: ScanContext):
    findings = []
    payloads = [
        ("vapt-test.txt", b"VAPT upload probe", "text/plain"),
        ("vapt-test.php.txt", b"<?php echo 'VAPT'; ?>", "application/x-httpd-php"),
        ("vapt-test.phtml", b"<?php echo 'VAPT'; ?>", "image/png"),
        ("vapt-large.txt", b"A" * 2_000_000, "text/plain"),
    ]
    for url in _upload_targets(ctx)[:3]:
        if not ctx.allowed(url):
            continue
        field = "file"
        for filename, content, mime in payloads:
            await ctx.rate_limiter.acquire_async()
            async with ctx.http_client() as client:
                try:
                    resp = await client.post(url, files={field: (filename, content, mime)}, timeout=15.0)
                except Exception:
                    continue
            if resp.status_code in (200, 201) and re.search(r"success|uploaded|vapt-test", resp.text, re.I):
                findings.append({
                    "type": "unrestricted_upload", "name": "File upload restriction bypass",
                    "severity": "high", "description": f"Upload of {filename} ({mime}) accepted",
                    "url": url, "evidence": resp.text[:200],
                    "recommendation": "Validate extension, MIME, content and size server-side",
                })
                break
    return findings


@register("upload_execution", 46, "Malicious file execution",
          needs=("intrusive", "allow_execution", "upload_endpoints"), safety="D")
async def execution(ctx: ScanContext):
    ctx.notes[46] = "Execution probes intentionally disabled by default; requires --allow-execution"
    return []


@register("upload_traversal", 48, "Path traversal")
async def traversal(ctx: ScanContext):
    findings = []
    targets = []
    for endpoint in ctx.endpoints[:8]:
        for param in endpoint.get("parameters", []):
            if param["name"].lower() in FILE_PARAMS:
                targets.append((endpoint["url"], param["name"]))
    for url, param in targets[:6]:
        for payload in TRAVERSAL_PAYLOADS:
            resp = await _get(ctx, url, {param: payload})
            if resp and FILE_CONTENT.search(resp.text[:10000]):
                findings.append({
                    "type": "path_traversal", "name": "Path traversal",
                    "severity": "high", "description": f"Parameter '{param}' reads arbitrary files",
                    "url": url, "parameter": param, "payload": payload,
                    "evidence": resp.text[:200], "recommendation": "Resolve and confine paths to a safe root",
                })
                break
    return findings


@register("upload_lfi", 49, "Local file inclusion")
@register("upload_rfi", 50, "Remote file inclusion")
async def inclusion(ctx: ScanContext):
    findings = []
    targets = []
    for endpoint in ctx.endpoints[:8]:
        for param in endpoint.get("parameters", []):
            if param["name"].lower() in FILE_PARAMS:
                targets.append((endpoint["url"], param["name"]))
    for url, param in targets[:6]:
        lfi = await _get(ctx, url, {param: "../../../../etc/passwd"})
        if lfi and FILE_CONTENT.search(lfi.text[:10000]):
            findings.append({
                "type": "lfi", "name": "Local file inclusion",
                "severity": "high", "description": f"Parameter '{param}' includes local files",
                "url": url, "parameter": param, "payload": "../../../../etc/passwd",
                "evidence": lfi.text[:160], "recommendation": "Use an allowlist of includable resources",
            })
        rfi = await _get(ctx, url, {param: "https://vapt-example.invalid/x.txt"})
        if rfi and "vapt-example.invalid" in rfi.text[:5000]:
            findings.append({
                "type": "rfi", "name": "Remote file inclusion",
                "severity": "critical", "description": f"Parameter '{param}' fetches external resources",
                "url": url, "parameter": param, "recommendation": "Disable remote includes and use an allowlist",
            })
    return findings
