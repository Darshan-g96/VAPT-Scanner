"""Passive and safe reconnaissance checks (checklist 1-14)."""

import asyncio
import re
from urllib.parse import urljoin, urlparse

from scanner.checks import register
from scanner.context import ScanContext

SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("generic_api_key", re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
]
ENDPOINT_PATTERN = re.compile(r"[\"'](/(?:api|v1|v2|rest|graphql|admin|auth|internal)/[A-Za-z0-9_/?=&.{}\-]{2,})[\"']")
THIRD_PARTY = {
    "Google Analytics": r"google-analytics|gtag\(|googletagmanager",
    "Stripe": r"js\.stripe\.com|stripe\.js",
    "PayPal": r"paypal\.com|paypalobjects",
    "OAuth provider": r"accounts\.google|login\.microsoftonline|oauth/authorize",
    "Cloudflare": r"cdn-cgi|cf-ray|cloudflare",
    "Sentry": r"sentry\.io|sentry-cdn|raven\.js",
    "Intercom": r"intercom|widget\.intercom",
}
DANGEROUS_METHODS = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}


async def _get(ctx: ScanContext, url: str, **kwargs):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client(**kwargs) as client:
        try:
            return await client.get(url, timeout=8.0)
        except Exception:
            return None


@register("recon_robots_sitemap", 11, "robots.txt and sitemap.xml")
async def robots_sitemap(ctx: ScanContext):
    findings = []
    discovered = []
    for name in ("robots.txt", "sitemap.xml"):
        url = urljoin(ctx.target + "/", name)
        resp = await _get(ctx, url, follow_redirects=True)
        if not resp or resp.status_code >= 400:
            continue
        body = resp.text[:50000]
        ctx.recon[name] = body
        if name == "robots.txt":
            for line in body.splitlines():
                line = line.split("#", 1)[0].strip()
                if line.lower().startswith(("allow:", "disallow:", "sitemap:")):
                    value = line.split(":", 1)[1].strip()
                    if value.startswith(("/", "http")):
                        candidate = urljoin(ctx.target + "/", value)
                        if ctx.allowed(candidate):
                            discovered.append(candidate)
        else:
            discovered.extend(
                loc for loc in re.findall(r"<loc>(.*?)</loc>", body) if ctx.allowed(loc)
            )
    for url in dict.fromkeys(discovered):
        if url not in ctx.urls:
            ctx.urls.append(url)
    if ctx.recon:
        ctx.add_info(11, "robots.txt / sitemap.xml available",
                     f"Parsed {len(ctx.recon)} control files; {len(discovered)} URLs discovered",
                     evidence=", ".join(sorted(ctx.recon)))
    return findings


@register("recon_http_methods", 10, "HTTP method enumeration")
async def http_methods(ctx: ScanContext):
    findings = []
    url = ctx.target
    if not ctx.allowed(url):
        return findings
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            resp = await client.options(url, timeout=8.0)
        except Exception:
            return findings
    allowed = {
        method.strip().upper()
        for value in resp.headers.get_list("allow")
        for method in value.split(",")
        if method.strip()
    }
    if not allowed:
        allowed = {m for m in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")
                   if await _method_allowed(ctx, url, m)}
    ctx.recon["http_methods"] = sorted(allowed)
    risky = sorted(allowed & DANGEROUS_METHODS)
    if risky:
        findings.append({
            "type": "http_methods", "name": "Potentially dangerous HTTP methods enabled",
            "severity": "medium", "description": f"Server allows: {', '.join(risky)}",
            "url": url, "evidence": ", ".join(sorted(allowed)),
            "recommendation": "Disable PUT/DELETE/PATCH/TRACE unless explicitly required",
        })
    else:
        ctx.add_info(10, "HTTP methods enumerated", f"Allowed: {', '.join(sorted(allowed))}")
    return findings


async def _method_allowed(ctx: ScanContext, url: str, method: str) -> bool:
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            resp = await client.request(method, url, timeout=5.0)
            return resp.status_code not in (401, 403, 404, 405, 501)
        except Exception:
            return False


@register("recon_js_analysis", 12, "JavaScript endpoint and secret analysis")
async def js_analysis(ctx: ScanContext):
    findings = []
    js_urls = []
    for page in ctx.urls[:10]:
        if not page.endswith((".js", ".css", ".png", ".jpg")):
            resp = await _get(ctx, page)
            if resp and resp.status_code < 400:
                for match in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', resp.text, re.I):
                    candidate = urljoin(page, match)
                    if ctx.allowed(candidate) and candidate not in js_urls:
                        js_urls.append(candidate)
    ctx.js_urls = js_urls[:20]

    all_endpoints = set()
    all_secrets = []
    for url in ctx.js_urls:
        resp = await _get(ctx, url)
        if not resp or resp.status_code >= 400:
            continue
        body = resp.text[:300000]
        all_endpoints.update(ENDPOINT_PATTERN.findall(body))
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(body):
                all_secrets.append((label, url, match.group(0)[:80]))
        if re.search(r"localStorage\.setItem|sessionStorage\.setItem", body, re.I):
            keys = re.findall(r"(?:local|session)Storage\.setItem\(\s*['\"]([^'\"]+)", body, re.I)
            sensitive = [k for k in keys if re.search(r"token|secret|pass|auth|key|session", k, re.I)]
            if sensitive:
                findings.append({
                    "type": "insecure_storage", "name": "Sensitive data stored in browser storage",
                    "severity": "medium", "description": f"JavaScript writes {', '.join(sensitive)} to web storage",
                    "url": url, "evidence": ", ".join(sensitive[:5]),
                    "recommendation": "Use HttpOnly cookies for session tokens",
                })
    ctx.recon["js_endpoints"] = sorted(all_endpoints)
    ctx.recon["js_secrets"] = all_secrets

    if all_endpoints:
        ctx.add_info(12, "Endpoints discovered in JavaScript",
                     f"Found {len(all_endpoints)} endpoint references",
                     evidence=", ".join(sorted(all_endpoints)[:10]))
    for label, url, value in all_secrets[:10]:
        findings.append({
            "type": "js_secret", "name": f"Possible {label} in JavaScript",
            "severity": "high", "description": f"Secret-like value found in {url}",
            "url": url, "evidence": value,
            "recommendation": "Remove the secret and rotate it immediately",
        })
    return findings


@register("recon_tech_stack", 6, "Technology stack identification")
async def tech_stack(ctx: ScanContext):
    from scanner.recon.tech_detect import detect_tech
    findings = []
    stack = list(ctx.tech_stack)
    for url in ctx.urls[1:6]:
        detected = await asyncio.to_thread(
            detect_tech, url, ctx.headers, ctx.config.verify_ssl, ctx.allowed
        )
        for tech in detected:
            if tech not in stack:
                stack.append(tech)
    ctx.tech_stack = stack
    if stack:
        ctx.add_info(6, "Technology stack identified", ", ".join(stack), evidence=", ".join(stack))
    else:
        ctx.notes[6] = "No technology signature matched; manual verification recommended"
    return findings


@register("recon_waf", 9, "WAF and server fingerprinting")
async def waf_fingerprint(ctx: ScanContext):
    findings = []
    if ctx.tools.available("whatweb"):
        result = await asyncio.to_thread(ctx.tools.run, "whatweb", ["--no-colour", ctx.target], timeout=60)
        if result.ok and result.output:
            ctx.recon["whatweb"] = result.output[:4000]
            ctx.add_info(9, "WhatWeb fingerprint", result.output[:300], tool="whatweb")
    if ctx.tools.available("wafw00f"):
        result = await asyncio.to_thread(ctx.tools.run, "wafw00f", [ctx.target], timeout=60)
        if result.ok and result.output:
            ctx.recon["wafw00f"] = result.output[:4000]
            if re.search(r"behind|detected|found", result.output, re.I) and not re.search(r"no waf", result.output, re.I):
                findings.append({
                    "type": "waf_detected", "name": "Web application firewall detected",
                    "severity": "info", "description": result.output[:300], "url": ctx.target,
                    "tool": "wafw00f",
                })
    if not ctx.tools.available("whatweb") and not ctx.tools.available("wafw00f"):
        ctx.notes[9] = "whatweb/wafw00f not installed; header-based fingerprinting used"
    return findings


@register("recon_banners", 13, "Error handling and verbose banners")
async def banners(ctx: ScanContext):
    findings = []
    probes = [
        ("/nonexistent-vapt-probe", "missing page"),
        ("/?id=%27", "quoted parameter"),
        ("/.git/config", "git config"),
    ]
    for path, label in probes:
        url = urljoin(ctx.target + "/", path)
        resp = await _get(ctx, url)
        if not resp:
            continue
        body = resp.text[:4000]
        verbose = re.findall(
            r"(?i)(apache/[\d.]+|nginx/[\d.]+|php/[\d.]+|asp\.net [\d.]+|python/[\d.]+|"
            r"Traceback \(most recent call last\)|at [A-Za-z]+\.[A-Za-z]+\(|MySQL|PostgreSQL)",
            body,
        )
        if verbose or resp.status_code >= 500:
            findings.append({
                "type": "verbose_banner", "name": "Verbose error or banner disclosure",
                "severity": "low", "description": f"{label} reveals server details",
                "url": url, "evidence": ", ".join(dict.fromkeys(verbose))[:200] or f"HTTP {resp.status_code}",
                "recommendation": "Disable verbose errors and version banners",
            })
    return findings


@register("recon_third_party", 14, "Third-party integrations")
async def third_party(ctx: ScanContext):
    detected = set()
    for page in ctx.urls[:8]:
        resp = await _get(ctx, page)
        if not resp or resp.status_code >= 400:
            continue
        for name, pattern in THIRD_PARTY.items():
            if re.search(pattern, resp.text[:200000], re.I):
                detected.add(name)
    if detected:
        ctx.add_info(14, "Third-party integrations detected", ", ".join(sorted(detected)),
                     evidence=", ".join(sorted(detected)))
    else:
        ctx.notes[14] = "No known third-party integration detected"
    return []


@register("recon_urls_apis", 1, "Application URLs, APIs and admin panels")
async def urls_apis(ctx: ScanContext):
    findings = []
    api_paths = sorted({ep["path"] for ep in ctx.endpoints if
                        re.search(r"/api/|/v\d+/|/graphql|/rest/", ep.get("path", ""))})
    admin = []
    if ctx.engagement:
        admin.extend(ctx.engagement.admin_paths)
    admin.extend(p for p in ("/admin", "/administrator", "/wp-admin", "/manage") if
                 any(p in url for url in ctx.urls))
    if api_paths or admin:
        ctx.add_info(1, "Application surface mapped",
                     f"{len(ctx.urls)} URLs, {len(api_paths)} API endpoints, {len(admin)} admin paths",
                     api_endpoints=api_paths, admin_paths=sorted(set(admin)))
    else:
        ctx.notes[1] = "No API or admin path discovered; confirm application surface manually"
    return findings


@register("recon_environment", 2, "Environment identification")
async def environment(ctx: ScanContext):
    engagement = ctx.engagement
    hints = set()
    host = ctx.target_host.lower()
    for marker in ("dev", "test", "uat", "staging", "stage", "qa", "prod"):
        if re.search(rf"(^|[-.]){marker}([-.]|$)", host):
            hints.add(marker)
    resp = await _get(ctx, ctx.target)
    if resp:
        for marker in ("x-env", "x-environment", "x-stage"):
            if marker in resp.headers:
                hints.add(resp.headers[marker])
    if engagement and engagement.environment:
        ctx.add_info(2, "Environment confirmed from engagement", engagement.environment,
                     evidence=", ".join(sorted(hints)))
    elif hints:
        ctx.notes[2] = f"Host hints suggest {', '.join(sorted(hints))}; confirm environment manually"
    else:
        ctx.notes[2] = "Environment not declared; confirm UAT/staging/production manually"
    return []


@register("recon_exclusions", 5, "Engagement exclusions")
async def exclusions(ctx: ScanContext):
    if ctx.engagement and ctx.engagement.exclusions:
        ctx.add_info(5, "Exclusions loaded and enforced",
                     ", ".join(ctx.engagement.exclusions))
    return []


@register("recon_credentials", 3, "Roles and test credentials")
async def credentials(ctx: ScanContext):
    if ctx.engagement and ctx.engagement.has_roles:
        ctx.add_info(3, "Test roles loaded", ", ".join(sorted(ctx.engagement.roles)))
    return []


@register("recon_workflows", 7, "Business-critical workflows")
async def workflows(ctx: ScanContext):
    if ctx.engagement and ctx.engagement.has_workflows:
        ctx.add_info(7, "Workflows loaded", ", ".join(sorted(ctx.engagement.workflows)))
    return []


@register("recon_dns", 8, "DNS and subdomain discovery", needs=("tool:subfinder",))
async def dns(ctx: ScanContext):
    findings = []
    result = await asyncio.to_thread(
        ctx.tools.run, "subfinder", ["-d", ctx.target_host, "-silent"], timeout=120
    )
    subs = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    ctx.recon["subdomains"] = subs
    if subs:
        ctx.add_info(8, "Subdomains discovered", f"{len(subs)} hosts",
                     evidence=", ".join(subs[:10]), tool="subfinder")
    return findings
