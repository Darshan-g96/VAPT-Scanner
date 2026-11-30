"""Authorization, forced browsing and role enforcement (checklist 25-31, 76)."""

import asyncio
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from scanner.checks import register
from scanner.context import ScanContext

COMMON_PATHS = [
    "/admin", "/admin/login", "/administrator", "/wp-admin", "/wp-login.php",
    "/phpmyadmin", "/manage", "/console", "/actuator", "/api/admin/users",
    "/backup", "/.git/config", "/config", "/server-status",
]
ROLE_PARAMS = ("role", "isadmin", "is_admin", "admin", "user_type", "usertype", "privilege", "access")
CREDS = [("admin", "admin"), ("admin", "password"), ("administrator", "admin"), ("root", "root")]


async def _get(ctx, url, headers=None, follow_redirects=False):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client(follow_redirects=follow_redirects) as client:
        try:
            return await client.get(url, headers=headers, timeout=8.0)
        except Exception:
            return None


def _role_headers(ctx, role):
    """Build role headers using the shared engagement role schema.

    Supported forms: token-only (normalized to Bearer), ``session_header`` as
    a header name with a token, ``session_header: value`` with an embedded
    value, a ``headers`` mapping, and cookie strings. Global CLI headers remain
    the final override so existing behavior is preserved.
    """
    headers = {}
    token = role.get("token")
    header = role.get("session_header")
    if header:
        if ":" in header:
            key, value = header.split(":", 1)
            headers[key.strip()] = value.strip()
        elif token:
            headers[str(header).strip()] = str(token)
    if token and not header:
        headers["Authorization"] = token if token.lower().startswith(("bearer ", "token ")) else f"Bearer {token}"
    for key, value in (role.get("headers") or {}).items():
        if value not in (None, ""):
            headers[str(key).strip()] = str(value)
    for key in ("cookie", "cookies"):
        value = role.get(key)
        if isinstance(value, str) and value:
            headers["Cookie"] = value
        elif isinstance(value, (list, tuple)) and value:
            headers["Cookie"] = "; ".join(str(item) for item in value)
    headers.update(ctx.headers)
    return headers


@register("authz_forced_browsing", 27, "Forced browsing")
async def forced_browsing(ctx: ScanContext):
    findings = []
    paths = ctx.engagement.paths("admin_paths", []) if ctx.engagement else []
    paths = list(dict.fromkeys(paths + COMMON_PATHS))
    if ctx.tools.available("ffuf"):
        wordlist = ctx.engagement.wordlists.get("dirs") if ctx.engagement else None
        args = ["-u", ctx.target + "/FUZZ", "-w", wordlist or "/usr/share/wordlists/dirb/common.txt",
                "-mc", "200,301,302", "-silent", "-timeout", "5"]
        result = await asyncio.to_thread(ctx.tools.run, "ffuf", args, timeout=120)
        if result.output:
            ctx.recon["ffuf"] = result.output[:10000]
            for line in result.output.splitlines():
                if "/admin" in line.lower() or "/config" in line.lower():
                    findings.append({
                        "type": "forced_browsing", "name": "Sensitive path discovered by ffuf",
                        "severity": "medium", "description": line[:200], "url": ctx.target,
                        "tool": "ffuf", "recommendation": "Restrict access to administrative paths",
                    })
    for path in paths[:20]:
        url = urljoin(ctx.target + "/", path.lstrip("/"))
        resp = await _get(ctx, url)
        if resp and resp.status_code == 200 and len(resp.text) > 200:
            if "login" in resp.text[:3000].lower() and "/admin" in path:
                continue
            findings.append({
                "type": "forced_browsing", "name": "Unlinked path accessible",
                "severity": "medium", "description": f"Path {path} returned HTTP 200",
                "url": url, "evidence": f"{len(resp.text)} bytes",
                "recommendation": "Verify authentication and authorization on hidden paths",
            })
    return findings


@register("authz_rbac", 28, "Role-based access enforcement", needs=("roles", "admin_paths"))
async def rbac(ctx: ScanContext):
    findings = []
    for name, role in ctx.engagement.roles.items():
        headers = _role_headers(ctx, role)
        for path in ctx.engagement.admin_paths[:8]:
            url = urljoin(ctx.target + "/", path.lstrip("/"))
            resp = await _get(ctx, url, headers=headers)
            if resp and resp.status_code == 200:
                findings.append({
                    "type": "rbac_violation", "name": "Role can access admin path",
                    "severity": "high", "description": f"Role '{name}' can access {path}",
                    "url": url, "evidence": f"HTTP {resp.status_code}",
                    "recommendation": "Enforce server-side role checks on every admin endpoint",
                })
    return findings


@register("authz_vertical", 26, "Vertical privilege escalation", needs=("roles", "admin_paths"))
async def vertical(ctx: ScanContext):
    findings = []
    if len(ctx.engagement.roles) < 2:
        ctx.notes[26] = "At least two roles required to test vertical escalation"
        return findings
    for name, role in ctx.engagement.roles.items():
        if re.search(r"admin|root|super", name, re.I):
            continue
        headers = _role_headers(ctx, role)
        for path in ctx.engagement.admin_paths[:5]:
            url = urljoin(ctx.target + "/", path.lstrip("/"))
            resp = await _get(ctx, url, headers=headers)
            if resp and resp.status_code in (200, 201):
                findings.append({
                    "type": "vertical_escalation", "name": "Low-privilege role reached admin resource",
                    "severity": "high", "description": f"Role '{name}' reached {path}",
                    "url": url, "evidence": f"HTTP {resp.status_code}",
                    "recommendation": "Deny admin resources to non-admin roles by default",
                })
    return findings


@register("authz_param_tamper", 29, "Parameter tampering", needs=("roles",))
async def param_tamper(ctx: ScanContext):
    findings = []
    for endpoint in ctx.endpoints[:15]:
        parsed = urlparse(endpoint["url"])
        pairs = parse_qsl(parsed.query)
        for key, original in pairs:
            if key.lower() not in ROLE_PARAMS:
                continue
            for value in ("admin", "1", "true", "superuser"):
                new_query = urlencode([(k, value if k == key else v) for k, v in pairs])
                url = urlunparse(parsed._replace(query=new_query))
                resp = await _get(ctx, url, headers=_role_headers(ctx, ctx.engagement.role()))
                if resp and resp.status_code == 200 and len(resp.text) > 100:
                    findings.append({
                        "type": "parameter_tampering", "name": "Role parameter accepted",
                        "severity": "high", "description": f"'{key}' accepts privileged value '{value}'",
                        "url": url, "parameter": key, "payload": value,
                        "evidence": f"original={original}, HTTP {resp.status_code}",
                        "recommendation": "Never trust client-supplied role identifiers",
                    })
                    break
    return findings


@register("authz_default_creds", 76, "Default credentials",
          needs=("intrusive",), safety="I")
async def default_credentials(ctx: ScanContext):
    findings = []
    login_paths = [u for u in ctx.urls if re.search(r"login|signin|admin", u, re.I)]
    if not login_paths:
        ctx.notes[76] = "No login endpoint crawled for credential check"
        return findings
    url = login_paths[0]
    async with ctx.http_client() as client:
        for username, password in CREDS:
            await ctx.rate_limiter.acquire_async()
            try:
                resp = await client.post(url, data={"username": username, "password": password}, timeout=8.0)
            except Exception:
                continue
            if "login" not in str(resp.url).lower() and resp.status_code == 200:
                findings.append({
                    "type": "default_credentials", "name": "Default credential accepted",
                    "severity": "critical", "description": f"{username}:{password} accepted",
                    "url": url, "recommendation": "Force password change on first login",
                })
                break
    return findings


@register("authz_idor", 25, "Horizontal privilege escalation", needs=("roles",))
async def idor(ctx: ScanContext):
    ctx.notes[25] = "Covered by IDOR engine check; two-role verification requires engagement roles"
    return []


@register("authz_dor", 30, "Direct object reference manipulation", needs=("roles",))
async def dor(ctx: ScanContext):
    ctx.notes[30] = "Covered by IDOR engine check on crawled object parameters"
    return []
