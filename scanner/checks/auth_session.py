"""Authentication and session checks (checklist 15-24). Needs engagement roles."""

import asyncio
import re
from urllib.parse import urljoin

from scanner.checks import register
from scanner.context import ScanContext

COMMON_PASSWORDS = ["Password123!", "admin", "123456", "qwerty", "letmein", "test123"]
RESET_PATHS = ["/forgot-password", "/password/reset", "/reset-password", "/password/forgot"]
MFA_PATHS = ["/2fa", "/mfa", "/otp", "/verify"]


def _field_string(value):
    return str(value) if value is not None else ""


async def _login(ctx: ScanContext, role: dict, overrides=None, client=None):
    login = role.get("login") or {}
    if not login.get("url"):
        return None
    url = login["url"]
    if url.startswith("/"):
        url = urljoin(ctx.target + "/", url.lstrip("/"))
    if not ctx.allowed(url):
        return None
    fields = {k: _field_string(v) for k, v in (login.get("fields") or {}).items()}
    if overrides:
        fields.update(overrides)
    method = str(login.get("method", "POST")).upper()
    owns_client = client is None
    client = client or ctx.http_client()
    try:
        await ctx.rate_limiter.acquire_async()
        resp = await client.request(method, url, data=fields if method != "GET" else None,
                                    params=fields if method == "GET" else None, timeout=10.0)
        return resp
    except Exception:
        return None
    finally:
        if owns_client:
            await client.aclose()


def _session_value(resp):
    cookies = dict(resp.cookies)
    return cookies.get("session") or cookies.get("sessionid") or cookies.get("JSESSIONID") or ""


@register("auth_enumeration", 16, "Username/email enumeration", needs=("roles",))
async def enumeration(ctx: ScanContext):
    findings = []
    role = ctx.engagement.role()
    login = role.get("login") or {}
    fields = login.get("fields") or {}
    user_field = next((k for k in fields if re.search(r"user|email|login", k, re.I)), "username")
    async with ctx.http_client() as client:
        baseline = await _login(ctx, role, {user_field: "vapt-nonexistent-user-9f3a"}, client)
        if not baseline:
            ctx.notes[16] = "Login request failed; enumeration test not possible"
            return findings
        for username in ctx.engagement.usernames()[:10]:
            resp = await _login(ctx, role, {user_field: username}, client)
            if not resp:
                continue
            difference = (resp.status_code != baseline.status_code or
                          abs(len(resp.text) - len(baseline.text)) > 100)
            if difference:
                findings.append({
                    "type": "user_enumeration", "name": "Possible username enumeration",
                    "severity": "medium", "description": f"Response for '{username}' differs from a nonexistent user",
                    "url": str(resp.url), "parameter": user_field, "evidence":
                        f"HTTP {baseline.status_code}/{resp.status_code}, "
                        f"length {len(baseline.text)}/{len(resp.text)}",
                    "recommendation": "Return identical responses for valid and invalid usernames",
                })
                break
    return findings


@register("auth_session_fixation", 19, "Session fixation", needs=("roles",))
async def fixation(ctx: ScanContext):
    findings = []
    role = ctx.engagement.role()
    url = ctx.target
    if not ctx.allowed(url):
        return findings
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            pre = await client.get(url, timeout=8.0)
        except Exception:
            return findings
        before = _session_value(pre)
        post = await _login(ctx, role, client=client)
        if post:
            after = _session_value(post)
            if before and before == after:
                findings.append({
                    "type": "session_fixation", "name": "Session identifier not rotated on login",
                    "severity": "high", "description": "Pre-login and post-login session IDs are identical",
                    "url": str(post.url), "evidence": f"session={before}",
                    "recommendation": "Rotate session identifiers on authentication",
                })
    return findings


@register("auth_logout", 22, "Logout invalidation", needs=("roles",))
async def logout(ctx: ScanContext):
    findings = []
    role = ctx.engagement.role()
    logout_path = role.get("logout") or "/logout"
    if not str(logout_path).startswith(("http://", "https://")):
        logout_path = urljoin(ctx.target + "/", str(logout_path).lstrip("/"))
    async with ctx.http_client() as client:
        first = await _login(ctx, role, client=client)
        if not first:
            ctx.notes[22] = "Login failed; logout invalidation not tested"
            return findings
        token = _session_value(first)
        await ctx.rate_limiter.acquire_async()
        try:
            await client.get(logout_path, timeout=8.0)
        except Exception:
            return findings
        await ctx.rate_limiter.acquire_async()
        try:
            protected = await client.get(ctx.target, timeout=8.0)
        except Exception:
            return findings
        if token and "login" not in str(protected.url).lower() and protected.status_code == 200:
            findings.append({
                "type": "logout_invalidation", "name": "Session may remain valid after logout",
                "severity": "medium", "description": "Session cookie still receives a protected response post-logout",
                "url": logout_path, "evidence": f"HTTP {protected.status_code}",
                "recommendation": "Invalidate session state server-side on logout",
            })
    return findings


@register("auth_concurrent", 23, "Concurrent session handling", needs=("roles",))
async def concurrent(ctx: ScanContext):
    findings = []
    role = ctx.engagement.role()
    async with ctx.http_client() as client:
        first = await _login(ctx, role, client=client)
        second = await _login(ctx, role, client=client)
    if not first or not second:
        ctx.notes[23] = "Login failed; concurrent session test not possible"
        return findings
    first_id, second_id = _session_value(first), _session_value(second)
    if first_id and second_id and first_id != second_id:
        ctx.add_info(23, "Multiple concurrent sessions accepted",
                     "Two logins produced distinct session identifiers",
                     evidence=f"{first_id[:12]}..., {second_id[:12]}...")
    else:
        ctx.notes[23] = "Session behaviour could not be compared"
    return findings


@register("auth_mfa", 18, "MFA presence check", needs=("roles",))
async def mfa(ctx: ScanContext):
    found = [p for p in MFA_PATHS if any(p in url.lower() for url in ctx.urls)]
    if found:
        ctx.add_info(18, "MFA endpoints present", ", ".join(found), evidence=", ".join(found))
    else:
        ctx.notes[18] = "No MFA endpoint discovered; enforcement and bypass require manual testing"
    return []


@register("auth_bruteforce", 15, "Login brute-force resistance",
          needs=("roles", "intrusive"), safety="I")
async def bruteforce(ctx: ScanContext):
    findings = []
    role = ctx.engagement.role()
    login = role.get("login") or {}
    fields = login.get("fields") or {}
    pass_field = next((k for k in fields if re.search(r"pass|pwd", k, re.I)), "password")
    user_field = next((k for k in fields if re.search(r"user|email|login", k, re.I)), "username")
    username = _field_string(fields.get(user_field)) or ctx.engagement.usernames()[0]
    attempts = 0
    async with ctx.http_client() as client:
        known = await _login(ctx, role, client=client)
        for password in COMMON_PASSWORDS:
            resp = await _login(ctx, role, {user_field: username, pass_field: password}, client)
            attempts += 1
            if not resp:
                continue
            if known and ("login" not in str(resp.url).lower() and resp.status_code == known.status_code
                          and "invalid" not in resp.text.lower()):
                findings.append({
                    "type": "weak_login", "name": "Common password accepted",
                    "severity": "critical", "description": f"Password '{password}' was accepted for {username}",
                    "url": str(resp.url), "recommendation": "Enforce a strong password policy and MFA",
                })
                break
            if resp.status_code in (429, 403):
                ctx.add_info(15, "Brute-force throttling observed", f"After {attempts} attempts")
                break
    if not findings and attempts >= len(COMMON_PASSWORDS):
        ctx.notes[15] = f"{attempts} bounded attempts; no weak password accepted"
    return findings


@register("auth_password_policy", 17, "Password policy", needs=("roles", "intrusive"), safety="I")
async def password_policy(ctx: ScanContext):
    signup = next((u for u in ctx.urls if re.search(r"signup|register", u, re.I)), None)
    if not signup:
        ctx.notes[17] = "No registration endpoint crawled; password policy needs manual review"
        return []
    return [{
        "type": "manual_hint", "name": "Registration endpoint available for password policy review",
        "severity": "info", "description": signup, "url": signup,
        "recommendation": "Test length, complexity and reuse rules against this endpoint",
    }]


@register("auth_reset", 24, "Password reset flow", needs=("roles", "intrusive"), safety="I")
async def reset(ctx: ScanContext):
    findings = []
    for path in RESET_PATHS:
        url = urljoin(ctx.target + "/", path.lstrip("/"))
        resp = await _login(ctx, {"login": {"url": url, "method": "GET"}})
        if resp and resp.status_code == 200:
            findings.append({
                "type": "manual_hint", "name": "Password reset endpoint reachable",
                "severity": "info", "description": "Reset token reuse and expiry require manual validation",
                "url": url, "recommendation": "Verify single-use, expiry and rate limits for reset tokens",
            })
    return findings
