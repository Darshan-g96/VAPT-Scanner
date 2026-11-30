"""
Form-input fuzzing checks.

Uses endpoints harvested by the crawler (source="form") and tests each safe
input for reflected XSS and SQL error disclosure. Only same-origin URLs that
were actually crawled are tested, and every request passes through the shared
rate limiter.
"""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx

from scanner.engine.custom_checks.safety import allowed, scope_finding
from scanner.engine.rate_limiter import RateLimiter

XSS_MARKER = "vaptxss9f3a"
XSS_PAYLOADS = (
    f"<script>alert('{XSS_MARKER}')</script>",
    f'\"><img src=x onerror=alert(\'{XSS_MARKER}\')>',
)
SQLI_PAYLOADS = ("'", "' OR '1'='1")
SQL_ERROR_PATTERNS = (
    "you have an error in your sql syntax",
    "sql syntax",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "mysql_fetch",
    "pg_query",
    "postgresql",
    "sqlite",
    "ora-01756",
    "ora-00933",
)

UNSAFE_INPUT_TYPES = {"password", "file", "hidden", "submit", "button", "image", "reset"}
SENSITIVE_PARAM_RE = re.compile(r"(csrf|xsrf|nonce|session|token|signature|__)", re.I)

MAX_FORM_ENDPOINTS = 10
MAX_INPUTS_PER_FORM = 2


def select_form_inputs(endpoint: Dict, include_post: bool = False) -> List[Dict]:
    """Return the safe inputs of a crawled form that should be fuzzed."""
    if endpoint.get("source") != "form":
        return []
    method = str(endpoint.get("method", "GET")).upper()
    if method not in ("GET", "POST") or (method == "POST" and not include_post):
        return []

    selected = []
    for param in endpoint.get("parameters", []):
        name = str(param.get("name", ""))
        input_type = str(param.get("input_type", "text")).lower()
        if not name or input_type in UNSAFE_INPUT_TYPES:
            continue
        if SENSITIVE_PARAM_RE.search(name):
            continue
        selected.append(param)
        if len(selected) >= MAX_INPUTS_PER_FORM:
            break
    return selected


def looks_like_xss_reflection(body: str) -> bool:
    """True when our XSS marker is reflected in an unescaped HTML context."""
    lowered = body.lower()
    return (
        XSS_MARKER in body
        and ("<script" in lowered or "onerror=" in lowered)
        and "&lt;script" not in lowered
    )


def looks_like_sql_error(body: str) -> Optional[str]:
    """Return the database error fragment found in *body*, if any."""
    lowered = body.lower()
    for pattern in SQL_ERROR_PATTERNS:
        if pattern in lowered:
            return pattern
    return None


def _snippet(text: str, needle: str, width: int = 160) -> str:
    index = text.lower().find(needle.lower())
    if index < 0:
        return text[:width]
    start = max(0, index - 40)
    return text[start:start + width]


def _curl_command(method: str, url: str, params: Dict[str, str]) -> str:
    if method == "GET":
        return f"curl -X GET '{url}?{urlencode(params)}'"
    values = " ".join(f"-d '{key}={value}'" for key, value in params.items())
    return f"curl -X {method} {values} '{url}'"


async def _send(
    client: httpx.AsyncClient,
    endpoint: Dict,
    params: Dict[str, str],
    rate_limiter: RateLimiter,
) -> Optional[httpx.Response]:
    await rate_limiter.acquire_async()
    try:
        method = str(endpoint.get("method", "GET")).upper()
        if method == "GET":
            return await client.get(endpoint["url"], params=params, timeout=10.0)
        return await client.request(method, endpoint["url"], data=params, timeout=10.0)
    except Exception:
        return None


async def check_forms(
    endpoints: List[Dict],
    rate_limiter: RateLimiter,
    *,
    headers: Optional[Dict[str, str]] = None,
    verify_ssl: bool = True,
    include_post: bool = False,
    ctx: Optional[Any] = None,
) -> List[Dict]:
    """Fuzz crawled form inputs for reflected XSS and SQL error disclosure."""
    findings: List[Dict] = []
    form_endpoints = [ep for ep in endpoints if ep.get("source") == "form"][:MAX_FORM_ENDPOINTS]
    if not form_endpoints:
        return findings

    request_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }
    if headers:
        request_headers.update(headers)

    if ctx is not None and hasattr(ctx, "http_client"):
        client = ctx.http_client(
            extra_headers=request_headers, timeout=10.0, follow_redirects=True
        )
    else:
        client = httpx.AsyncClient(
            headers=request_headers, timeout=10.0, follow_redirects=True, verify=verify_ssl
        )
    async with client:
        for endpoint in form_endpoints:
            if not allowed(ctx, endpoint["url"]):
                findings.append(scope_finding(endpoint["url"], "Form fuzz check"))
                continue
            inputs = select_form_inputs(endpoint, include_post)
            if not inputs:
                continue

            method = str(endpoint.get("method", "GET")).upper()
            url = endpoint["url"]
            base_params = {
                param["name"]: str(param.get("value", ""))
                for param in endpoint.get("parameters", [])
            }
            baseline = await _send(client, endpoint, base_params, rate_limiter)
            if baseline is None:
                continue

            baseline_error = looks_like_sql_error(baseline.text)

            for param in inputs:
                name = param["name"]
                xss_found = sql_found = False

                for payload in XSS_PAYLOADS:
                    if xss_found:
                        break
                    test_params = dict(base_params)
                    test_params[name] = payload
                    response = await _send(client, endpoint, test_params, rate_limiter)
                    if response is None or not looks_like_xss_reflection(response.text):
                        continue
                    xss_found = True
                    findings.append({
                        "type": "form_xss",
                        "name": "Reflected XSS in form input",
                        "severity": "high",
                        "description": (
                            f"Form input '{name}' reflects an unescaped HTML/JS payload"
                        ),
                        "url": str(response.url),
                        "parameter": name,
                        "form_action": url,
                        "method": method,
                        "payload": payload,
                        "evidence": _snippet(response.text, XSS_MARKER),
                        "recommendation": "HTML-escape output and apply a strict Content Security Policy",
                        "curl_command": _curl_command(method, url, test_params),
                    })

                for payload in SQLI_PAYLOADS:
                    if sql_found:
                        break
                    test_params = dict(base_params)
                    test_params[name] = payload
                    response = await _send(client, endpoint, test_params, rate_limiter)
                    if response is None:
                        continue

                    error = looks_like_sql_error(response.text)
                    status_error = response.status_code >= 500 and baseline.status_code < 500
                    if not (error and not baseline_error) and not status_error:
                        continue
                    sql_found = True
                    evidence = error or f"HTTP {baseline.status_code} -> {response.status_code}"
                    findings.append({
                        "type": "form_sqli",
                        "name": "SQL error disclosure via form input",
                        "severity": "medium",
                        "description": (
                            f"Form input '{name}' triggers a database error or server failure"
                        ),
                        "url": str(response.url),
                        "parameter": name,
                        "form_action": url,
                        "method": method,
                        "payload": payload,
                        "evidence": _snippet(response.text, evidence),
                        "recommendation": "Use parameterized queries and suppress detailed database errors",
                        "curl_command": _curl_command(method, url, test_params),
                    })

    return findings
