"""
Security headers and configuration checks.
Lightweight, fast checks for common misconfigurations.
"""

import httpx
from typing import Dict, List, Optional
from scanner.engine.rate_limiter import RateLimiter


# Security headers we check for
SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "HSTS (Strict-Transport-Security)",
        "severity": "medium",
        "description": "Enforces HTTPS, prevents SSL stripping",
        "recommendation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'"
    },
    "content-security-policy": {
        "name": "Content Security Policy (CSP)",
        "severity": "high",
        "description": "Mitigates XSS and data injection attacks",
        "recommendation": "Implement restrictive CSP: default-src 'self'; script-src 'self'..."
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "severity": "medium",
        "description": "Prevents clickjacking via iframe embedding",
        "recommendation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN'"
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "severity": "low",
        "description": "Prevents MIME type sniffing",
        "recommendation": "Add 'X-Content-Type-Options: nosniff'"
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "severity": "low",
        "description": "Controls referrer information sent with requests",
        "recommendation": "Add 'Referrer-Policy: strict-origin-when-cross-origin'"
    },
    "permissions-policy": {
        "name": "Permissions Policy",
        "severity": "low",
        "description": "Controls browser features (camera, mic, geolocation, etc.)",
        "recommendation": "Add 'Permissions-Policy: geolocation=(), microphone=(), camera=()'"
    },
    "cross-origin-opener-policy": {
        "name": "Cross-Origin-Opener-Policy (COOP)",
        "severity": "low",
        "description": "Isolates browsing context from cross-origin documents",
        "recommendation": "Add 'Cross-Origin-Opener-Policy: same-origin'"
    },
    "cross-origin-resource-policy": {
        "name": "Cross-Origin-Resource-Policy (CORP)",
        "severity": "low",
        "description": "Prevents cross-origin resource loading",
        "recommendation": "Add 'Cross-Origin-Resource-Policy: same-origin'"
    },
    "cross-origin-embedder-policy": {
        "name": "Cross-Origin-Embedder-Policy (COEP)",
        "severity": "low",
        "description": "Requires cross-origin resources to explicitly permit embedding",
        "recommendation": "Add 'Cross-Origin-Embedder-Policy: require-corp'"
    },
}

# Information disclosure headers
DISCLOSURE_HEADERS = {
    "server": "Server version disclosure",
    "x-powered-by": "Technology stack disclosure",
    "x-aspnet-version": "ASP.NET version disclosure",
    "x-aspnetmvc-version": "ASP.NET MVC version disclosure",
    "x-drupal-cache": "Drupal version disclosure",
    "x-generator": "CMS/Generator disclosure",
}

# Dangerous headers
DANGEROUS_HEADERS = {
    "access-control-allow-origin": {
        "check": lambda v: v == "*",
        "name": "CORS Wildcard (*)",
        "severity": "medium",
        "description": "Allows any origin to access resources",
        "recommendation": "Restrict to specific trusted origins"
    },
    "access-control-allow-credentials": {
        "check": lambda v: v.lower() == "true",
        "name": "CORS Credentials with Wildcard",
        "severity": "high",
        "description": "Allows credentials with wildcard origin (if ACAO is *)",
        "recommendation": "Never use credentials with wildcard origin"
    },
}

# Cookie security flags
def check_cookie_security(headers: httpx.Headers) -> List[dict]:
    """Check Set-Cookie headers for security flags."""
    findings = []
    cookies = headers.get_list("set-cookie")
    for cookie in cookies:
        cookie_lower = cookie.lower()
        issues = []

        if "secure" not in cookie_lower:
            issues.append("Missing 'Secure' flag (cookie sent over HTTP)")
        if "httponly" not in cookie_lower:
            issues.append("Missing 'HttpOnly' flag (accessible to JavaScript)")
        if "samesite" not in cookie_lower:
            issues.append("Missing 'SameSite' attribute (CSRF risk)")
        elif "samesite=none" in cookie_lower and "secure" not in cookie_lower:
            issues.append("SameSite=None requires Secure flag")

        if issues:
            findings.append({
                "type": "cookie_security",
                "name": "Insecure Cookie Configuration",
                "severity": "medium",
                "description": "; ".join(issues),
                "evidence": cookie[:200],
                "recommendation": "Add Secure; HttpOnly; SameSite=Strict (or Lax)"
            })
    return findings


async def check_headers(
    target: str,
    rate_limiter: RateLimiter,
    *,
    headers: Optional[dict] = None,
    verify_ssl: bool = True,
) -> List[dict]:
    """Run all header checks against target."""
    findings = []

    await rate_limiter.acquire_async()
    async with httpx.AsyncClient(
        timeout=10.0, follow_redirects=True, headers=headers or {}, verify=verify_ssl
    ) as client:
        try:
            resp = await client.get(target)
            headers = resp.headers

            # Check security headers
            for header_key, info in SECURITY_HEADERS.items():
                if header_key not in headers:
                    findings.append({
                        "type": "missing_header",
                        "name": f"Missing {info['name']}",
                        "severity": info["severity"],
                        "description": info["description"],
                        "url": str(resp.url),
                        "recommendation": info["recommendation"],
                        "evidence": f"Header '{header_key}' not present"
                    })

            # Check disclosure headers
            for header_key, desc in DISCLOSURE_HEADERS.items():
                if header_key in headers:
                    findings.append({
                        "type": "info_disclosure",
                        "name": f"Information Disclosure: {desc}",
                        "severity": "low",
                        "description": f"Header reveals: {headers[header_key]}",
                        "url": str(resp.url),
                        "recommendation": f"Remove or obfuscate {header_key} header",
                        "evidence": f"{header_key}: {headers[header_key]}"
                    })

            # Check dangerous headers. Credentials are only risky in combination
            # with a wildcard origin, not on their own.
            wildcard_origin = headers.get("access-control-allow-origin", "").strip() == "*"
            for header_key, check_info in DANGEROUS_HEADERS.items():
                if header_key in headers:
                    if header_key == "access-control-allow-credentials" and not wildcard_origin:
                        continue
                    value = headers[header_key]
                    if check_info["check"](value):
                        findings.append({
                            "type": "dangerous_header",
                            "name": check_info["name"],
                            "severity": check_info["severity"],
                            "description": check_info["description"],
                            "url": str(resp.url),
                            "recommendation": check_info["recommendation"],
                            "evidence": f"{header_key}: {value}"
                        })

            # Check cookies
            for cookie_finding in check_cookie_security(headers):
                cookie_finding["url"] = str(resp.url)
                findings.append(cookie_finding)

            # Check for exposed files (quick HEAD requests)
            exposed_files = await check_exposed_files(client, target, rate_limiter)
            findings.extend(exposed_files)

        except Exception as e:
            findings.append({
                "type": "error",
                "name": "Header Check Failed",
                "severity": "info",
                "description": f"Could not fetch headers: {str(e)}",
                "url": target
            })

    return findings


async def check_exposed_files(
    client: httpx.AsyncClient,
    base_url: str,
    rate_limiter: RateLimiter
) -> List[dict]:
    """Check for commonly exposed sensitive files."""
    findings = []

    sensitive_files = [
        (".git/HEAD", "Git repository exposed"),
        (".env", "Environment file exposed"),
        (".env.production", "Production env file exposed"),
        ("config.json", "Config file exposed"),
        ("docker-compose.yml", "Docker compose exposed"),
        ("Dockerfile", "Dockerfile exposed"),
        ("backup.zip", "Backup archive exposed"),
        ("backup.tar.gz", "Backup archive exposed"),
        ("db.sql", "Database dump exposed"),
        ("phpinfo.php", "PHP info page exposed"),
        ("server-status", "Apache status page exposed"),
        ("actuator/health", "Spring Boot actuator exposed"),
        ("metrics", "Prometheus metrics exposed"),
    ]

    for path, desc in sensitive_files:
        await rate_limiter.acquire_async()
        try:
            url = base_url.rstrip("/") + "/" + path
            resp = await client.head(url, timeout=5.0)
            if resp.status_code == 200:
                severity = "high" if path in (".git/HEAD", ".env", "db.sql") else "medium"
                findings.append({
                    "type": "exposed_file",
                    "name": desc,
                    "severity": severity,
                    "description": f"Accessible at {url}",
                    "url": url,
                    "recommendation": f"Remove or restrict access to {path}",
                    "evidence": f"HTTP {resp.status_code}"
                })
        except Exception:
            continue

    return findings