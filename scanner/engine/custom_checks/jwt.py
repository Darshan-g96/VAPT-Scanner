"""
JWT (JSON Web Token) security checks.
Tests for common JWT vulnerabilities: none algorithm, weak secrets, key confusion, etc.
"""

import base64
import json
import re
from typing import Any, Dict, List, Optional
import httpx
from scanner.engine.custom_checks.safety import allowed, scope_finding
from scanner.engine.rate_limiter import RateLimiter


def decode_jwt_part(part: str) -> dict:
    """Decode a JWT part (header or payload) without verification."""
    # Add padding if needed
    padding = 4 - len(part) % 4
    if padding != 4:
        part += "=" * padding
    try:
        decoded = base64.urlsafe_b64decode(part)
        return json.loads(decoded)
    except Exception:
        return {}


def analyze_jwt(token: str) -> List[dict]:
    """Analyze a JWT for security issues."""
    findings = []

    parts = token.split(".")
    if len(parts) != 3:
        return findings

    header = decode_jwt_part(parts[0])
    payload = decode_jwt_part(parts[1])

    # Check algorithm
    alg = header.get("alg", "").lower()
    if alg == "none":
        findings.append({
            "type": "jwt_none_alg",
            "name": "JWT 'none' Algorithm",
            "severity": "critical",
            "description": "Token uses 'none' algorithm - no signature verification",
            "evidence": f"Header: {json.dumps(header)}",
            "recommendation": "Reject tokens with 'none' algorithm; use RS256 or ES256"
        })
    elif alg in ("hs256", "hs384", "hs512"):
        findings.append({
            "type": "jwt_symmetric_alg",
            "name": "JWT Symmetric Algorithm (HS*)",
            "severity": "medium",
            "description": f"Token uses symmetric algorithm ({alg}) - vulnerable to key confusion if public key exposed",
            "evidence": f"Header: {json.dumps(header)}",
            "recommendation": "Prefer asymmetric algorithms (RS256, ES256); rotate secrets regularly"
        })

    # Check for weak/guessable secrets (if we can test)
    # This would require a separate offline attack - just flag for review
    if alg.startswith("hs"):
        findings.append({
            "type": "jwt_weak_secret_risk",
            "name": "JWT Weak Secret Risk",
            "severity": "low",
            "description": "Symmetric algorithm in use - verify secret is strong (256+ bits) and rotated",
            "evidence": f"Algorithm: {alg}",
            "recommendation": "Use cryptographically random secret >= 256 bits; rotate periodically"
        })

    # Check expiration
    exp = payload.get("exp")
    if exp is None:
        findings.append({
            "type": "jwt_no_expiration",
            "name": "JWT Missing Expiration",
            "severity": "medium",
            "description": "Token has no expiration (exp claim) - valid forever",
            "evidence": f"Payload: {json.dumps(payload)}",
            "recommendation": "Always include 'exp' claim with reasonable TTL"
        })

    # Check not-before
    nbf = payload.get("nbf")
    if nbf is None:
        findings.append({
            "type": "jwt_no_not_before",
            "name": "JWT Missing Not-Before",
            "severity": "low",
            "description": "Token has no 'nbf' claim - may be used before intended",
            "evidence": f"Payload: {json.dumps(payload)}",
            "recommendation": "Include 'nbf' claim for tokens with future activation"
        })

    # Check issuer/audience
    if not payload.get("iss"):
        findings.append({
            "type": "jwt_no_issuer",
            "name": "JWT Missing Issuer",
            "severity": "low",
            "description": "Token has no 'iss' (issuer) claim",
            "recommendation": "Include 'iss' claim to identify token source"
        })
    if not payload.get("aud"):
        findings.append({
            "type": "jwt_no_audience",
            "name": "JWT Missing Audience",
            "severity": "low",
            "description": "Token has no 'aud' (audience) claim",
            "recommendation": "Include 'aud' claim to restrict token usage"
        })

    # Check for sensitive data in payload
    sensitive_keys = ["password", "secret", "key", "token", "ssn", "credit", "card", "cvv"]
    for key, value in payload.items():
        if any(s in key.lower() for s in sensitive_keys):
            findings.append({
                "type": "jwt_sensitive_data",
                "name": "JWT Contains Sensitive Data",
                "severity": "high",
                "description": f"Payload contains potentially sensitive claim: {key}",
                "evidence": f"Claim: {key} = {str(value)[:50]}",
                "recommendation": "Never put sensitive data in JWT payload (it's base64 encoded, not encrypted)"
            })

    # Check for jku/x5u (JWK Set URL / X.509 URL) - key confusion risk
    if header.get("jku") or header.get("x5u"):
        findings.append({
            "type": "jwt_jku_x5u",
            "name": "JWT JKU/X5U Header Present",
            "severity": "high",
            "description": "Token uses jku or x5u header - allows attacker to specify key source",
            "evidence": f"Header: {json.dumps(header)}",
            "recommendation": "Reject tokens with jku/x5u; use pre-registered keys only"
        })

    # Check for kid (Key ID) - potential key confusion if not validated
    if header.get("kid"):
        findings.append({
            "type": "jwt_kid",
            "name": "JWT Key ID (kid) Present",
            "severity": "info",
            "description": "Token uses 'kid' header - ensure key lookup validates kid against allowlist",
            "evidence": f"kid: {header.get('kid')}",
            "recommendation": "Validate kid against known keys; reject unknown key IDs"
        })

    return findings


def extract_jwt_from_response(resp: httpx.Response) -> List[str]:
    """Extract JWT tokens from response (headers, body, cookies)."""
    tokens = []

    # From Authorization header
    auth = resp.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token.count(".") == 2:
            tokens.append(token)

    # From Set-Cookie headers
    for cookie in resp.headers.get_list("set-cookie"):
        # Look for JWT-like values in cookies
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                _, val = part.split("=", 1)
                if val.count(".") == 2 and len(val) > 50:
                    tokens.append(val)

    # From response body (JSON)
    try:
        data = resp.json()
        if isinstance(data, dict):
            for key in ["token", "access_token", "id_token", "jwt", "authorization"]:
                if key in data and isinstance(data[key], str):
                    val = data[key]
                    if val.count(".") == 2:
                        tokens.append(val)
    except Exception:
        pass

    # From response text (regex)
    jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
    for match in re.finditer(jwt_pattern, resp.text):
        tokens.append(match.group())

    return list(set(tokens))  # Deduplicate


async def check_jwt(
    target: str,
    rate_limiter: RateLimiter,
    *,
    headers: Optional[Dict[str, str]] = None,
    verify_ssl: bool = True,
    ctx: Optional[Any] = None,
) -> List[dict]:
    """Check for JWT vulnerabilities on target."""
    findings = []

    if not allowed(ctx, target):
        return [scope_finding(target, "JWT check")]

    await rate_limiter.acquire_async()
    if ctx is not None and hasattr(ctx, "http_client"):
        client = ctx.http_client(
            extra_headers=headers or {}, timeout=10.0, follow_redirects=True
        )
    else:
        client = httpx.AsyncClient(
            timeout=10.0, follow_redirects=True, headers=headers or {}, verify=verify_ssl
        )
    async with client:
        try:
            resp = await client.get(target)
            tokens = extract_jwt_from_response(resp)

            for token in tokens:
                findings.extend(analyze_jwt(token))

            # Also check login/token endpoints if they exist
            auth_endpoints = ["/login", "/auth/login", "/api/login", "/token", "/oauth/token"]
            for ep in auth_endpoints:
                test_url = target.rstrip("/") + ep
                if not allowed(ctx, test_url):
                    findings.append(scope_finding(test_url, "JWT check"))
                    continue
                await rate_limiter.acquire_async()
                try:
                    # Try POST with empty credentials to see if JWT returned
                    resp = await client.post(test_url, json={}, timeout=5.0)
                    tokens = extract_jwt_from_response(resp)
                    for token in tokens:
                        findings.extend(analyze_jwt(token))
                except Exception:
                    continue

        except Exception as e:
            findings.append({
                "type": "error",
                "name": "JWT Check Failed",
                "severity": "info",
                "description": f"Could not check JWT: {str(e)}",
                "url": target
            })

    return findings