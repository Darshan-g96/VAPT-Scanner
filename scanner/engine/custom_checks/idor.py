"""
IDOR (Insecure Direct Object Reference) checks.
Tests numeric/UUID parameters for authorization bypass.
"""

import asyncio
import re
import uuid
from typing import Any, Dict, List, Optional
import httpx
from scanner.engine.custom_checks.safety import allowed, scope_finding
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.fingerprint import (
    FingerprintIndex, normalize_body, response_fingerprint,
)
from scanner.evidence.redaction import redact_text


# Test payloads for IDOR testing
IDOR_TEST_VALUES = {
    "numeric": ["1", "2", "999", "0", "-1"],
    "uuid": [
        "00000000-0000-0000-0000-000000000000",
        "11111111-1111-1111-1111-111111111111",
        str(uuid.uuid4()),
    ],
    "string": ["test", "admin", "user", "1'", "1 OR 1=1"],
}


def is_numeric_id(value: str) -> bool:
    """Check if value looks like a numeric identifier."""
    return value.isdigit() or (value.startswith("-") and value[1:].isdigit())


def is_uuid(value: str) -> bool:
    """Check if value looks like a UUID."""
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


async def test_idor_parameter(
    client: httpx.AsyncClient,
    base_url: str,
    endpoint: Dict,
    param: Dict,
    rate_limiter: RateLimiter
) -> List[dict]:
    """Test a single parameter for IDOR."""
    findings = []
    param_name = param["name"]
    # Crawled query params store a list of values; form params store a single one.
    values = param.get("values") or []
    original_value = str(param.get("value") or (values[0] if values else ""))

    # Determine test values based on original value type
    test_values = []
    if is_numeric_id(original_value):
        test_values = IDOR_TEST_VALUES["numeric"]
    elif is_uuid(original_value):
        test_values = IDOR_TEST_VALUES["uuid"]
    else:
        # Try both numeric and UUID
        test_values = IDOR_TEST_VALUES["numeric"] + IDOR_TEST_VALUES["uuid"]

    # Skip if we can't determine a good test
    if not test_values:
        return findings

    method = endpoint.get("method", "GET")
    url = endpoint["url"]
    params = {p["name"]: p.get("value", "") for p in endpoint.get("parameters", [])}

    # Get baseline response
    await rate_limiter.acquire_async()
    try:
        if method == "GET":
            baseline = await client.get(url, params=params, timeout=10.0)
        else:
            baseline = await client.request(method, url, data=params, timeout=10.0)
        baseline_len = len(baseline.text)
        baseline_status = baseline.status_code
        baseline_fingerprint = response_fingerprint(
            baseline.status_code, baseline.text, list(baseline.headers)
        )
        baseline_normalized = normalize_body(baseline.text)
    except Exception:
        return findings

    # Test each value
    for test_val in test_values[:3]:  # Limit tests per parameter
        test_params = params.copy()
        test_params[param_name] = test_val

        await rate_limiter.acquire_async()
        try:
            if method == "GET":
                resp = await client.get(url, params=test_params, timeout=10.0)
            else:
                resp = await client.request(method, url, data=test_params, timeout=10.0)

            # Compare normalized response fingerprints, not byte length alone.
            # Dynamic tokens are removed before comparison; a changed status or
            # meaningfully different body is required before reporting.
            test_fingerprint = response_fingerprint(
                resp.status_code, resp.text, list(resp.headers)
            )
            similarity = FingerprintIndex.similarity(
                baseline_normalized, normalize_body(resp.text)
            )
            evidence = (
                f"Baseline: HTTP {baseline_status}, fingerprint {baseline_fingerprint[:12]}, "
                f"{baseline_len} bytes; Test: HTTP {resp.status_code}, "
                f"fingerprint {test_fingerprint[:12]}, {len(resp.text)} bytes; "
                f"normalized similarity {similarity:.2f}"
            )

            if resp.status_code == 200 and test_fingerprint != baseline_fingerprint and similarity < 0.95:
                # Potential IDOR - different object returned
                findings.append({
                    "type": "idor",
                    "name": "Potential IDOR (Insecure Direct Object Reference)",
                    "severity": "medium",
                    "description": f"Parameter '{param_name}' may allow accessing other users' data",
                    "url": str(resp.url),
                    "parameter": param_name,
                    "original_value": original_value,
                    "test_value": test_val,
                    "evidence": evidence,
                    "baseline_status": baseline_status,
                    "test_status": resp.status_code,
                    "baseline_length": baseline_len,
                    "test_length": len(resp.text),
                    "baseline_fingerprint": baseline_fingerprint,
                    "test_fingerprint": test_fingerprint,
                    "baseline_comparison": {
                        "compared": True, "changed": True, "similarity": round(similarity, 3),
                    },
                    "recommendation": "Implement proper authorization checks for object access",
                    "curl_command": build_curl(method, url, test_params)
                })
            elif resp.status_code != baseline_status and resp.status_code < 400:
                # Different status but still success
                findings.append({
                    "type": "idor",
                    "name": "Potential IDOR - Status Change",
                    "severity": "low",
                    "description": f"Parameter '{param_name}' returns different status code",
                    "url": str(resp.url),
                    "parameter": param_name,
                    "original_value": original_value,
                    "test_value": test_val,
                    "evidence": evidence,
                    "recommendation": "Verify authorization is enforced consistently",
                    "curl_command": build_curl(method, url, test_params)
                })

        except Exception:
            continue

    return findings


def build_curl(method: str, url: str, params: dict) -> str:
    """Build a redacted curl command for reproduction."""
    import shlex
    from urllib.parse import urlencode

    safe = {str(k): redact_text(str(v), limit=120) for k, v in params.items()}
    if method == "GET":
        return f"curl -i -X GET {shlex.quote(url + '?' + urlencode(safe))}"
    data = " ".join(f"-d {shlex.quote(f'{k}={v}')}" for k, v in safe.items())
    return f"curl -i -X {shlex.quote(method)} {data} {shlex.quote(url)}"


async def check_idor(
    endpoints: List[dict],
    rate_limiter: RateLimiter,
    *,
    headers: Optional[dict] = None,
    verify_ssl: bool = True,
    ctx: Optional[Any] = None,
) -> List[dict]:
    """Run IDOR checks on all endpoints with suspicious parameters."""
    findings = []

    # Filter endpoints with IDOR-suspicious parameters
    from scanner.recon.endpoints import find_idor_candidates
    candidates = find_idor_candidates(endpoints)

    if not candidates:
        return findings

    request_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }
    if headers:
        request_headers.update(headers)

    if ctx is not None and hasattr(ctx, "http_client"):
        client = ctx.http_client(
            extra_headers=request_headers, timeout=10.0, follow_redirects=False
        )
    else:
        client = httpx.AsyncClient(
            headers=request_headers, timeout=10.0, verify=verify_ssl
        )
    async with client:
        # Test each candidate (limit to avoid too many requests)
        for candidate in candidates[:20]:
            endpoint = candidate["endpoint"]
            param = candidate["parameter"]
            if not allowed(ctx, endpoint["url"]):
                findings.append(scope_finding(endpoint["url"], "IDOR check"))
                continue
            param_findings = await test_idor_parameter(
                client, endpoint["url"], endpoint, param, rate_limiter
            )
            findings.extend(param_findings)

    return findings