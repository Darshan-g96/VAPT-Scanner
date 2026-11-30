"""Safe, redacted reproduction guidance for every finding."""

from __future__ import annotations

import shlex
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from scanner.evidence.redaction import redact_text, SENSITIVE_KEYS

STATE_CHANGING = frozenset({
    "uploads", "business_logic", "authentication", "jwt_auth",
    "api_authorization", "api_property_authorization", "api_business_flow",
})

CATEGORY_EXPECTED: Dict[str, str] = {
    "access_control": "An unauthorized role receives a denial or authentication redirect.",
    "authentication": "Invalid credentials, stale sessions and reused session IDs are rejected.",
    "jwt_auth": "The server rejects malformed, unsigned or tampered tokens.",
    "injection_sqli": "Input is parameterized and database errors or timing deltas do not change.",
    "injection_cmdi": "Input is never interpreted by a shell or command interpreter.",
    "injection_other": "Interpreter metacharacters are escaped or rejected without interpreter output.",
    "xss": "Payloads are escaped or sanitized and no script executes in the browser.",
    "headers_cookies": "Required security headers are present; cookies carry Secure, HttpOnly and SameSite.",
    "tls": "Certificates chain to a trusted root, cover the hostname and use approved protocols/ciphers.",
    "uploads": "Unsafe file types are rejected and uploaded files are not directly executable.",
    "rate_limiting": "Repeated requests receive 429/503 responses after the documented threshold.",
    "information_disclosure": "Stack traces, file paths and sensitive values are not returned to clients.",
    "open_redirect": "Only allow-listed redirect targets are accepted.",
    "ssrf": "Outbound requests to arbitrary internal or external hosts are blocked.",
    "business_logic": "Each workflow step, price and status transition is validated server-side.",
    "insecure_storage": "Sensitive values are not stored in browser-accessible storage.",
    "source_secret": "No real credential appears in source, logs or packaged artifacts.",
    "vulnerable_dependency": "Dependencies are patched to versions that are not affected.",
    "misconfiguration": "The service uses its documented hardened configuration.",
    "denial_of_service": "Oversized or pathological input is bounded without excessive resource use.",
    "api_authorization": "A second principal receives a denial for another principal's object or privileged function.",
    "api_authentication": "Every protected API operation rejects requests without the expected authenticated identity.",
    "api_property_authorization": "Only allow-listed properties are writable; server-owned fields cannot be set by the client.",
    "api_resource_consumption": "Per-principal quotas and payload bounds reject excessive or repeated requests.",
    "api_business_flow": "Each workflow step and state transition is bound to the validated principal and resource.",
    "api_injection": "API input is validated and encoded and never reaches an interpreter or active output context.",
    "api_inventory": "Introspection and API documentation are restricted to authorized environments.",
    "api_misconfiguration": "The API contract and runtime configuration match the hardened baseline.",
    "api_tool_finding": "The optional tool observation is reproduced and verified before remediation is accepted.",
    "infrastructure_exposure": "Only authorized management services are reachable and service exposure matches the network baseline.",
    "infrastructure_tls": "Certificate, protocol and cipher settings match the approved TLS baseline.",
    "cloud_posture": "The authoritative account/subscription/project configuration matches the hardened cloud baseline.",
    "container_posture": "Workload manifests follow the hardened container and Kubernetes baseline.",
    "infrastructure_secret": "No real credential remains in source, configuration or deployment artifacts.",
    "infrastructure_tool": "The optional tool observation is reproduced against authoritative configuration before closure.",
}


def safe_url(value: str, payload: str = "", parameter: str = "") -> str:
    """Return a redacted URL, optionally adding one test payload."""
    try:
        parts = urlsplit(str(value or ""))
    except Exception:
        return redact_text(str(value or ""), limit=300)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port:
        host = f"{host}:{parts.port}"
    query: List[tuple[str, str]] = []
    for key, val in parse_qsl(parts.query, keep_blank_values=True):
        if SENSITIVE_KEYS.search(key):
            query.append((key, "[REDACTED]"))
        else:
            query.append((key, redact_text(val, limit=120)))
    if parameter and payload and parameter not in {k for k, _ in query}:
        query.append((parameter, redact_text(payload, limit=120)))
    return redact_text(urlunsplit((
        parts.scheme, host, parts.path, urlencode(query), ""
    )), limit=400)


def build_curl(finding: Dict[str, Any]) -> str:
    method = str(finding.get("method") or "GET").upper()
    url = safe_url(
        str(finding.get("url", "")),
        payload=str(finding.get("payload") or finding.get("test_value") or ""),
        parameter=str(finding.get("parameter", "")),
    )
    if method == "GET":
        return f"curl -i --path-as-is {shlex.quote(url)}"
    data = ""
    if finding.get("parameter") and finding.get("payload"):
        param = redact_text(str(finding["parameter"]), limit=80)
        value = redact_text(str(finding["payload"]), limit=120)
        data = f" --data {shlex.quote(f'{param}={value}')}"
    return f"curl -i -X {shlex.quote(method)}{data} {shlex.quote(url)}"


def build_reproduction(finding: Dict[str, Any]) -> Dict[str, Any]:
    category = str(finding.get("category", "misconfiguration"))
    url = safe_url(str(finding.get("url", "")))
    payload = redact_text(str(finding.get("payload") or finding.get("test_value") or ""), limit=120)
    parameter = str(finding.get("parameter", ""))

    steps = [
        f"Open or replay the captured request for {url} from an authorized test session.",
    ]
    if parameter and payload:
        steps.append(
            f"Set the {parameter!r} value to the captured test payload {payload!r}; "
            "leave all other parameters unchanged."
        )
    else:
        steps.append("Resend the captured request without changing unrelated parameters.")
    steps.append("Compare the response with the captured baseline and record only status, headers and redacted fragments.")
    if category in ("xss", "open_redirect", "headers_cookies"):
        steps.append("Use a disposable browser profile; do not replay against production user sessions.")
    if category in STATE_CHANGING:
        steps.append("Use a dedicated test account and rollback any state change after the observation.")

    actual = redact_text(
        str(finding.get("technical_proof") or finding.get("evidence") or finding.get("description") or ""),
        limit=300,
    ) or "See the linked request/response artifact for the observed behavior."

    cleanup = (
        "Revert worker/test state, delete uploaded test files and revoke any test tokens created for this check."
        if category in STATE_CHANGING else
        "No state-changing action is required for reproduction; close the disposable session and discard temporary tokens."
    )

    return {
        "summary": f"Safely re-observe {finding.get('name', 'the finding')} using captured, redacted evidence.",
        "steps": steps,
        "curl": build_curl(finding),
        "burp": (
            "In Burp Repeater, load the linked request, replace credential headers with a test-session "
            "token, send once as baseline and once with the recorded payload, then compare status, "
            "headers and normalized response bodies. Do not log real session cookies."
        ),
        "expected": CATEGORY_EXPECTED.get(category, "The application enforces its documented security control."),
        "actual": actual,
        "cleanup": cleanup,
        "safety_notes": [
            "Only replay against a target you are authorized to test.",
            "Credential headers and tokens are redacted; supply a disposable test credential locally.",
        ],
    }
