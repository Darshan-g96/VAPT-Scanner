"""Category-specific validation and false-positive reasoning.

The guiding rule: a finding is CONFIRMED only when positive technical evidence
exists. A lack of context, a missing artifact or an ambiguous baseline never
becomes FALSE_POSITIVE; it stays manual or inconclusive.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from scanner.validation.status import (
    CONFIRMED, FALSE_POSITIVE, INCONCLUSIVE, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
)

ROOT_CAUSE = {
    "jwt_auth": "Token issuance or validation policy does not enforce expected cryptographic and claim requirements.",
    "authentication": "Authentication or session lifecycle control is incomplete or not consistently enforced.",
    "access_control": "Server-side authorization decision is missing or inconsistent across roles and objects.",
    "injection_sqli": "Untrusted input reaches a database interpreter without adequate parameterization.",
    "injection_cmdi": "Untrusted input reaches an operating-system command interpreter.",
    "injection_other": "Untrusted input reaches an interpreter or parser without sufficient validation.",
    "xss": "Untrusted input is rendered in an active browser context without context-aware encoding.",
    "headers_cookies": "Response security headers or cookie attributes are not applied consistently.",
    "tls": "Transport configuration, certificate management or cipher selection is weakened.",
    "dns": "DNS records, delegation, zone information or email authentication records are misconfigured.",
    "browser": "Client-side code or browser-observed interfaces were not reviewed for security controls.",
    "uploads": "File validation, storage or retrieval controls are insufficient.",
    "rate_limiting": "Request throttling is absent or not observable at the tested path.",
    "information_disclosure": "Error handling or file exposure reveals implementation details.",
    "open_redirect": "Redirect targets are not restricted to a trusted allow-list.",
    "ssrf": "Server-side fetch destinations are not restricted.",
    "business_logic": "Workflow steps or state transitions are not validated server-side.",
    "insecure_storage": "Sensitive data is placed in client-accessible storage.",
    "source_secret": "Credentials or sensitive material are exposed in source, logs or artifacts.",
    "vulnerable_dependency": "A component version with known weaknesses is present.",
    "denial_of_service": "Input size or execution cost is not bounded.",
    "misconfiguration": "Configuration does not match the expected hardened baseline.",
    "api_authorization": "Object or function authorization decision is missing or inconsistent between API principals.",
    "api_authentication": "API authentication state is not enforced consistently for the compared roles.",
    "api_property_authorization": "Client-supplied object properties are bound without a server-side allow-list.",
    "api_resource_consumption": "Request cost or throttling limits are not bounded by server-side policy.",
    "api_business_flow": "Multi-step API workflow state is not bound and validated on the server.",
    "api_injection": "Untrusted API input reaches an interpreter or active output context without validation.",
    "api_inventory": "API surface documentation, introspection or versioning exposure was not restricted.",
    "api_misconfiguration": "API contract or deployment configuration does not match the expected hardened baseline.",
    "api_tool_finding": "An optional API tool reported an observation that still requires independent verification.",
    "infrastructure_exposure": "Network service exposure or management interface placement does not match the hardened infrastructure baseline.",
    "infrastructure_tls": "Transport or certificate configuration does not match the approved TLS baseline.",
    "cloud_posture": "Declared cloud configuration contains an indicator that differs from the hardened account baseline.",
    "container_posture": "Container or Kubernetes manifest settings differ from the hardened workload baseline.",
    "infrastructure_secret": "Sensitive material may be present in infrastructure configuration or repository content.",
    "infrastructure_tool": "An optional infrastructure tool reported an observation that still requires owner verification.",
}

TECHNICAL_IMPACT = {
    "jwt_auth": "If accepted by the server, a crafted token could bypass authentication or authorization.",
    "authentication": "Account takeover, session reuse or user enumeration may be possible.",
    "access_control": "Unauthorized access to another user's or role's resources may be possible.",
    "injection_sqli": "Data confidentiality, integrity and availability may be affected through database access.",
    "injection_cmdi": "Arbitrary command execution with the application's privileges may be possible.",
    "xss": "Script execution in a victim's browser may expose sessions or perform actions as the victim.",
    "headers_cookies": "Browser-side protections or cookie confidentiality may be weakened.",
    "tls": "An attacker with a suitable network position may intercept or downgrade traffic.",
    "dns": "Zone data may be disclosed, or mail may be accepted from unauthorized senders.",
    "browser": "Unreviewed client-side interfaces may expose data or actions to unauthorized users.",
    "uploads": "A stored malicious file may be retrieved or executed depending on server configuration.",
    "rate_limiting": "Automated credential or resource abuse may not be throttled.",
    "information_disclosure": "Implementation details may assist an attacker in further exploitation.",
    "business_logic": "Workflow state, price or approval controls may be bypassable.",
    "denial_of_service": "Resource consumption may degrade service availability.",
    "api_authorization": "One principal may read or change another principal's protected API object or function.",
    "api_authentication": "A protected API operation may be reachable without the expected authenticated identity.",
    "api_property_authorization": "A caller may set object properties that should be controlled only by the server.",
    "api_resource_consumption": "Automated requests may consume disproportionate server capacity.",
    "api_business_flow": "A workflow step, price or approval transition may be bypassed or replayed.",
    "api_injection": "Injected API input may execute in an interpreter or a client-side active context.",
    "api_inventory": "Undocumented or introspectable API interfaces may expose implementation detail.",
    "api_misconfiguration": "Weak API contract or deployment settings may expose unintended behavior.",
    "api_tool_finding": "Impact depends on verification of the optional tool's reported observation.",
    "infrastructure_exposure": "An unnecessarily reachable management or data service may widen the attack surface.",
    "infrastructure_tls": "Weak transport parameters may allow interception, downgrade or certificate-trust failures.",
    "cloud_posture": "A misconfigured cloud account, role, storage resource or logging setting may expose data or permissions.",
    "container_posture": "An over-privileged or externally exposed workload may permit host or cluster compromise.",
    "infrastructure_secret": "A real credential disclosed in configuration could allow unauthorized access.",
    "infrastructure_tool": "Impact depends on verification of the optional tool's reported observation.",
}

REMEDIATION = {
    "access_control": "Enforce authorization on the server for every object and role, and return a generic denial.",
    "injection_sqli": "Use parameterized queries and reject or escape untrusted input; avoid verbose database errors.",
    "xss": "Apply context-aware output encoding, safe DOM APIs and a restrictive Content Security Policy.",
    "jwt_auth": "Validate signature, algorithm, audience, issuer and expiry; reject unsigned or unexpected tokens.",
    "headers_cookies": "Set the missing security headers and mark session cookies Secure, HttpOnly and SameSite.",
    "tls": "Disable legacy protocols and ciphers, install a trusted certificate and enable hostname verification.",
    "dns": "Restrict zone transfers to authorized secondaries and publish valid SPF, DMARC and DKIM records.",
    "browser": "Review GraphQL/WebSocket authorization and remove untrusted sources from DOM sinks.",
    "uploads": "Validate type and extension server-side, store uploads outside the web root and serve them safely.",
    "rate_limiting": "Apply per-account and per-IP rate limits with 429 responses and exponential backoff.",
    "information_disclosure": "Return generic error pages and suppress stack traces, paths and raw driver text.",
    "business_logic": "Validate each workflow step, price and status transition on the server with state binding.",
    "api_authorization": "Enforce object- and function-level authorization server-side for every API principal and resource.",
    "api_authentication": "Require and verify the authenticated identity on every protected API operation.",
    "api_property_authorization": "Bind only an explicit allow-list of client-writable properties; derive privileged fields server-side.",
    "api_resource_consumption": "Apply per-principal and per-operation quotas, payload bounds and 429 responses.",
    "api_business_flow": "Bind workflow state, price and identity server-side and reject replayed or skipped steps.",
    "api_injection": "Validate and encode API input for its output context and avoid dangerous interpreter sinks.",
    "api_inventory": "Restrict introspection and documentation to authorized environments and maintain an API inventory.",
    "api_misconfiguration": "Apply the hardened API baseline to contracts, environments and deployment metadata.",
    "api_tool_finding": "Reproduce the optional tool observation with a controlled request before treating it as a vulnerability.",
    "infrastructure_exposure": "Restrict management and data services to authorized networks and apply the hardened service baseline.",
    "infrastructure_tls": "Disable legacy protocols and ciphers, install a trusted hostname-matching certificate and validate the full chain.",
    "cloud_posture": "Apply the organization's hardened cloud baseline, restrict public access and enable centralized logging.",
    "container_posture": "Drop privileges, pin images, avoid host namespaces/paths and restrict external service exposure.",
    "infrastructure_secret": "Remove secrets from source and configuration, rotate any real credential and use a managed secret store.",
    "infrastructure_tool": "Verify the tool output against the authoritative infrastructure configuration before remediation.",
}

TOOL_CONFIRM = re.compile(r"(?i)(is vulnerable|vulnerable to|confirmed|exploitable|\"vulnerable\"\s*:\s*true|template-id)")
TOOL_NEGATE = re.compile(r"(?i)(not vulnerable|false positive|no vulnerability|no injection found)")
SQL_ERROR = re.compile(r"(?i)(sql syntax|mysql|ora-\d|sqlstate|unclosed quotation|pg_query|sqlite)")
_SOFT_404_CATEGORIES = frozenset({
    "access_control", "authentication", "injection_sqli", "injection_cmdi",
    "injection_other", "information_disclosure", "open_redirect", "ssrf",
    "uploads", "business_logic", "denial_of_service",
})

# Only findings whose proof depends on response *content* can be contradicted
# by a not-found/fallback body. Server banners, cookies and header state cannot.
_CONTENT_TYPES = frozenset({
    "exposed_file", "stack_trace", "stack_leak", "verbose_error", "debug_mode",
    "directory_listing", "admin_interface", "forced_browsing", "idor",
    "idor_candidate", "rbac_violation", "vertical_escalation",
    "parameter_tampering", "path_traversal", "lfi", "rfi",
    "sqli", "form_sqli", "blind_sqli", "command_injection", "osi",
    "xpath_injection", "ldap_injection", "ssti", "xss", "form_xss",
    "dom_xss", "ssrf", "open_redirect", "redirect", "logic_replay",
    "workflow_bypass", "price_manipulation", "coupon_reuse", "race_probe",
    "status_manipulation", "role_switch_hint", "header_injection",
    "crlf_injection", "deserialization",
})

SENSITIVE_BODY = re.compile(
    r"(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*[:=]\s*[^<>\s]{6,}|api[_-]?key\s*[:=]\s*[^<>\s]{8,})"
)
STACK_BODY = re.compile(r"(?i)(traceback|at\s+[\w$.]+\(.*:\d+:\d+\)|\bfatal error\b|\bexception\b)")


def _text(finding: Dict[str, Any]) -> str:
    return " ".join(str(finding.get(key, "")) for key in (
        "type", "name", "description", "evidence", "payload", "tool", "template_id",
    ))


def _informational(finding: Dict[str, Any]) -> bool:
    ftype = str(finding.get("type", "")).lower()
    return ftype in {"recon_info", "error"} or str(finding.get("severity", "")).lower() == "info" and ftype == "nuclei"


def contradictions(
    finding: Dict[str, Any], category: str, snapshot: Optional[Any],
    index: Any,
) -> Optional[str]:
    """Return a reason only when *positive contradictory* evidence exists."""
    if TOOL_NEGATE.search(_text(finding)):
        return "Tool output explicitly reports the target as not vulnerable."

    if snapshot is not None:
        reason = index.is_waf_block(snapshot)
        if reason:
            return f"{reason}; the detection cannot be attributed to the application."
        # A not-found/fallback body only contradicts findings that depend on
        # response content. Header, TLS and throttling observations remain
        # valid on an application's generic successful page.
        if (category in _SOFT_404_CATEGORIES
                and str(finding.get("type", "")).lower() in _CONTENT_TYPES):
            reason = index.is_soft_404(snapshot)
            if reason:
                return f"{reason}; the response is not proof of exposed functionality."
        reason = index.is_auth_redirect(snapshot)
        if reason and category in {"access_control", "information_disclosure", "business_logic"}:
            return f"{reason}; access was denied rather than granted."

        status = int(snapshot.status_code or 0)
        if category == "headers_cookies" and status >= 400:
            return f"Header/cookie evidence was captured from an HTTP {status} error response."

    return None


def _category_validation(
    finding: Dict[str, Any], category: str, snapshot: Optional[Any],
    baseline: Dict[str, Any], raw_artifact: bool,
) -> Tuple[str, str, str, List[str]]:
    """Return (status, proof, impact, missing_evidence)."""
    text = _text(finding)
    ftype = str(finding.get("type", "")).lower()
    missing: List[str] = []
    if snapshot is None:
        missing.append("captured request/response")
    if not raw_artifact:
        missing.append("raw tool output artifact")
    if not finding.get("payload") and not finding.get("test_value"):
        missing.append("test payload/value")
    if not baseline.get("compared"):
        missing.append("baseline/test comparison")

    if category == "manual":
        return NEEDS_MANUAL_VERIFICATION, "Check requires human verification by design.", "Unknown until manually verified.", []
    if category == "info":
        return NOT_TESTED, "Informational observation; no vulnerability assertion.", "Not applicable.", []

    if category == "headers_cookies":
        if ftype in {"missing_header", "cookie_security", "dangerous_header"} and snapshot is not None:
            status = int(snapshot.status_code or 0)
            if 200 <= status < 400:
                proof = str(finding.get("evidence") or "Security header/cookie state observed on a successful response.")
                return CONFIRMED, proof, TECHNICAL_IMPACT.get(category, ""), []
        if ftype == "exposed_file":
            if snapshot is not None and SENSITIVE_BODY.search(snapshot.body or ""):
                return CONFIRMED, "Sensitive content was returned in the response body.", TECHNICAL_IMPACT.get(category, ""), []
            return NEEDS_MANUAL_VERIFICATION, "HEAD 200 was observed; content was not verified with GET.", "Exposure is unconfirmed until file content is verified.", ["GET body verification"]
        return NEEDS_MANUAL_VERIFICATION, "Header/cookie state was not tied to a successful response.", "Unknown until verified on a successful response.", missing

    if category == "tls":
        if ftype == "cert_validation" and ("expired" in text.lower() or "hostname" in text.lower() or "san" in text.lower()):
            proof = str(finding.get("evidence") or "Certificate property observed.")
            return CONFIRMED, proof, TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "TLS property was sampled; a full handshake/certificate-chain review is required.", "Unknown until the TLS configuration is independently verified.", ["full TLS handshake enumeration"]

    if category == "dns":
        # Only an actually transferred zone from an authorized nameserver can
        # be confirmed. Discovery, banners, CNAMEs and timeouts are not proof.
        if ftype == "axfr_success" and finding.get("confirmed_evidence") and raw_artifact:
            proof = str(finding.get("evidence") or finding.get("technical_proof") or "Zone transfer returned resource records.")
            return CONFIRMED, proof, TECHNICAL_IMPACT.get(category, ""), []
        if finding.get("severity") == "info" or ftype in {"dnssec_info", "spf_present", "dmarc_present", "dkim_present", "dkim_unavailable"}:
            return NOT_TESTED, "DNS observation recorded as reconnaissance information.", "Not applicable.", []
        return NEEDS_MANUAL_VERIFICATION, "DNS observation was not independently verified as exploitable.", "Unknown until the DNS configuration is reviewed against the authoritative source.", []

    if category in {"injection_sqli", "injection_cmdi", "injection_other"}:
        if TOOL_CONFIRM.search(text) and raw_artifact:
            return CONFIRMED, "A dedicated injection tool reported this specific target as vulnerable and its raw output was preserved.", TECHNICAL_IMPACT.get(category, ""), []
        if baseline.get("compared") and baseline.get("changed") and SQL_ERROR.search(text):
            return CONFIRMED, "A database error pattern appeared only after the test payload and the baseline was preserved.", TECHNICAL_IMPACT.get(category, ""), []
        if "elapsed" in text or "second" in text.lower():
            return INCONCLUSIVE, "Timing difference observed without a usable baseline delta.", "Unknown; network jitter may explain the timing.", ["repeatable timing baseline"]
        return NEEDS_MANUAL_VERIFICATION, "Error string or tool output was observed without independent confirmation.", "Unknown until interpreter behavior is verified.", missing

    if category == "xss":
        body = (snapshot.body or "") if snapshot is not None else ""
        payload = str(finding.get("payload") or finding.get("test_value") or "")
        browser_proof = bool(
            finding.get("browser_execution_proof") and raw_artifact
            and finding.get("execution_marker")
        )
        if ftype == "dom_xss":
            if browser_proof and finding.get("dom_origin_confirmed"):
                proof = str(
                    finding.get("technical_proof") or finding.get("evidence")
                    or "A client-side source-to-sink path executed in the authorized browser context."
                )
                return CONFIRMED, proof, TECHNICAL_IMPACT.get(category, ""), []
            return NEEDS_MANUAL_VERIFICATION, (
                "DOM origin was not proven by client-side source-to-sink execution; "
                "browser execution alone does not establish a DOM-based origin."
            ), "Unknown until a client-side source/sink path is demonstrated.", ["client-side source-to-sink proof"]
        if browser_proof:
            proof = str(
                finding.get("technical_proof") or finding.get("evidence")
                or "A marker payload executed in the authorized browser context."
            )
            return CONFIRMED, proof, TECHNICAL_IMPACT.get(category, ""), []
        if payload and payload in body and re.search(r"(?i)(<script|onerror=|javascript:)", body):
            return CONFIRMED, "The exact payload is reflected in an active HTML/JS context in the captured response.", TECHNICAL_IMPACT.get(category, ""), []
        if TOOL_CONFIRM.search(text) and raw_artifact:
            return CONFIRMED, "A dedicated XSS tool reported a finding for this target and its raw output was preserved.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Payload reflection was observed but exploitability was not demonstrated.", "Unknown until browser-context execution is verified.", missing

    if category == "access_control":
        if finding.get("roles_compared") or (baseline.get("compared") and baseline.get("changed") and finding.get("authorization_context")):
            return CONFIRMED, "Authorization behavior differs across compared roles or objects in the captured responses.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "HTTP status/body difference alone does not prove an authorization bypass.", "Unknown until a second role or object-level authorization check is performed.", ["cross-role or cross-object authorization comparison"]

    if category == "authentication":
        return NEEDS_MANUAL_VERIFICATION, "Authentication observation was heuristic and was not independently verified.", "Unknown until a controlled login/session test is performed.", ["controlled authentication verification"]

    if category == "jwt_auth":
        if TOOL_CONFIRM.search(text) and raw_artifact and "template-id" in text.lower():
            return CONFIRMED, "A JWT template confirmed server-side acceptance of the crafted token.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "JWT properties were decoded from a token; server acceptance was not tested.", "Unknown until crafted-token acceptance is verified.", ["server-side token acceptance test"]

    if category == "uploads":
        if re.search(r"(?i)(stored at|retrievable|uploaded file downloaded|file url)", text) and baseline.get("compared") and baseline.get("changed"):
            return CONFIRMED, "An uploaded test artifact was retrievable and produced a changed response.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Upload success text was observed without retrieval or execution proof.", "Unknown until the stored file is retrieved safely.", ["safe stored-file retrieval"]

    if category == "rate_limiting":
        return INCONCLUSIVE, "Absence of 429/503 in a client-paced burst does not establish missing throttling.", "Unknown until the server-side threshold is known.", ["threshold-aware rate-limit test"]

    if category == "information_disclosure":
        if ftype == "exposed_file" and finding.get("content_verified") and snapshot is not None:
            return CONFIRMED, (
                "GET response body contained a signature specific to the probed file "
                "and did not match the not-found/fallback baseline."
            ), TECHNICAL_IMPACT.get(category, ""), []
        if STACK_BODY.search((snapshot.body or "") if snapshot is not None else "") or (
            baseline.get("compared") and baseline.get("changed") and STACK_BODY.search(text)
        ):
            return CONFIRMED, "Implementation detail or stack trace was present in the captured response.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Disclosure indicator was heuristic and was not tied to sensitive response content.", "Unknown until the response content is reviewed.", ["sensitive-content review"]

    if category == "business_logic":
        if finding.get("state_verified"):
            return CONFIRMED, "Server-side state change was verified for the manipulated workflow.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Status-code success alone does not prove a business-logic flaw.", "Unknown until server-side state is compared.", ["state verification"]

    if category == "denial_of_service":
        if "redos" in ftype or "elapsed" in text:
            return INCONCLUSIVE, "Latency observation lacks a normalized repeated baseline.", "Unknown until repeated measurements isolate the application cost.", ["repeated timing baseline"]
        return NEEDS_MANUAL_VERIFICATION, "Resource indicator requires separate measurement.", "Unknown until resource cost is measured.", ["resource measurement"]

    if category == "ssrf":
        if finding.get("outbound_observed"):
            return CONFIRMED, "An outbound request to the controlled test host was observed.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "SSRF indicator requires out-of-band confirmation.", "Unknown until a controlled callback is observed.", ["out-of-band callback"]

    if category == "api_authorization":
        roles = finding.get("roles_compared") or []
        if ftype == "bola":
            refs = finding.get("evidence_refs") or []
            if (raw_artifact and len(refs) >= 2 and len(roles) >= 2
                    and finding.get("object_marker_confirmed")):
                return CONFIRMED, (
                    "The second principal's response contained the first principal's "
                    "protected resource marker in two preserved redacted exchanges."
                ), TECHNICAL_IMPACT.get(category, ""), []
            return NEEDS_MANUAL_VERIFICATION, (
                "Unauthorized object access was not proven with two role exchanges and "
                "a protected-resource marker; status codes alone are insufficient."
            ), "Unknown until cross-principal object access is proven.", ["two-role object marker evidence"]
        if ftype in {"bfla", "graphql_authz"}:
            if (raw_artifact and len(roles) >= 2
                    and (finding.get("state_verified") or finding.get("content_verified"))):
                return CONFIRMED, (
                    "The lower-privilege principal produced a verified protected state/content "
                    "change on the disposable test resource."
                ), TECHNICAL_IMPACT.get(category, ""), []
            return NEEDS_MANUAL_VERIFICATION, (
                "Function-level authorization was not proven by state or content verification; "
                "an HTTP status change alone is insufficient."
            ), "Unknown until a protected function effect is verified.", ["verified state/content change"]
        return NEEDS_MANUAL_VERIFICATION, "API authorization observation requires role comparison.", "Unknown until tested with two configured principals.", ["two-role comparison"]

    if category == "api_authentication":
        if (raw_artifact and finding.get("unauthenticated_access_confirmed")
                and finding.get("content_verified")):
            return CONFIRMED, "A protected API response was returned without authentication and its content was verified.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Authentication state was inferred from HTTP status rather than verified content.", "Unknown until an unauthenticated content check is preserved.", ["unauthenticated content proof"]

    if category == "api_property_authorization":
        if raw_artifact and finding.get("state_verified") and finding.get("disposable_resource"):
            return CONFIRMED, "A restricted property was written to the disposable resource and verified after the request.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Property write was not verified on a disposable resource.", "Unknown until the persisted object is compared.", ["post-write state verification"]

    if category == "api_resource_consumption":
        return INCONCLUSIVE, (
            "A client-paced bounded burst cannot establish a server-side throttling threshold; "
            "status changes alone are not confirmation."
        ), "Unknown until the configured server threshold is known.", ["threshold-aware server-side proof"]

    if category == "api_business_flow":
        if raw_artifact and finding.get("state_verified") and finding.get("disposable_resource"):
            return CONFIRMED, "Server-side state changed after the replayed or reordered workflow.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Business-flow success was not tied to verified state on a disposable resource.", "Unknown until workflow state is compared.", ["workflow state verification"]

    if category == "api_injection":
        if raw_artifact and finding.get("active_context_confirmed") and finding.get("payload"):
            return CONFIRMED, "The exact benign marker appeared in an active output context in the captured response.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Injection marker was observed without an active interpreter/browser context.", "Unknown until context-specific exploitability is verified.", ["active-context proof"]

    if category == "api_inventory":
        if finding.get("severity") == "info" or ftype == "api_surface":
            return NOT_TESTED, "API surface observation recorded as reconnaissance information.", "Not applicable.", []
        if ftype == "graphql_introspection" and raw_artifact and finding.get("schema_content_confirmed"):
            return CONFIRMED, "The GraphQL introspection response contained actual schema types and fields.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "API inventory observation was not corroborated by schema content or a reviewed contract.", "Unknown until the exposed interface is reviewed.", ["schema content or contract proof"]

    if category == "api_misconfiguration":
        if finding.get("severity") == "info":
            return NOT_TESTED, "API contract observation recorded as informational review material.", "Not applicable.", []
        if raw_artifact and (finding.get("content_verified") or finding.get("state_verified")):
            return CONFIRMED, "The API configuration issue was tied to verified response content or state.", TECHNICAL_IMPACT.get(category, ""), []
        return NEEDS_MANUAL_VERIFICATION, "Contract review is not proof of runtime API behavior.", "Unknown until the configured contract is compared with runtime behavior.", ["runtime configuration proof"]

    if category in {
        "infrastructure_exposure", "infrastructure_tls", "cloud_posture",
        "container_posture", "infrastructure_secret", "infrastructure_tool",
    }:
        return NEEDS_MANUAL_VERIFICATION, (
            "A redacted infrastructure observation was preserved; banners, versions, "
            "status codes and unvalidated tool output are not treated as proof."
        ), TECHNICAL_IMPACT.get(category, ""), ["authoritative configuration or owner verification"]

    if category == "api_tool_finding":
        return NEEDS_MANUAL_VERIFICATION, (
            "Optional API tool output was preserved but is not treated as independent confirmation."
        ), "Unknown until the reported request is reproduced and reviewed.", ["controlled reproduction of tool finding"]

    return NEEDS_MANUAL_VERIFICATION, "Automated evidence is insufficient for confirmation.", TECHNICAL_IMPACT.get(category, "Impact unknown pending verification."), missing


def validate(
    finding: Dict[str, Any], category: str, snapshot: Optional[Any],
    index: Any, baseline: Dict[str, Any], raw_artifact: bool,
) -> Dict[str, Any]:
    """Return validation fields for one finding."""
    if _informational(finding):
        return {
            "validation_status": NOT_TESTED,
            "technical_proof": "Informational observation; no vulnerability assertion.",
            "technical_impact": "Not applicable.",
            "missing_evidence": [],
            "contradictions": [],
        }

    contradiction = contradictions(finding, category, snapshot, index)
    if contradiction:
        return {
            "validation_status": FALSE_POSITIVE,
            "technical_proof": "Contradictory response evidence was captured.",
            "technical_impact": "No vulnerability impact; contradictory evidence observed.",
            "missing_evidence": [],
            "contradictions": [contradiction],
        }

    status, proof, impact, missing = _category_validation(
        finding, category, snapshot, baseline, raw_artifact
    )

    # Missing context is recorded for every unconfirmed finding. It is never
    # converted into a false positive; ambiguity stays with the reviewer.
    if status != CONFIRMED:
        context_missing: List[str] = []
        if snapshot is None:
            context_missing.append("captured request/response")
        if not raw_artifact:
            context_missing.append("raw tool output artifact")
        if not finding.get("payload") and not finding.get("test_value"):
            context_missing.append("test payload/value")
        if not baseline.get("compared"):
            context_missing.append("baseline/test comparison")
        for item in context_missing:
            if item not in missing:
                missing.append(item)

    return {
        "validation_status": status,
        "technical_proof": proof or "Automated evidence was collected but is not conclusive.",
        "technical_impact": impact,
        "missing_evidence": missing,
        "contradictions": [],
    }
