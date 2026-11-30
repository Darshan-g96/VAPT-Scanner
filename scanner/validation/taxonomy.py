"""Curated taxonomy mappings. Only publicly documented references are emitted."""

from __future__ import annotations

from typing import Any, Dict, List

from scanner.api.owasp import api_refs_for_category

CWE_BASE = "https://cwe.mitre.org/data/definitions/{id}.html"
OWASP_TOP10 = "https://owasp.org/Top10/{slug}/"
WSTG_BASE = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
CHEAT_BASE = "https://cheatsheetseries.owasp.org/cheatsheets/{page}"


def _ref(name: str, url: str) -> Dict[str, str]:
    return {"name": name, "url": url}


def _cwe(*ids: int) -> List[Dict[str, str]]:
    return [_ref(f"CWE-{i}", CWE_BASE.format(id=i)) for i in ids]


def _top10(*slugs: str) -> List[Dict[str, str]]:
    return [_ref(s.replace("_", " ").replace("2021 ", "A")[:60], OWASP_TOP10.format(slug=s)) for s in slugs]


def _wstg(*sections: str) -> List[Dict[str, str]]:
    return [_ref(f"WSTG {s}", WSTG_BASE + s) for s in sections]


def _cheat(*pages: str) -> List[Dict[str, str]]:
    return [_ref(p.replace("_", " "), CHEAT_BASE.format(page=p)) for p in pages]


CATEGORY_TAXONOMY: Dict[str, Dict[str, List[Dict[str, str]]]] = {
    "jwt_auth": {
        "cwe": _cwe(287, 347, 327, 613),
        "owasp": _top10("A07_2021-Identification_and_Authentication_Failures"),
        "wstg": _wstg("04-Authentication_Testing/", "06-Session_Management_Testing/"),
        "cheat_sheets": _cheat("JSON_Web_Token_for_Java_Cheat_Sheet.html", "Authentication_Cheat_Sheet.html"),
        "vendor": [],
    },
    "authentication": {
        "cwe": _cwe(287, 307, 384, 522, 613),
        "owasp": _top10("A07_2021-Identification_and_Authentication_Failures"),
        "wstg": _wstg("04-Authentication_Testing/", "06-Session_Management_Testing/"),
        "cheat_sheets": _cheat("Authentication_Cheat_Sheet.html", "Session_Management_Cheat_Sheet.html"),
        "vendor": [],
    },
    "access_control": {
        "cwe": _cwe(200, 639, 862, 863),
        "owasp": _top10("A01_2021-Broken_Access_Control"),
        "wstg": _wstg("05-Authorization_Testing/"),
        "cheat_sheets": _cheat("Authorization_Cheat_Sheet.html"),
        "vendor": [],
    },
    "injection_sqli": {
        "cwe": _cwe(89),
        "owasp": _top10("A03_2021-Injection"),
        "wstg": _wstg("07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("SQL_Injection_Prevention_Cheat_Sheet.html", "Query_Parameterization_Cheat_Sheet.html"),
        "vendor": [],
    },
    "injection_cmdi": {
        "cwe": _cwe(78),
        "owasp": _top10("A03_2021-Injection"),
        "wstg": _wstg("07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("OS_Command_Injection_Defense_Cheat_Sheet.html"),
        "vendor": [],
    },
    "injection_other": {
        "cwe": _cwe(74, 90, 91, 643),
        "owasp": _top10("A03_2021-Injection"),
        "wstg": _wstg("07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("Injection_Prevention_Cheat_Sheet.html"),
        "vendor": [],
    },
    "xss": {
        "cwe": _cwe(79),
        "owasp": _top10("A03_2021-Injection"),
        "wstg": _wstg("08-Client_Side_Testing/"),
        "cheat_sheets": _cheat("Cross_Site_Scripting_Prevention_Cheat_Sheet.html", "DOM_based_XSS_Prevention_Cheat_Sheet.html"),
        "vendor": [],
    },
    "headers_cookies": {
        "cwe": _cwe(1004, 614, 1275, 1021, 942, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Session_Management_Cheat_Sheet.html", "HTTP_Strict_Transport_Security_Cheat_Sheet.html"),
        "vendor": [],
    },
    "tls": {
        "cwe": _cwe(295, 326, 327),
        "owasp": _top10("A02_2021-Cryptographic_Failures"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Transport_Layer_Protection_Cheat_Sheet.html"),
        "vendor": [],
    },
    "dns": {
        "cwe": _cwe(350, 357),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": [],
        "vendor": [],
    },
    "browser": {
        "cwe": _cwe(79, 200),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("12-Client-Side_Testing/"),
        "cheat_sheets": _cheat("DOM_based_XSS_Prevention_Cheat_Sheet.html"),
        "vendor": [],
    },
    "uploads": {
        "cwe": _cwe(22, 434, 646),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("File_Upload_Cheat_Sheet.html"),
        "vendor": [],
    },
    "rate_limiting": {
        "cwe": _cwe(307, 770),
        "owasp": _top10("A07_2021-Identification_and_Authentication_Failures"),
        "wstg": _wstg("04-Authentication_Testing/"),
        "cheat_sheets": _cheat("Authentication_Cheat_Sheet.html", "REST_Security_Cheat_Sheet.html"),
        "vendor": [],
    },
    "information_disclosure": {
        "cwe": _cwe(200, 209, 538),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("08-Client_Side_Testing/", "09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Error_Handling_Cheat_Sheet.html"),
        "vendor": [],
    },
    "open_redirect": {
        "cwe": _cwe(601),
        "owasp": _top10("A01_2021-Broken_Access_Control"),
        "wstg": _wstg("05-Authorization_Testing/"),
        "cheat_sheets": _cheat("Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"),
        "vendor": [],
    },
    "ssrf": {
        "cwe": _cwe(918),
        "owasp": _top10("A10_2021-Server_Side_Request_Forgery"),
        "wstg": _wstg("07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"),
        "vendor": [],
    },
    "business_logic": {
        "cwe": _cwe(840, 862),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("10-Business_Logic_Testing/"),
        "cheat_sheets": _cheat("Transaction_Authorization_Cheat_Sheet.html"),
        "vendor": [],
    },
    "insecure_storage": {
        "cwe": _cwe(312, 922),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("08-Client_Side_Testing/"),
        "cheat_sheets": _cheat("HTML5_Security_Cheat_Sheet.html"),
        "vendor": [],
    },
    "source_secret": {
        "cwe": _cwe(798, 312),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Secrets_Management_Cheat_Sheet.html"),
        "vendor": [],
    },
    "vulnerable_dependency": {
        "cwe": _cwe(1104, 1035),
        "owasp": _top10("A06_2021-Vulnerable_and_Outdated_Components"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Vulnerable_Dependency_Management_Cheat_Sheet.html"),
        "vendor": [],
    },
    "misconfiguration": {
        "cwe": _cwe(16, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Configuration_Hardening_Cheat_Sheet.html"),
        "vendor": [],
    },
    "denial_of_service": {
        "cwe": _cwe(400, 770),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Denial_of_Service_Cheat_Sheet.html"),
        "vendor": [],
    },
    "api_authorization": {
        "cwe": _cwe(639, 862, 863),
        "owasp": _top10("A01_2021-Broken_Access_Control"),
        "wstg": _wstg("05-Authorization_Testing/"),
        "cheat_sheets": _cheat("Authorization_Cheat_Sheet.html", "REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_authorization"),
    },
    "api_authentication": {
        "cwe": _cwe(287, 306, 307, 613),
        "owasp": _top10("A07_2021-Identification_and_Authentication_Failures"),
        "wstg": _wstg("04-Authentication_Testing/"),
        "cheat_sheets": _cheat("Authentication_Cheat_Sheet.html", "REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_authentication"),
    },
    "api_property_authorization": {
        "cwe": _cwe(915, 862),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("05-Authorization_Testing/", "07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_property_authorization"),
    },
    "api_resource_consumption": {
        "cwe": _cwe(307, 400, 770),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_resource_consumption"),
    },
    "api_business_flow": {
        "cwe": _cwe(840, 862),
        "owasp": _top10("A04_2021-Insecure_Design"),
        "wstg": _wstg("10-Business_Logic_Testing/"),
        "cheat_sheets": _cheat("Transaction_Authorization_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_business_flow"),
    },
    "api_injection": {
        "cwe": _cwe(74, 79, 89, 643),
        "owasp": _top10("A03_2021-Injection"),
        "wstg": _wstg("07-Input_Validation_Testing/"),
        "cheat_sheets": _cheat("Injection_Prevention_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_injection"),
    },
    "api_inventory": {
        "cwe": _cwe(1059, 200),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_inventory"),
    },
    "api_misconfiguration": {
        "cwe": _cwe(16, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_misconfiguration"),
    },
    "api_tool_finding": {
        "cwe": _cwe(16, 200),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("REST_Security_Cheat_Sheet.html"),
        "vendor": api_refs_for_category("api_tool_finding"),
    },
    "infrastructure_exposure": {
        "cwe": _cwe(200, 668, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": [],
        "vendor": [],
    },
    "infrastructure_tls": {
        "cwe": _cwe(295, 326, 327),
        "owasp": _top10("A02_2021-Cryptographic_Failures"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Transport_Layer_Protection_Cheat_Sheet.html"),
        "vendor": [],
    },
    "cloud_posture": {
        "cwe": _cwe(16, 200, 284, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": [],
        "vendor": [],
    },
    "container_posture": {
        "cwe": _cwe(250, 668, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Docker_Image_Cheat_Sheet.html"),
        "vendor": [],
    },
    "infrastructure_secret": {
        "cwe": _cwe(798, 312, 522),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": _cheat("Secrets_Management_Cheat_Sheet.html"),
        "vendor": [],
    },
    "infrastructure_tool": {
        "cwe": _cwe(16, 693),
        "owasp": _top10("A05_2021-Security_Misconfiguration"),
        "wstg": _wstg("09-Configuration_and_Deployment_Management_Testing/"),
        "cheat_sheets": [],
        "vendor": [],
    },
    "manual": {
        "cwe": [], "owasp": [], "wstg": [], "cheat_sheets": [], "vendor": [],
    },
    "info": {
        "cwe": [], "owasp": [], "wstg": [], "cheat_sheets": [], "vendor": [],
    },
}

EXACT_TYPES: Dict[str, str] = {
    "jwt_none_alg": "jwt_auth", "jwt_symmetric_alg": "jwt_auth",
    "jwt_weak_secret_risk": "jwt_auth", "jwt_no_expiration": "jwt_auth",
    "jwt_no_not_before": "jwt_auth", "jwt_no_issuer": "jwt_auth",
    "jwt_no_audience": "jwt_auth", "jwt_jku_x5u": "jwt_auth",
    "jwt_kid": "jwt_auth", "jwt_sensitive_data": "jwt_auth",
    "user_enumeration": "authentication", "session_fixation": "authentication",
    "logout_invalidation": "authentication", "weak_login": "authentication",
    "default_credentials": "authentication",
    "forced_browsing": "access_control", "rbac_violation": "access_control",
    "vertical_escalation": "access_control", "parameter_tampering": "access_control",
    "idor": "access_control", "idor_candidate": "access_control",
    "sqli": "injection_sqli", "form_sqli": "injection_sqli", "blind_sqli": "injection_sqli",
    "command_injection": "injection_cmdi", "osi": "injection_cmdi",
    "xpath_injection": "injection_other", "ldap_injection": "injection_other",
    "ssti": "injection_other", "header_injection": "injection_other",
    "crlf_injection": "injection_other", "deserialization": "injection_other",
    "xss": "xss", "form_xss": "xss", "dom_xss": "xss", "js_source_sink": "xss",
    "browser_confirmed_xss": "xss",
    "cookie_security": "headers_cookies", "missing_header": "headers_cookies",
    "dangerous_header": "headers_cookies",
    "tls_version": "tls", "weak_cipher": "tls", "cert_validation": "tls",
    "unrestricted_upload": "uploads", "path_traversal": "uploads",
    "lfi": "uploads", "rfi": "uploads",
    "no_rate_limit": "rate_limiting", "api_flooding": "rate_limiting",
    "info_disclosure": "information_disclosure", "exposed_file": "information_disclosure",
    "stack_trace": "information_disclosure", "stack_leak": "information_disclosure",
    "verbose_error": "information_disclosure", "debug_mode": "information_disclosure",
    "redirect": "open_redirect", "open_redirect": "open_redirect",
    "ssrf": "ssrf",
    "logic_replay": "business_logic", "workflow_bypass": "business_logic",
    "price_manipulation": "business_logic", "coupon_reuse": "business_logic",
    "race_probe": "business_logic", "status_manipulation": "business_logic",
    "role_switch_hint": "business_logic",
    "insecure_storage": "insecure_storage", "js_secret": "source_secret",
    "source_secret": "source_secret", "exposed_key": "source_secret",
    "weak_hash": "source_secret", "sensitive_log": "information_disclosure",
    "vulnerable_dependency": "vulnerable_dependency",
    "predictable_value": "authentication", "directory_listing": "information_disclosure",
    "admin_interface": "access_control", "large_response": "denial_of_service",
    "redos_indicator": "denial_of_service", "pagination_abuse": "denial_of_service",
    "waf_detected": "info", "recon_info": "info", "manual_hint": "manual",
    "error": "info", "nuclei": "info",
    "axfr_success": "dns", "dns_dangling_cname": "dns", "dns_ns_cname": "dns",
    "dnssec_missing": "dns", "dnssec_chain": "dns", "dnssec_signatures": "dns",
    "spf_missing": "dns", "spf_permissive": "dns", "spf_softfail": "dns",
    "dmarc_missing": "dns", "dmarc_none": "dns",
    "dkim_selector_not_found": "dns", "nse_script": "misconfiguration",
    "browser_recon": "browser", "browser_endpoints": "browser",
    "api_surface": "api_inventory", "api_spec_review": "api_misconfiguration",
    "api_auth_coverage": "api_authentication", "bola": "api_authorization",
    "bfla": "api_authorization", "mass_assignment": "api_property_authorization",
    "api_injection": "api_injection", "api_rate_limit": "api_resource_consumption",
    "graphql_introspection": "api_inventory", "graphql_complexity": "api_resource_consumption",
    "graphql_authz": "api_authorization", "api_business_logic": "api_business_flow",
    "schemathesis_finding": "api_tool_finding", "zap_api_finding": "api_tool_finding",
}

KEYWORD_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("jwt", "jwt_auth"), ("cookie", "headers_cookies"), ("header", "headers_cookies"),
    ("cors", "headers_cookies"), ("clickjack", "headers_cookies"),
    ("tls", "tls"), ("cert", "tls"), ("cipher", "tls"), ("ssl", "tls"),
    ("xss", "xss"), ("script", "xss"),
    ("sqli", "injection_sqli"), ("sql", "injection_sqli"),
    ("command", "injection_cmdi"), ("cmdi", "injection_cmdi"),
    ("inject", "injection_other"), ("ssti", "injection_other"),
    ("upload", "uploads"), ("traversal", "uploads"), ("lfi", "uploads"), ("rfi", "uploads"),
    ("rate", "rate_limiting"), ("flood", "rate_limiting"),
    ("idor", "access_control"), ("authz", "access_control"), ("rbac", "access_control"),
    ("access", "access_control"), ("redirect", "open_redirect"),
    ("login", "authentication"), ("session", "authentication"),
    ("secret", "source_secret"), ("token", "source_secret"),
    ("dependency", "vulnerable_dependency"), ("cve", "vulnerable_dependency"),
    ("info", "information_disclosure"), ("exposed", "information_disclosure"),
    ("logic", "business_logic"), ("manual", "manual"),
    ("bola", "api_authorization"), ("bfla", "api_authorization"),
    ("graphql", "api_inventory"), ("openapi", "api_inventory"),
    ("schemathesis", "api_tool_finding"), ("mass assignment", "api_property_authorization"),
)


def categorize(finding: Dict[str, Any]) -> str:
    """Return a stable category for a finding without guessing proof."""
    explicit = str(finding.get("category", "")).lower()
    if explicit in CATEGORY_TAXONOMY:
        return explicit
    raw = " ".join(str(finding.get(k, "")) for k in ("type", "name", "check_id", "tool")).lower()
    exact = EXACT_TYPES.get(str(finding.get("type", "")).lower())
    if exact:
        return exact
    for keyword, category in KEYWORD_CATEGORIES:
        if keyword in raw:
            return category
    return "misconfiguration"


def taxonomy_for(category: str) -> Dict[str, List[Dict[str, str]]]:
    """Return a normalized, copy-safe taxonomy block."""
    source = CATEGORY_TAXONOMY.get(category, CATEGORY_TAXONOMY["misconfiguration"])
    return {key: [dict(item) for item in value] for key, value in source.items()}
