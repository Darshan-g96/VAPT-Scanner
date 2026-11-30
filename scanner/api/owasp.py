"""OWASP API Security Top 10 2023 references for API findings.

Only the Web OWASP Top 10 is used by legacy categories. Every v1.4+ API finding
carries one or more of the references below through its category and through an
explicit ``owasp_api`` field on the finding.
"""

from __future__ import annotations

from typing import Dict, List

BASE = "https://owasp.org/API-Security/editions/2023/en/"

API_TOP10_2023: Dict[str, Dict[str, str]] = {
    "API1:2023": {
        "name": "API1:2023 Broken Object Level Authorization",
        "url": BASE + "0xa1-broken-object-level-authorization/",
    },
    "API2:2023": {
        "name": "API2:2023 Broken Authentication",
        "url": BASE + "0xa2-broken-authentication/",
    },
    "API3:2023": {
        "name": "API3:2023 Broken Object Property Level Authorization",
        "url": BASE + "0xa3-broken-object-property-level-authorization/",
    },
    "API4:2023": {
        "name": "API4:2023 Unrestricted Resource Consumption",
        "url": BASE + "0xa4-unrestricted-resource-consumption/",
    },
    "API5:2023": {
        "name": "API5:2023 Broken Function Level Authorization",
        "url": BASE + "0xa5-broken-function-level-authorization/",
    },
    "API6:2023": {
        "name": "API6:2023 Unrestricted Access to Sensitive Business Flows",
        "url": BASE + "0xa6-unrestricted-access-to-sensitive-business-flows/",
    },
    "API7:2023": {
        "name": "API7:2023 Server Side Request Forgery",
        "url": BASE + "0xa7-server-side-request-forgery/",
    },
    "API8:2023": {
        "name": "API8:2023 Security Misconfiguration",
        "url": BASE + "0xa8-security-misconfiguration/",
    },
    "API9:2023": {
        "name": "API9:2023 Improper Inventory Management",
        "url": BASE + "0xa9-improper-inventory-management/",
    },
    "API10:2023": {
        "name": "API10:2023 Unsafe Consumption of APIs",
        "url": BASE + "0xa10-unsafe-consumption-of-apis/",
    },
}

CATEGORY_API_IDS: Dict[str, tuple[str, ...]] = {
    "api_authorization": ("API1:2023", "API5:2023"),
    "api_authentication": ("API2:2023",),
    "api_property_authorization": ("API3:2023",),
    "api_resource_consumption": ("API4:2023",),
    "api_business_flow": ("API6:2023",),
    "api_injection": ("API8:2023",),
    "api_inventory": ("API9:2023",),
    "api_misconfiguration": ("API8:2023",),
    "api_tool_finding": ("API8:2023", "API9:2023"),
}


def api_refs_for_category(category: str) -> List[dict]:
    """Return copy-safe API Top 10 references for an API category."""
    ids = CATEGORY_API_IDS.get(category, ("API9:2023",))
    return [dict(API_TOP10_2023[item]) for item in ids if item in API_TOP10_2023]
