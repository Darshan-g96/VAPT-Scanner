"""Map legacy custom-check / Nuclei finding types onto checklist item IDs.

The original scanner produced findings without checklist attribution. This
module supplies that attribution so those findings contribute to coverage
alongside the new checklist checks.
"""

from typing import Dict, List, Optional

# finding type -> (checklist id, partial?)
TYPE_MAP: Dict[str, tuple] = {
    # header / cookie checks
    "cookie_security": (21, False),
    "missing_header": (74, False),
    "info_disclosure": (74, False),
    "dangerous_header": (65, False),
    "exposed_file": (79, False),
    # form fuzzing
    "form_xss": (34, False),
    "form_sqli": (32, False),
    # idor
    "idor": (25, False),
    "idor_candidate": (30, True),
    # jwt
    "jwt_none_alg": (70, True),
    "jwt_symmetric_alg": (70, True),
    "jwt_weak_secret_risk": (70, True),
    "jwt_no_expiration": (70, True),
    "jwt_no_not_before": (70, True),
    "jwt_no_issuer": (70, True),
    "jwt_no_audience": (70, True),
    "jwt_sensitive_data": (63, False),
    "jwt_jku_x5u": (73, True),
    "jwt_kid": (73, True),
    # Nuclei categories
    "sqli": (32, False),
    "xss": (34, False),
    "lfi": (49, False),
    "rfi": (50, False),
    "path_traversal": (48, False),
    "open_redirect": (66, False),
    "cors": (65, False),
    "clickjacking": (64, False),
    "stack_trace": (78, False),
    "debug_mode": (77, False),
}


def attribute(findings: List[dict]) -> int:
    """Add checklist_id to legacy findings in place. Returns attributed count."""
    count = 0
    for finding in findings:
        if finding.get("checklist_id"):
            continue
        mapping = TYPE_MAP.get(str(finding.get("type", "")).lower())
        if mapping:
            finding["checklist_id"] = mapping[0]
            if mapping[1]:
                finding["partial"] = True
            count += 1
    return count


def checklist_for(finding: dict) -> Optional[int]:
    if finding.get("checklist_id"):
        return finding["checklist_id"]
    mapping = TYPE_MAP.get(str(finding.get("type", "")).lower())
    return mapping[0] if mapping else None
