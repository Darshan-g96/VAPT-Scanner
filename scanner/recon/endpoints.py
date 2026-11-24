"""
Endpoint extraction and parameter discovery from crawled URLs and forms.
"""

import re
from urllib.parse import urlparse, parse_qs
from typing import List, Dict, Set


def extract_endpoints(urls: List[str], forms: List[dict]) -> List[dict]:
    """
    Extract unique endpoints with parameters from URLs and forms.
    Returns list of endpoint dicts for scanning.
    """
    endpoints = []
    seen: Set[str] = set()

    # From URLs - extract paths with query parameters
    for url in urls:
        parsed = urlparse(url)
        path = parsed.path
        params = parse_qs(parsed.query)

        # Create endpoint signature
        param_names = sorted(params.keys())
        sig = f"{path}?{','.join(param_names)}" if param_names else path

        if sig not in seen:
            seen.add(sig)
            endpoints.append({
                "url": url,
                "path": path,
                "method": "GET",
                "parameters": [{"name": k, "type": "query", "values": v} for k, v in params.items()],
                "source": "crawl"
            })

    # From forms
    for form in forms:
        action = form.get("action", "")
        method = form.get("method", "GET").upper()
        inputs = form.get("inputs", [])

        # Determine parameter types
        params = []
        for inp in inputs:
            ptype = "body" if method in ("POST", "PUT", "PATCH") else "query"
            params.append({
                "name": inp["name"],
                "type": ptype,
                "input_type": inp.get("type", "text"),
                "value": inp.get("value", "")
            })

        sig = f"{action}?{','.join(sorted(p['name'] for p in params))}"
        if sig not in seen:
            seen.add(sig)
            endpoints.append({
                "url": action,
                "path": urlparse(action).path,
                "method": method,
                "parameters": params,
                "source": "form",
                "source_url": form.get("source_url", "")
            })

    return endpoints


def find_idor_candidates(endpoints: List[dict]) -> List[dict]:
    """
    Find endpoints that look like they accept object identifiers.
    Returns endpoints with suspicious numeric/UUID parameters.
    """
    idor_patterns = [
        r".*[_-]?id$",
        r".*[_-]?uuid$",
        r".*[_-]?guid$",
        r".*[_-]?pk$",
        r".*[_-]?key$",
        r"^id$",
        r"^user[_-]?id$",
        r"^account[_-]?id$",
        r"^order[_-]?id$",
        r"^document[_-]?id$",
        r"^file[_-]?id$",
    ]

    candidates = []
    for ep in endpoints:
        for param in ep.get("parameters", []):
            name = param["name"].lower()
            for pattern in idor_patterns:
                if re.match(pattern, name, re.IGNORECASE):
                    candidates.append({
                        "endpoint": ep,
                        "parameter": param,
                        "reason": f"Parameter '{param['name']}' matches IDOR pattern"
                    })
                    break
    return candidates


def find_api_endpoints(endpoints: List[dict]) -> List[dict]:
    """Filter endpoints that look like API endpoints."""
    api_paths = [r"/api/", r"/v\d+/", r"/graphql", r"/rest/", r"\.json$", r"\.xml$"]
    api_endpoints = []
    for ep in endpoints:
        path = ep.get("path", "")
        for pattern in api_paths:
            if re.search(pattern, path):
                api_endpoints.append(ep)
                break
    return api_endpoints


def find_auth_endpoints(endpoints: List[dict]) -> List[dict]:
    """Find authentication-related endpoints."""
    auth_patterns = [
        r"/login", r"/signin", r"/auth", r"/oauth", r"/token",
        r"/register", r"/signup", r"/password", r"/reset",
        r"/2fa", r"/mfa", r"/verify"
    ]
    auth_endpoints = []
    for ep in endpoints:
        path = ep.get("path", "").lower()
        for pattern in auth_patterns:
            if re.search(pattern, path):
                auth_endpoints.append(ep)
                break
    return auth_endpoints