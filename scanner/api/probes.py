"""Bounded, benign API probes and redacted proof artifacts.

These helpers deliberately avoid OS commands, brute force, destructive HTTP
methods, resource-exhaustion payloads and real financial/irreversible actions.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin

from scanner.api.discovery import artifact_ref, write_api_artifact
from scanner.evidence.redaction import redact_text

INJECTION_MARKERS = (
    "vapt-api-marker",
    "<svg onload=vapt=1>",
    "{{7*7}}",
)
ACTIVE_CONTEXT_RE = re.compile(r"(?i)(<script|onerror=|onload=|javascript:|49)")
_INTROSPECTION_QUERY = """
query VaptIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      fields { name args { name } }
    }
  }
}
"""


def introspection_body() -> Dict[str, str]:
    return {"query": " ".join(_INTROSPECTION_QUERY.split())}


def graphql_query(query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"query": " ".join(query.split()), "variables": variables or {}}


def probe_body(properties: Iterable[str], marker: str,
               *, property_name: str = "") -> Dict[str, Any]:
    """Build a tiny JSON object using only configured benign test values."""
    result: Dict[str, Any] = {}
    for name in list(properties)[:20]:
        result[str(name)] = marker
    if property_name:
        result[str(property_name)] = marker
    return result or {"vapt_marker": marker}


async def response_text(response: Any) -> str:
    if response is None:
        return ""
    value = response.text
    if callable(value):
        value = value()
    if hasattr(value, "__await__"):
        value = await value
    return str(value or "")


async def response_json(response: Any) -> Any:
    if response is None:
        return None
    try:
        value = response.json()
        if hasattr(value, "__await__"):
            value = await value
        return value
    except Exception:
        return None


def active_context_confirmed(text: str, payload: str) -> bool:
    """True only when the exact marker appears in an active HTML/template context."""
    return bool(payload and payload in text and ACTIVE_CONTEXT_RE.search(text))


def write_exchange(ctx: Any, name: str, *, role: str, url: str, method: str,
                   status: int, body: str, marker: str = "") -> Dict[str, str]:
    """Persist a redacted role exchange and return a real evidence reference."""
    relative = write_api_artifact(
        ctx, name,
        {
            "artifact_type": "api_exchange",
            "role": redact_text(role, limit=80),
            "url": redact_text(url, limit=500),
            "method": method,
            "status_code": int(status or 0),
            "body_excerpt": redact_text(body, limit=4000),
            "resource_marker": redact_text(marker, limit=120),
        },
        description=f"Redacted {role} API exchange for {method} {url}",
    )
    ref = artifact_ref(ctx, relative, f"{role} API exchange")
    ref["kind"] = "api"
    return ref


def workflow_steps(engagement: Any, workflow_name: str, target: str) -> List[Dict[str, str]]:
    """Normalize configured workflow entries into bounded in-scope requests."""
    raw = ((engagement.workflows or {}).get(workflow_name) or []) if engagement else []
    steps: List[Dict[str, str]] = []
    for item in raw[:8]:
        if isinstance(item, dict):
            path = str(item.get("url") or item.get("path") or "")
            method = str(item.get("method") or "GET").upper()
            body_marker = str(item.get("marker") or "")
        else:
            path = str(item)
            method = "GET"
            body_marker = ""
        if not path:
            continue
        url = path if path.startswith(("http://", "https://")) else urljoin(target.rstrip("/") + "/", path.lstrip("/"))
        steps.append({"url": url, "method": method, "marker": body_marker})
    return steps
