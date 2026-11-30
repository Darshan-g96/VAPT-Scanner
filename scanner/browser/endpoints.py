"""Endpoint discovery from browser network events and Katana output.

The built-in HTTP crawler stays untouched: these helpers only convert traffic
already observed in a browser (or emitted by Katana) into a deduplicated,
scope-filtered endpoint inventory. REST, GraphQL, WebSocket, XHR and Fetch
observations are classified conservatively from the traffic itself.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qs, urlparse

from scanner.browser.models import BrowserEvent, EndpointObservation
from scanner.browser.scope import filter_observations

REST_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
GRAPHQL_MARKERS = ("/graphql", "graphql", "operationname", '"query"', "query{")


def _parameters(url: str, detail: str = "") -> List[str]:
    names: List[str] = []
    try:
        for key in parse_qs(urlparse(url).query, keep_blank_values=True):
            names.append(key)
    except ValueError:
        pass
    lowered = detail.lower()
    if "operationname" in lowered:
        names.append("operationName")
    if '"query"' in lowered or "query{" in lowered:
        names.append("query")
    return sorted(set(names))


def _classify(url: str, resource_type: str, detail: str, method: str) -> str:
    lowered = (url + " " + detail).lower()
    if url.lower().startswith(("ws://", "wss://")) or resource_type.lower() == "websocket":
        return "websocket"
    if any(marker in lowered for marker in GRAPHQL_MARKERS):
        return "graphql"
    if resource_type.lower() in ("xhr", "fetch"):
        return resource_type.lower()
    if method.upper() in REST_METHODS and urlparse(url).path:
        return "rest"
    return "link"


def endpoints_from_events(events: Iterable[BrowserEvent], ctx: Any) -> List[EndpointObservation]:
    """Build an in-scope endpoint inventory from captured browser events."""
    observations: List[EndpointObservation] = []
    for event in events:
        if event.kind not in ("request", "websocket"):
            continue
        method = event.method.upper() or ("GET" if event.kind == "request" else "WS")
        kind = _classify(event.url, event.resource_type, event.detail, method)
        observations.append(EndpointObservation(
            url=event.url,
            method=method,
            kind=kind,
            source="browser",
            parameters=_parameters(event.url, event.detail),
            in_scope=event.in_scope,
        ))
    return filter_observations(observations, ctx)


def parse_katana_output(text: str) -> List[EndpointObservation]:
    """Parse Katana JSON-lines (or plain URLs) into endpoint observations."""
    results: List[EndpointObservation] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        url, method, source, detail = line, "GET", "katana", ""
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(data, dict):
                continue
            request = data.get("request") if isinstance(data.get("request"), dict) else {}
            # Katana >= 1.6 places the URL under request.endpoint; older releases
            # used a top-level "url" field. Accept both shapes.
            url = str(
                data.get("url") or request.get("url") or request.get("endpoint") or ""
            )
            method = str(data.get("method") or request.get("method") or "GET").upper()
            source = str(
                data.get("source") or data.get("tag") or request.get("tag") or "katana"
            )
            # Keep only non-sensitive metadata: request.raw and response bodies
            # can contain session cookies or tokens and must not be persisted.
            safe = {
                key: request[key]
                for key in ("endpoint", "method", "tag", "attribute")
                if key in request
            }
            detail = json.dumps(safe, ensure_ascii=False)[:500]
        if not url.startswith(("http://", "https://", "ws://", "wss://")):
            continue
        kind = _classify(url, "", detail, method)
        results.append(EndpointObservation(
            url=url, method=method, kind=kind, source=source,
            parameters=_parameters(url, detail),
        ))
    return results


def summarize(observations: Iterable[EndpointObservation]) -> Dict[str, int]:
    """Return deterministic counts per endpoint kind."""
    counts = Counter(item.kind for item in observations)
    return dict(sorted(counts.items()))


def to_records(observations: Iterable[EndpointObservation]) -> List[Dict[str, Any]]:
    return [item.to_dict() for item in observations]
