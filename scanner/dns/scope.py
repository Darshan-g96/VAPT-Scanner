"""Engagement-scope validation for DNS targets.

DNS discovery frequently reveals third-party infrastructure. Every discovered
name must be checked here before any further testing is performed.
"""

from __future__ import annotations

from fnmatch import fnmatch
from typing import Any, Iterable, List
from urllib.parse import urlparse

from scanner.dns.records import normalize_domain


def _pattern_matches(host: str, pattern: str, matcher) -> bool:
    if matcher(host, pattern):
        return True
    parsed = urlparse(pattern if "://" in pattern else "https://" + pattern)
    pattern_host = normalize_domain(parsed.hostname or "")
    return bool(pattern_host and fnmatch(host, pattern_host))


def is_authorized_domain(domain: str, engagement: Any, scope: Any = None) -> bool:
    """Return True only when a domain is explicitly inside engagement scope."""
    if engagement is None:
        return False
    host = normalize_domain(domain)
    if not host:
        return False
    try:
        if not engagement.url_allowed(f"https://{host}"):
            return False
    except Exception:
        return False

    raw = getattr(engagement, "raw", None)
    scope_map = raw.get("scope") if isinstance(raw, dict) else None
    if isinstance(scope_map, dict):
        matcher = getattr(engagement, "_url_matches", lambda _u, _p: False)
        if any(_pattern_matches(host, pattern, matcher)
               for pattern in (scope_map.get("out_of_scope") or [])):
            return False
        in_scope = scope_map.get("in_scope") or []
        if in_scope and not any(_pattern_matches(host, pattern, matcher)
                                for pattern in in_scope):
            return False

    if scope is not None and hasattr(scope, "allows"):
        if not scope.allows(f"https://{host}"):
            return False
    return True


def filter_authorized(domains: Iterable[str], engagement: Any,
                      scope: Any = None) -> List[str]:
    """Deduplicate and retain only in-scope domains."""
    result: List[str] = []
    seen = set()
    for name in domains:
        host = normalize_domain(name)
        if not host or host in seen:
            continue
        seen.add(host)
        if is_authorized_domain(host, engagement, scope):
            result.append(host)
    return result
