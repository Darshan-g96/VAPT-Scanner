"""Scope enforcement for browser navigation and discovered endpoints.

Third-party infrastructure discovered through scripts, redirects, WebSockets or
a JS-aware crawler is recorded as reconnaissance only. It is never enqueued for
testing and every outbound navigation is checked before it is allowed.
"""

from __future__ import annotations

from typing import Any, Iterable, List
from urllib.parse import urlparse

from scanner.browser.models import BrowserEvent, EndpointObservation
from scanner.config import ScopeRules
from scanner.evidence.redaction import redact_text
from scanner.scope import allowed_url


def _scope_patterns(ctx: Any) -> tuple:
    """Collect explicit destination allow/exclude patterns for *ctx*."""
    scope = getattr(ctx.config, "scope", None)
    engagement = getattr(ctx, "engagement", None)
    raw = getattr(engagement, "raw", {}) or {}
    engagement_scope = raw.get("scope") if isinstance(raw.get("scope"), dict) else {}
    included: List[str] = []
    excluded: List[str] = []
    sources = (
        (getattr(scope, "in_scope", None) or [], included),
        (engagement_scope.get("in_scope") or [], included),
        (raw.get("in_scope") or [], included),
        (getattr(scope, "out_of_scope", None) or [], excluded),
        (engagement_scope.get("out_of_scope") or [], excluded),
        (raw.get("out_of_scope") or [], excluded),
    )
    for values, bucket in sources:
        for value in values if isinstance(values, (list, tuple, set)) else [values]:
            text = str(value).strip()
            if text and text not in bucket:
                bucket.append(text)
    return included, excluded


def _explicitly_authorized(url: str, ctx: Any) -> bool:
    """Allow a non-same-origin host only when it is explicitly allowlisted.

    The default path stays strict same-origin. Explicit scope entries such as
    ``api.example.com`` or ``*.example.com`` are honored consistently by the
    browser route guard, endpoint filtering and Katana's in-process flags.
    Exclusions always take precedence over an allowlist.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    included, excluded = _scope_patterns(ctx)
    if not included:
        return False
    if any(ScopeRules._matches(url, pattern) for pattern in excluded):
        return False
    if not any(ScopeRules._matches(url, pattern) for pattern in included):
        return False
    scope = getattr(ctx.config, "scope", None)
    if scope is not None and hasattr(scope, "allows") and not scope.allows(url):
        return False
    engagement = getattr(ctx, "engagement", None)
    if engagement is not None and hasattr(engagement, "url_allowed"):
        if not engagement.url_allowed(url):
            return False
    return True


def _http_equivalent(url: str, target: str = "") -> str:
    """Map ws/wss URLs onto the target's HTTP scheme for the same-origin guard."""
    scheme = urlparse(target).scheme or "https"
    if url.startswith(("ws://", "wss://")):
        return scheme + "://" + url.split("://", 1)[1]
    return url


def browser_allowed(url: str, ctx: Any) -> bool:
    """Return True only when the browser may navigate/fetch this URL."""
    if not url:
        return False
    if _explicitly_authorized(url, ctx):
        return True
    return allowed_url(
        _http_equivalent(url, ctx.target), ctx.target,
        ctx.config.scope, ctx.engagement,
    )


def redact_url(url: str) -> str:
    """Remove embedded credentials/tokens from a URL before storing it."""
    return redact_text(str(url), limit=500)


def filter_observations(observations: Iterable[Any], ctx: Any) -> List[Any]:
    """Keep only in-scope observations and mark each one explicitly."""
    kept: List[Any] = []
    seen = set()
    for item in observations:
        url = getattr(item, "url", "") or ""
        if not browser_allowed(url, ctx):
            continue
        key = item.key() if hasattr(item, "key") else url
        if key in seen:
            continue
        seen.add(key)
        item.in_scope = True
        kept.append(item)
    return kept


def third_party_urls(events: Iterable[BrowserEvent], ctx: Any) -> List[str]:
    """List distinct out-of-scope URLs seen during a session (never scanned)."""
    result: List[str] = []
    for event in events:
        if event.in_scope:
            continue
        host = urlparse(event.url).hostname or event.url
        if host and host not in result:
            result.append(host)
    return result


def dedupe_events(events: Iterable[BrowserEvent]) -> List[BrowserEvent]:
    """Deduplicate events by their stable identity."""
    result: List[BrowserEvent] = []
    seen = set()
    for event in events:
        key = (event.kind, event.url, event.method, event.status, event.detail)
        if key in seen:
            continue
        seen.add(key)
        result.append(event)
    return result
