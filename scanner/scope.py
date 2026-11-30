"""Centralized outbound-request authorization.

Every HTTP client created by ``ScanContext`` installs a guard that checks the
initial request URL and every redirect target. The same helper is reused by the
crawler and by standalone callers so same-origin enforcement cannot be bypassed
by choosing a different code path.
"""

from __future__ import annotations

from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

import httpx


class ScopeViolation(httpx.HTTPError):
    """Raised when a request or redirect leaves the authorized origin/scope."""


def _port(url: str) -> int:
    parsed = urlparse(url)
    try:
        return parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return -1


def same_origin(url: str, origin: str) -> bool:
    """Strict origin comparison: scheme, hostname and effective port."""
    try:
        candidate, base = urlparse(url), urlparse(origin)
        if candidate.scheme not in ("http", "https") or base.scheme not in ("http", "https"):
            return False
        if not candidate.hostname or not base.hostname:
            return False
        return (
            candidate.scheme == base.scheme
            and candidate.hostname.lower() == base.hostname.lower()
            and _port(url) == _port(origin)
        )
    except (AttributeError, ValueError):
        return False


def allowed_url(url: str, origin: str, scope: Any = None,
                engagement: Any = None) -> bool:
    """Return True only for an authorized, same-origin http(s) URL."""
    if not same_origin(url, origin):
        return False
    if scope is not None and hasattr(scope, "allows") and not scope.allows(url):
        return False
    if engagement is not None and hasattr(engagement, "url_allowed"):
        if not engagement.url_allowed(url):
            return False
    return True


def guard_hook(allowed: Callable[[str], bool]):
    """Build an httpx hook that refuses unauthorized requests and redirects."""

    async def request_hook(request: httpx.Request) -> None:
        if not allowed(str(request.url)):
            raise ScopeViolation(f"Outbound request outside authorized scope: {request.url}")

    async def response_hook(response: httpx.Response) -> None:
        current = str(response.url)
        if not allowed(current):
            raise ScopeViolation(f"Response outside authorized scope: {current}")
        location = response.headers.get("location")
        if location and 300 <= response.status_code < 400:
            destination = urljoin(current, location)
            if not allowed(destination):
                raise ScopeViolation(f"Redirect outside authorized scope: {destination}")

    return request_hook, response_hook


def install_guard(client: httpx.AsyncClient, allowed: Callable[[str], bool]) -> httpx.AsyncClient:
    """Attach request/redirect authorization hooks to an async client."""
    request_hook, response_hook = guard_hook(allowed)
    hooks = client.event_hooks
    hooks.setdefault("request", []).append(request_hook)
    hooks.setdefault("response", []).append(response_hook)
    return client


def sync_guard_hook(allowed: Callable[[str], bool]):
    """Build synchronous httpx hooks that refuse unauthorized destinations."""

    def request_hook(request: httpx.Request) -> None:
        if not allowed(str(request.url)):
            raise ScopeViolation(f"Outbound request outside authorized scope: {request.url}")

    def response_hook(response: httpx.Response) -> None:
        current = str(response.url)
        if not allowed(current):
            raise ScopeViolation(f"Response outside authorized scope: {current}")
        location = response.headers.get("location")
        if location and 300 <= response.status_code < 400:
            destination = urljoin(current, location)
            if not allowed(destination):
                raise ScopeViolation(f"Redirect outside authorized scope: {destination}")

    return request_hook, response_hook


def install_guard_sync(client: httpx.Client, allowed: Callable[[str], bool]) -> httpx.Client:
    """Attach request/redirect authorization hooks to a synchronous client."""
    request_hook, response_hook = sync_guard_hook(allowed)
    hooks = client.event_hooks
    hooks.setdefault("request", []).append(request_hook)
    hooks.setdefault("response", []).append(response_hook)
    return client
