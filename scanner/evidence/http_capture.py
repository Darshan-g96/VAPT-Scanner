"""Automatic HTTP evidence capture via httpx event hooks.

Installed once on every client created by ``ScanContext.http_client()`` so all
checks that use the shared client produce request/response artifacts without
being rewritten. Content is redacted before it reaches disk.
"""

from __future__ import annotations

import secrets
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx

from scanner.evidence.fingerprint import SOFT_404_BODY, ResponseSnapshot
from scanner.evidence.store import utc_now

if TYPE_CHECKING:  # pragma: no cover - typing only
    from scanner.context import ScanContext


def install_capture(client: httpx.AsyncClient, ctx: "ScanContext") -> httpx.AsyncClient:
    """Attach request/response capture hooks to an httpx client."""
    hooks = client.event_hooks
    hooks.setdefault("request", []).append(_request_hook(ctx))
    hooks.setdefault("response", []).append(_response_hook(ctx))
    return client


def _request_hook(ctx: "ScanContext"):
    async def hook(request: httpx.Request) -> None:
        ctx.capture_start[id(request)] = time.monotonic()

    return hook


def _response_hook(ctx: "ScanContext"):
    async def hook(response: httpx.Response) -> None:
        start = ctx.capture_start.pop(id(response.request), None)
        elapsed_ms = (time.monotonic() - start) * 1000 if start is not None else 0.0
        snapshot = await ResponseSnapshot.from_httpx_async(
            response, elapsed_ms=elapsed_ms, auth_context=ctx.auth_context_label(),
            timestamp=utc_now(),
        )
        ctx.fingerprints.add(snapshot)
        exchange = ctx.evidence.write_exchange(snapshot)
        if exchange is not None:
            ctx.exchanges.append(exchange)

    return hook


async def prime_404_baselines(ctx: "ScanContext") -> int:
    """Fetch two unlikely paths per host so custom 404 pages can be recognized."""
    hosts: dict[str, str] = {}
    for url in [ctx.config.target, *ctx.urls[:20]]:
        parsed = urlparse(url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            hosts.setdefault(parsed.netloc, f"{parsed.scheme}://{parsed.netloc}")
    added = 0
    for base in list(hosts.values())[:4]:
        for _ in range(2):
            path = f"/__vapt_missing_{secrets.token_hex(6)}__"
            try:
                await ctx.rate_limiter.acquire_async()
                async with ctx.http_client() as client:
                    response = await client.get(base + path)
            except Exception:
                continue
            body = ""
            try:
                body = response.text
            except Exception:
                pass
            # Only a genuine not-found response can serve as a custom-404
            # baseline. A normal application page must never be used to mark
            # unrelated successful responses as false positives.
            if response.status_code < 400 and not SOFT_404_BODY.search(body[:4000]):
                continue
            snapshot = ResponseSnapshot.from_httpx(
                response, auth_context="none", timestamp=utc_now()
            )
            ctx.fingerprints.add_baseline("404", snapshot)
            added += 1
    return added
