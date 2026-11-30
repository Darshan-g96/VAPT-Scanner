"""Safety gates shared by the legacy custom checks.

These checks were historically called directly from the orchestrator. They now
honor the same authorization scope as checklist checks, so an out-of-scope URL
is never probed even when it is derived from a crawled endpoint.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


def scope_finding(url: str, check: str) -> Dict[str, Any]:
    """Return a non-vulnerability note explaining a skipped out-of-scope URL."""
    return {
        "type": "error",
        "name": f"{check} skipped: target outside authorized scope",
        "severity": "info",
        "description": "The URL was not probed because it is outside the authorized scope.",
        "url": url,
        "evidence": "Scope gate denied the request before it was sent.",
    }


def allowed(ctx: Optional[Any], url: str) -> bool:
    """Return True when the check may contact *url*."""
    return ctx is None or bool(getattr(ctx, "allowed", lambda _u: True)(url))
