"""Redacted evidence artifacts and version provenance for browser checks.

The evidence store writes JSON artifacts only, so browser observations (DOM
snippets, network events, console output) are stored as redacted JSON records
with real SHA-256 hashes. Sensitive headers, tokens and URL secrets are removed
before anything reaches disk.
"""

from __future__ import annotations

import re
import shutil
from importlib.metadata import PackageNotFoundError, version as package_version
from typing import Any, Dict, List, Optional

from scanner.evidence.redaction import redact_mapping, redact_text


def playwright_version() -> str:
    """Return the installed Playwright package version, if any."""
    try:
        return package_version("playwright")
    except PackageNotFoundError:
        return "not installed"


def chromium_executable(explicit: Optional[str] = None) -> str:
    """Resolve a Chromium/Chrome executable path without executing it."""
    if explicit:
        return explicit
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        path = shutil.which(name)
        if path:
            return path
    return ""


def version_provenance(browser_version: str = "", config: Any = None) -> Dict[str, str]:
    """Record tool/browser versions used for a browser session."""
    executable = ""
    if config is not None:
        executable = getattr(getattr(config, "browser", None), "executable", "") or ""
    return {
        "playwright": playwright_version(),
        "browser": browser_version or "unknown",
        "browser_executable": chromium_executable(executable) or "not found",
        "katana": _binary_version("katana"),
    }


def _binary_version(binary: str) -> str:
    import subprocess
    path = shutil.which(binary)
    if not path:
        return "not installed"
    try:
        result = subprocess.run(
            [path, "-version"], capture_output=True, text=True, timeout=3,
            start_new_session=True,
        )
        return clean_version(result.stdout + result.stderr)
    except Exception:
        return "unavailable"


def clean_version(text: str) -> str:
    """Reduce a CLI banner to a short version token for evidence provenance."""
    plain = re.sub(r"\x1b\[[0-9;]*[mK]", "", str(text or ""))
    match = re.search(r"(?:Current version:\s*)?(v?\d+\.\d+(?:\.\d+)?)", plain)
    if match:
        return match.group(1)
    return " ".join(plain.split())[:120] or "unknown"


def redact_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Recursively redact a list of browser event dictionaries."""
    return [redact_mapping(dict(event)) for event in events]


def write_browser_artifact(ctx: Any, name: str, payload: Dict[str, Any]) -> str:
    """Persist a redacted browser artifact and return its relative path."""
    if ctx.evidence is None:
        return ""
    ref = ctx.evidence.write_blob(
        "browser", name, redact_mapping(payload),
        description=f"Redacted browser evidence: {name}",
    )
    return ref.get("relative_path", "") if ref else ""


def artifact_ref(ctx: Any, relative: str, description: str) -> Dict[str, str]:
    """Build a finding-compatible evidence reference for a browser artifact."""
    path = (ctx.evidence.base / relative) if ctx.evidence else None
    return {
        "path": str(path) if path else relative,
        "relative_path": relative,
        "file_name": relative.rsplit("/", 1)[-1],
        "kind": "browser",
        "description": redact_text(description, limit=200),
    }


def attach_evidence(finding: Dict[str, Any], ctx: Any, relative: str,
                    description: str) -> Dict[str, Any]:
    """Attach a real browser artifact reference to a finding."""
    if relative:
        finding["evidence_refs"] = [artifact_ref(ctx, relative, description)]
    return finding
