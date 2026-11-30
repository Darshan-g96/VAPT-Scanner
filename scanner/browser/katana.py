"""Katana JS-aware crawling, additive to the built-in HTTP crawler."""

from __future__ import annotations

import asyncio
import re
from fnmatch import fnmatch
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from scanner.browser.endpoints import parse_katana_output, summarize, to_records
from scanner.browser.evidence import version_provenance
from scanner.browser.models import EndpointObservation
from scanner.browser.scope import (
    _scope_patterns as browser_scope_patterns,
    browser_allowed, filter_observations, redact_url,
)

# Katana >= 1.6 uses -jsonl; older releases used -json. Both are attempted so
# the integration works across installed versions without silently failing.
JSON_FLAGS = ("-jsonl", "-json")
FLAG_ERROR = "flag provided but not defined"


def _normalize_version(value: str) -> str:
    """Extract a version token; return empty rather than a truncated banner."""
    text = re.sub(r"\x1b\[[0-9;]*[mK]", "", str(value or ""))
    match = re.search(r"(?:Current version:\s*)?(v?\d+\.\d+(?:\.\d+)?)", text)
    return match.group(1) if match else ""


def _invalid_flag(tool: Any) -> bool:
    output = str(getattr(tool, "output", "") or "") + str(getattr(tool, "error", "") or "")
    return bool(tool.returncode not in (0, None) and FLAG_ERROR in output)


def _glob_to_regex(value: str) -> str:
    """Translate a simple glob into a Go-compatible anchored regex fragment."""
    escaped = re.escape(str(value).strip())
    return escaped.replace(r"\*", ".*").replace(r"\?", ".")


def _parse_pattern(pattern: str):
    text = str(pattern or "").strip()
    if not text:
        return None
    if "://" in text:
        return urlparse(text)
    if "*" in text:
        # urllib rejects wildcard hostnames such as *.example.com; parse them
        # as a synthetic netloc while keeping the wildcard for regex output.
        match = re.match(r"^(\*\.[^/]+)(.*)$", text)
        if match:
            return urlparse("//" + match.group(1) + match.group(2))
    return urlparse("//" + text)


def _host_of(pattern: str) -> str:
    parsed = _parse_pattern(pattern)
    return (parsed.hostname or "").strip(".").lower() if parsed else ""


def _url_regex(pattern: str) -> str:
    """Convert an engagement scope pattern to a Katana URL regex."""
    parsed = _parse_pattern(pattern)
    if parsed is None:
        return ""
    host = _host_of(pattern)
    if not host or not parsed.netloc:
        return ""
    if not parsed.path.strip("/") and not parsed.query:
        port = ""
        try:
            if parsed.port:
                port = f":{parsed.port}"
        except ValueError:
            port = ""
        port_pattern = port if port else r"(?::\d+)?"
        return rf"(?i)^https?://{_glob_to_regex(host)}{port_pattern}(?:/|$)"
    prefix = f"{parsed.scheme or 'https'}://{parsed.netloc}{parsed.path}"
    regex = _glob_to_regex(prefix)
    if parsed.query:
        regex += _glob_to_regex("?" + parsed.query)
    return rf"(?i)^{regex}"


def _embedded_host_regex(pattern: str) -> str:
    """Match an excluded host even when it appears in a redirect parameter."""
    host = _host_of(pattern)
    if not host:
        return ""
    return rf"(?i)(?:https?:)?//{_glob_to_regex(host)}(?::\d+)?(?:/|\?|#|$)"


def _looks_like_host(value: str) -> bool:
    """Distinguish host-style exclusions from tag-style safety exclusions."""
    text = str(value or "").strip()
    if not text or any(char in text for char in ("://", "/", " ")):
        return False
    return any(char in text for char in (".", "*", ":")) or text == "localhost"


def _scope_patterns(ctx: Any) -> tuple:
    """Return (in_scope, out_scope) patterns, including bare excluded hosts."""
    in_scope, out_scope = browser_scope_patterns(ctx)
    engagement = getattr(ctx, "engagement", None)
    for item in (getattr(engagement, "exclusions", None) or []):
        text = str(item).strip()
        # ``exclusions`` also contains safety tags (intrusive, dos, ...). Only
        # host/path-looking entries become in-process Katana exclusions so a
        # tag can never accidentally suppress an authorized destination.
        if (_looks_like_host(text)
                or any(char in text for char in ("://", "/", "*"))) and text not in out_scope:
            out_scope.append(text)
    return in_scope, out_scope


def katana_scope_args(ctx: Any) -> List[str]:
    """Build Katana flags that enforce scope during crawling, not after it.

    ``-fs`` pins the host field to the target and explicitly allowlisted hosts,
    ``-cs`` narrows followed URLs to configured allowlists, and ``-cos``
    excludes configured hosts/paths. Katana applies these checks to every
    navigation request, including redirects, before it sends traffic.
    """
    target_host = _host_of(ctx.target)
    in_scope, out_scope = _scope_patterns(ctx)
    flags: List[str] = []

    authorized_hosts: List[str] = []
    if target_host and target_host not in authorized_hosts:
        authorized_hosts.append(target_host)
    for pattern in in_scope:
        host = _host_of(pattern)
        if host and host not in authorized_hosts:
            authorized_hosts.append(host)
    # -fs accepts a single regex, so combine all authorized hosts into one
    # alternation. The optional port keeps IPv4/localhost targets with explicit
    # ports in scope while still pinning the host field.
    host_alternatives = "|".join(_glob_to_regex(host) for host in authorized_hosts)
    if host_alternatives:
        flags.extend(["-fs", rf"(?i)^(?:{host_alternatives})(?::\d+)?$"])

    allowed: List[str] = []
    target_pattern = _url_regex(ctx.target)
    if target_pattern:
        allowed.append(target_pattern)
    for pattern in in_scope:
        host = _host_of(pattern)
        if not host:
            continue
        matches_authorized = any(
            host == authorized or fnmatch(host, authorized)
            for authorized in authorized_hosts
        )
        if matches_authorized:
            regex = _url_regex(pattern)
            if regex and regex not in allowed:
                allowed.append(regex)
    for regex in allowed:
        flags.extend(["-cs", regex])

    seen_exclusions = set()
    for pattern in out_scope:
        for regex in (_url_regex(pattern), _embedded_host_regex(pattern)):
            if regex and regex not in seen_exclusions:
                seen_exclusions.add(regex)
                flags.extend(["-cos", regex])
    return flags


def _flag_values(args: List[str], name: str) -> List[str]:
    values: List[str] = []
    for index, item in enumerate(args):
        if item == name and index + 1 < len(args):
            values.append(args[index + 1])
    return values


def katana_scope_allows(url: str, args: List[str]) -> bool:
    """Mirror Katana's scope checks for offline tests of generated flags."""
    text = str(url or "")
    host = _host_of(text)
    field_scope = _flag_values(args, "-fs")
    if host and field_scope and not any(re.search(pattern, host) for pattern in field_scope):
        return False
    crawl_scope = _flag_values(args, "-cs")
    if crawl_scope and not any(re.search(pattern, text) for pattern in crawl_scope):
        return False
    if any(re.search(pattern, text) for pattern in _flag_values(args, "-cos")):
        return False
    return True


def katana_available(ctx: Any) -> bool:
    return bool(ctx.tools.available("katana"))


def katana_install_hint(ctx: Any) -> str:
    return ctx.tools.missing_hint("katana")


async def run_katana(ctx: Any, seeds: List[str]) -> Dict[str, Any]:
    """Run Katana against in-scope seeds and return a scope-filtered inventory."""
    result: Dict[str, Any] = {
        "available": True,
        "runs": [],
        "endpoints": [],
        "summary": {},
        "third_party": [],
        "errors": [],
    }
    cfg = getattr(ctx.config, "browser", None)
    timeout = int(getattr(cfg, "katana_timeout", 180))
    depth = max(1, int(getattr(cfg, "max_depth", 2)) + 1)
    scope_args = katana_scope_args(ctx)
    common = ["-silent", "-d", str(depth), "-jc", *scope_args]
    if getattr(cfg, "katana_headless", False):
        common.append("-headless")

    scoped_seeds = [seed for seed in seeds if browser_allowed(seed, ctx)]
    if not scoped_seeds:
        return result

    # One invocation for all seeds: Katana accepts repeated -u flags and a
    # single crawl is substantially faster than one process per seed.
    seed_args: List[str] = []
    for seed in scoped_seeds:
        seed_args.extend(["-u", seed])

    observations: List[EndpointObservation] = []
    third_party: List[str] = []
    tool: Optional[Any] = None
    normalized = ""
    for json_flag in JSON_FLAGS:
        run_args = [*seed_args, json_flag, *common]
        try:
            tool = await asyncio.to_thread(
                ctx.tools.run, "katana", run_args,
                timeout=timeout, context=ctx,
            )
        except Exception as exc:
            result["errors"].append(f"katana execution error: {type(exc).__name__}")
            tool = None
            break
        if not _invalid_flag(tool):
            break
    if tool is not None and not _invalid_flag(tool):
        if tool.timed_out:
            ctx.record_timeout("browser", tool.error or "katana timed out")
        elif tool.error:
            ctx.record_error("browser", tool.error, kind="katana_error")

        raw = parse_katana_output(tool.stdout)
        # Defense in depth: a tool bug or a malformed flag must never turn an
        # excluded destination into a testable endpoint. These flags are also
        # passed to Katana so excluded hosts receive no simulated requests.
        flagged = [item for item in raw if katana_scope_allows(item.url, scope_args)]
        for item in raw:
            host = urlparse(item.url).hostname or ""
            if host and host not in third_party and not browser_allowed(item.url, ctx):
                third_party.append(redact_url(host))
        parsed = filter_observations(flagged, ctx)
        observations.extend(parsed)
        normalized = _normalize_version(tool.version)
        result["runs"].append({
            "seed": scoped_seeds[0] if len(scoped_seeds) == 1 else scoped_seeds,
            "ok": bool(tool.ok),
            "returncode": tool.returncode,
            "timed_out": tool.timed_out,
            "artifact": tool.artifact_path,
            "version": normalized or "unknown",
            "discovered": len(parsed),
        })
    else:
        result["errors"].append("katana rejected all supported JSON output flags")

    deduped: List[EndpointObservation] = []
    seen = set()
    for item in observations:
        if item.key() in seen:
            continue
        seen.add(item.key())
        deduped.append(item)
    result["endpoints"] = to_records(deduped)
    result["summary"] = summarize(deduped)
    result["versions"] = version_provenance("", ctx.config)
    if normalized:
        result["versions"]["katana"] = normalized
    result["third_party"] = third_party
    return result
