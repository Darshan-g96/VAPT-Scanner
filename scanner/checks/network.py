"""Network discovery and NSE checklist checks (v1.2.0).

All checks in this module require an engagement file with explicit
``network_scan_authorization: true`` and an ``in_scope`` entry for the target.
Nmap must be installed (``tool:nmap`` gate). NSE scripts are restricted to the
curated catalog and never auto-discovered from the target.
"""

from __future__ import annotations

from typing import Any, Dict, List

from scanner.checks import register
from scanner.context import ScanContext
from scanner.nmap.correlate import correlate_host_inventory, correlate_scan
from scanner.nmap.runner import (
    NetworkScanDenied, NmapOutput, NmapRunConfig, NmapUnavailable, run_nmap,
)
from scanner.nmap.scripts import (
    DEFAULT_SAFE_SCRIPTS, scripts_for_safety,
)


def _network_ctx(ctx: ScanContext) -> List[str]:
    """Return authorized network targets or a short-circuit empty list."""
    config = getattr(ctx.config, "network", None)
    if config is None or not getattr(config, "enabled", False):
        return []
    return list(config.targets or [])


async def _run(ctx: ScanContext, *, scan_types=None, scripts=None,
               ports=None, needs_intrusive: bool = False) -> List[Dict[str, Any]]:
    targets = _network_ctx(ctx)
    if not targets:
        return []
    config = ctx.config.network
    if needs_intrusive and not ctx.config.intrusive:
        return []

    run_config = NmapRunConfig(
        targets=targets,
        ports=ports or config.ports,
        scan_types=scan_types or ["tcp", "service", "version"],
        scripts=list(scripts or []),
        timeout=config.timeout,
        rate_limit=config.rate_limit,
        max_parallel=config.max_parallel,
        intrusive=ctx.config.intrusive,
        allow_execution=ctx.config.allow_execution,
        udp="udp" in (scan_types or []),
        os_detect="os" in (scan_types or []),
    )
    try:
        output = run_nmap(
            run_config, ctx.engagement, evidence=ctx.evidence,
            scope=ctx.config.scope,
        )
    except (NetworkScanDenied, NmapUnavailable) as exc:
        ctx.record_error("network", exc, kind="network_scan")
        return [{
            "type": "error", "name": "Network scan skipped",
            "severity": "info", "description": str(exc),
            "url": targets[0] if targets else "", "tool": "nmap",
        }]

    findings: List[Dict[str, Any]] = []
    if output.parsed is not None:
        findings.extend(correlate_host_inventory(output.parsed, scan_id=ctx.scan_id))
        findings.extend(correlate_scan(
            output.parsed, artifact_path=output.artifact_path, scan_id=ctx.scan_id
        ))
    if output.error:
        ctx.record_error("network", output.error, kind="nmap_error")
    if output.timed_out:
        ctx.record_timeout("network", output.error or "nmap timed out")
    ctx.record_tool_run({
        "tool": "nmap", "version": output.version, "command": output.redacted_command,
        "started_at": output.started_at, "finished_at": output.finished_at,
        "duration_ms": output.duration_ms, "returncode": output.returncode,
        "timed_out": output.timed_out, "error": output.error,
        "artifact": output.artifact_path, "artifact_sha256": output.artifact_sha256,
        "xml_path": output.xml_path,
    })
    return findings


@register("network_tcp_discovery", 94, "TCP port discovery (Nmap)",
          needs=("network_authorization", "tool:nmap"), safety="S")
async def network_tcp_discovery(ctx: ScanContext):
    return await _run(ctx, scan_types=["tcp", "service", "version"],
                      ports=ctx.config.network.ports)


@register("network_udp_discovery", 95, "UDP port discovery (Nmap)",
          needs=("network_authorization", "intrusive", "tool:nmap"), safety="I")
async def network_udp_discovery(ctx: ScanContext):
    return await _run(ctx, scan_types=["udp", "service"], needs_intrusive=True,
                      ports=ctx.config.network.ports)


@register("network_service_version", 96, "Service/version detection (Nmap)",
          needs=("network_authorization", "tool:nmap"), safety="S")
async def network_service_version(ctx: ScanContext):
    return await _run(ctx, scan_types=["service", "version"])


@register("network_os_fingerprint", 97, "OS fingerprinting (Nmap)",
          needs=("network_authorization", "tool:nmap"), safety="S")
async def network_os_fingerprint(ctx: ScanContext):
    return await _run(ctx, scan_types=["os", "service"])


@register("network_nse_safe", 98, "Safe NSE scripts",
          needs=("network_authorization", "tool:nmap"), safety="S")
async def network_nse_safe(ctx: ScanContext):
    return await _run(ctx, scripts=sorted(DEFAULT_SAFE_SCRIPTS))


@register("network_nse_intrusive", 99, "Intrusive NSE scripts",
          needs=("network_authorization", "intrusive", "tool:nmap"), safety="I")
async def network_nse_intrusive(ctx: ScanContext):
    scripts = sorted(scripts_for_safety("A", "I"))
    return await _run(ctx, scripts=scripts, needs_intrusive=True)


@register("network_nse_dangerous", 100, "Dangerous NSE scripts (gated)",
          needs=("network_authorization", "intrusive", "allow_execution", "tool:nmap"),
          safety="D")
async def network_nse_dangerous(ctx: ScanContext):
    scripts = sorted(scripts_for_safety("D"))
    return await _run(ctx, scripts=scripts, needs_intrusive=True)
