#!/usr/bin/env python3
"""
VAPT Scanner — Lightweight automated vulnerability scanner for web applications.

Hybrid approach: custom crawler + Nuclei templates + custom checks + a
checklist coverage engine with DNS/NSE, browser automation and external tool wrappers.
"""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn,
)
from rich.table import Table
import yaml

from scanner.cli_guide import (
    GOAL_PROFILES, credentials_configured, print_examples, print_explanation,
    print_modules, print_profiles, print_short_help, run_wizard,
)
from scanner.checklist import (
    MANUAL, OUT_OF_SCOPE, SKIPPED, Coverage, load_checklist,
)
from scanner.checks import run_check, select_checks
from scanner.checks.legacy import attribute as attribute_legacy
from scanner.config import (
    ApiSecurityConfig, BrowserConfig, DnsConfig, InfrastructureConfig, NetworkScanConfig,
    ScanConfig, ScanProfile,
)
from scanner.context import ScanContext
from scanner.engagement import Engagement
from scanner.evidence.store import EvidenceStore, utc_now
from scanner.evidence.http_capture import prime_404_baselines
from scanner.recon.crawler import crawl
from scanner.recon.tech_detect import detect_tech
from scanner.recon.endpoints import extract_endpoints
from scanner.engine.nuclei_wrapper import get_custom_template_dir, run_nuclei
from scanner.engine.custom_checks.form_fuzz import check_forms
from scanner.engine.custom_checks.headers import check_headers
from scanner.engine.custom_checks.idor import check_idor
from scanner.engine.custom_checks.jwt import check_jwt
from scanner.engine.rate_limiter import RateLimiter
from scanner.report.json_report import write_json_report
from scanner.report.csv_report import write_csv_report
from scanner.report.html_report import write_html_report
from scanner.tools.registry import ToolRegistry
from scanner.validation import enrich_findings
from scanner.validation.status import VALID_STATUSES
from scanner.orchestration import (
    COMPLETED as COMPLETED_STATUS,
    StageTracker,
    build_execution_plan,
    checks_for_stage,
    enable_all_modules,
    run_stage_checks,
)

console = Console()

BANNER = """
╔══════════════════════════════════════════════════════════════╗
║                    VAPT Scanner v1.6.0                       ║
║         Lightweight Automated Vulnerability Scanner          ║
║                                                              ║
║  ONLY SCAN TARGETS YOU HAVE EXPLICIT AUTHORIZATION FOR       ║
╚══════════════════════════════════════════════════════════════╝
"""

ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def clean_status(text: str, width: int = 70) -> str:
    """Strip ANSI colours/control codes and flatten a Nuclei status line."""
    return " ".join(ANSI_ESCAPE.sub("", text).split())[:width]


async def run_with_heartbeat(progress, task_id, label: str, worker, timeout: int = 0) -> object:
    """
    Await ``worker(tick)`` while refreshing a live task every second.

    ``tick(count=..., line=...)`` lets long-running workers push findings and
    status text into the heartbeat display. The pulsing ♥ plus elapsed/remaining
    clock makes it obvious at a glance that the scan is alive, not frozen.
    """
    started = time.monotonic()
    latest = {"count": None, "line": ""}

    def refresh() -> None:
        elapsed = time.monotonic() - started
        pulse = "[bold red]♥[/bold red]" if int(elapsed) % 2 == 0 else "[dim red]♥[/dim red]"
        clock = f"{int(elapsed) // 60:02d}:{int(elapsed) % 60:02d}"
        details = []
        if latest["count"] is not None:
            details.append(f"{latest['count']} findings")
        details.append(clock)
        if timeout:
            remaining = max(0, timeout - int(elapsed))
            details.append(f"limit {timeout}s / {remaining}s left")
        if latest["line"]:
            details.append(latest["line"])
        progress.update(
            task_id,
            description=f"{pulse} {label} | " + " | ".join(details),
            refresh=True,
        )

    def tick(count=None, line=None) -> None:
        if count is not None:
            latest["count"] = count
        if line:
            latest["line"] = clean_status(line)
        refresh()

    async def heartbeat() -> None:
        while True:
            await asyncio.sleep(1)
            refresh()

    refresh()
    heartbeat_task = asyncio.create_task(heartbeat())
    try:
        return await worker(tick)
    finally:
        heartbeat_task.cancel()
        try:
            await heartbeat_task
        except asyncio.CancelledError:
            pass


def print_banner():
    console.print(BANNER, style="bold cyan")


def print_scope_warning(target: str):
    console.print(Panel(
        f"[yellow]Target:[/yellow] {target}\n"
        f"[red]Reminder:[/red] Only scan targets you own or have written permission to test.\n"
        f"Unauthorized scanning is illegal in most jurisdictions.",
        title="Authorization Check",
        border_style="yellow"
    ))


def validation_summary(findings: list) -> dict:
    """Count validation statuses; every finding has exactly one status."""
    counts = {status: 0 for status in sorted(VALID_STATUSES)}
    for finding in findings:
        status = finding.get("validation_status")
        if status in counts:
            counts[status] += 1
    return {
        "statuses": counts,
        "reportable": sum(1 for f in findings if f.get("reportable")),
        "confirmed": counts.get("CONFIRMED", 0),
        "needs_manual_verification": counts.get("NEEDS_MANUAL_VERIFICATION", 0),
        "false_positives": counts.get("FALSE_POSITIVE", 0),
    }


def check_timeout_for(check, config: ScanConfig) -> int:
    """Outer timeout for one checklist check.

    Browser checks own inner timeouts (Playwright navigation and Katana crawl),
    so their outer limit must be at least as long or a cancelled coroutine would
    leave the worker thread's subprocess running in the background.
    """
    limit = int(config.check_timeout)
    if getattr(check, "module", "") == "browser":
        if (config.browser.enabled or config.browser.js_execution):
            limit = max(limit, int(config.browser.timeout) + 10)
        if config.browser.katana:
            limit = max(limit, int(config.browser.katana_timeout) + 10)
    if getattr(check, "module", "") == "api":
        if getattr(check, "id", "") in ("api_schemathesis", "api_zap"):
            limit = max(limit, int(config.api.tool_timeout) + 10)
        else:
            limit = max(limit, int(config.api.timeout) + 10)
    if getattr(check, "module", "") == "infrastructure":
        if getattr(check, "id", "") in ("infrastructure_trivy", "infrastructure_nuclei"):
            limit = max(limit, int(config.infrastructure.tool_timeout) + 10)
        else:
            limit = max(limit, int(config.infrastructure.timeout) + 10)
    return limit


def verify_evidence_manifest(manifest: dict) -> dict:
    """Re-hash preserved artifacts and return a deterministic verification row."""
    artifacts = manifest.get("artifacts") or manifest.get("files") or []
    hashes: list = []
    mismatches: list = []
    for row in artifacts:
        if not isinstance(row, dict) or not row.get("sha256"):
            continue
        hashes.append(row["sha256"])
        artifact_path = Path(str(row.get("path") or ""))
        if artifact_path.is_file():
            actual = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
            if actual != row["sha256"]:
                mismatches.append(str(artifact_path))
        else:
            mismatches.append(str(artifact_path))
    return {
        "artifact_count": len(hashes),
        "unique_hashes": len(set(hashes)),
        "verified": not mismatches,
        "mismatches": mismatches,
        "note": (
            "SHA-256 values were re-computed from preserved artifacts "
            "during the evidence stage."
        ),
    }


async def run_scan(config: ScanConfig) -> dict:
    """Staged scan orchestration with per-stage failure isolation."""
    checklist_items = load_checklist()
    coverage = Coverage(checklist_items)
    tracker = StageTracker()

    engagement = None
    scan_id = f"{urlparse(config.target).hostname or 'target'}-{int(time.time())}"
    evidence = EvidenceStore(Path(config.evidence_dir), scan_id)
    results = {
        "scan_id": scan_id,
        "target": config.target,
        "profile": config.profile.name,
        "all_mode": bool(config.all_mode),
        "start_time": time.time(),
        "recon": {},
        "findings": [],
        "errors": [],
        "evidence_directory": str(evidence.directory),
        "scan_config": {
            "profile": config.profile.name,
            "all_mode": bool(config.all_mode),
            "rate_limit": config.rate_limit,
            "max_depth": config.max_depth,
            "max_urls": config.max_urls,
            "verify_ssl": config.verify_ssl,
            "intrusive": config.intrusive,
            "allow_execution": config.allow_execution,
            "fuzz_post": config.fuzz_post,
            "headless": config.headless,
            "source_dir": config.source_dir or "",
            "scope_file": config.scope_file or "",
            "engagement_file": config.engagement_file or "",
            "min_confidence": config.min_confidence,
            "nuclei_timeout": config.nuclei_timeout,
            "check_timeout": config.check_timeout,
            "evidence_dir": config.evidence_dir,
            "network": {
                "enabled": config.network.enabled,
                "targets": list(config.network.targets),
                "ports": config.network.ports,
                "timeout": config.network.timeout,
                "rate_limit": config.network.rate_limit,
            },
            "dns": {
                "enabled": config.dns.enabled,
                "domains": list(config.dns.domains),
                "timeout": config.dns.timeout,
                "max_results": config.dns.max_results,
                "axfr": config.dns.axfr,
                "dkim_selectors": list(config.dns.dkim_selectors),
            },
            "browser": {
                "enabled": config.browser.enabled,
                "js_execution": config.browser.js_execution,
                "authenticated": config.browser.authenticated,
                "katana": config.browser.katana,
                "timeout": config.browser.timeout,
            },
        },
    }

    # Stage 1: configuration, engagement and testing-window validation.
    tracker.start("config")
    try:
        engagement = load_engagement_file(config.engagement_file)
        if engagement:
            within = engagement.within_window()
            if within is False:
                raise ValueError(
                    f"Current date is outside engagement testing window: "
                    f"{engagement.testing_window}"
                )
        if config.scope:
            results["scope"] = config.scope.summary()
        if engagement:
            results["engagement"] = engagement.summary()
        results["api"] = config.api.summary() if config.api.enabled else {}
        results["infrastructure"] = (
            config.infrastructure.summary() if config.infrastructure.enabled else {}
        )
        tracker.complete("config")
    except Exception as exc:
        tracker.fail("config", exc)
        results["errors"].append({"module": "config", "message": str(exc)[:500]})
        results["success"] = False
        raise

    rate_limiter = RateLimiter(requests_per_second=config.rate_limit)
    request_headers: Dict[str, str] = config.http_headers()

    # Shared context is created before recon so crawler and legacy checks reuse
    # the captured HTTP client instead of opening unmonitored clients.
    ctx = ScanContext(
        config=config,
        rate_limiter=rate_limiter,
        tools=ToolRegistry(),
        coverage=coverage,
        engagement=engagement,
        scan_id=scan_id,
        evidence=evidence,
    )
    if config.scope:
        ctx.config.scope = config.scope
    ctx.tools.bind_context(ctx)

    plan = build_execution_plan(config, engagement)
    results["execution_plan"] = plan
    planned = {row["key"]: row for row in plan}

    def stage_enabled(key: str) -> bool:
        return bool(planned.get(key, {}).get("run", False))

    def stage_reason(key: str) -> str:
        return str(planned.get(key, {}).get("reason", "") or "not configured")

    all_findings: list = []

    with Progress(
        SpinnerColumn("dots12", style="bold magenta"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(pulse_style="bold magenta"),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        refresh_per_second=4,
    ) as progress:

        # Stage 2: DNS reconnaissance.
        if stage_enabled("dns_recon"):
            tracker.start("dns_recon")
            task = progress.add_task("[cyan]DNS reconnaissance...", total=6)
            try:
                async def dns_worker(tick):
                    return await run_stage_checks(
                        ctx, checks_for_stage(ctx, "dns_recon"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]DNS", dns_worker
                )
                results["dns_stage"] = {"completed": done, "failed": failed}
                tracker.complete("dns_recon", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("dns_recon", exc)
                ctx.record_error("dns_recon", exc, kind="stage_error")
        else:
            tracker.skip("dns_recon", stage_reason("dns_recon"))

        # Stage 3: network discovery.
        if stage_enabled("network"):
            tracker.start("network")
            task = progress.add_task("[cyan]Network discovery...", total=4)
            try:
                async def net_worker(tick):
                    return await run_stage_checks(
                        ctx,
                        checks_for_stage(ctx, "network"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]Network", net_worker
                )
                results["network_stage"] = {"completed": done, "failed": failed}
                tracker.complete("network", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("network", exc)
                ctx.record_error("network", exc, kind="stage_error")
        else:
            tracker.skip("network", stage_reason("network"))

        # Stage 4: Nmap service/NSE assessment.
        if stage_enabled("nmap") and stage_enabled("network"):
            tracker.start("nmap")
            task = progress.add_task("[cyan]Nmap assessment...", total=5)
            try:
                async def nmap_worker(tick):
                    return await run_stage_checks(
                        ctx,
                        checks_for_stage(ctx, "nmap"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]Nmap", nmap_worker
                )
                results["nmap_stage"] = {"completed": done, "failed": failed}
                tracker.complete("nmap", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("nmap", exc)
                ctx.record_error("nmap", exc, kind="stage_error")
        else:
            tracker.skip("nmap", stage_reason("nmap"))

        # Stage 5: HTTP crawling and endpoint extraction.
        tracker.start("web_crawl")
        task_crawl = progress.add_task("[cyan]Crawling...", total=3)
        urls: list = []
        forms: list = []
        endpoints: list = []
        tech_stack: list = []
        try:
            async def crawl_worker(tick):
                return await crawl(
                    config.target, config.max_depth, config.max_urls, rate_limiter,
                    headers=request_headers, verify_ssl=config.verify_ssl, ctx=ctx,
                )
            urls, forms = await run_with_heartbeat(
                progress, task_crawl, "[cyan]Crawling", crawl_worker
            )
            progress.advance(task_crawl)
            ctx.urls = list(urls)
            ctx.forms = list(forms)

            tech_url = urls[0] if urls else config.target
            tech_stack = await run_with_heartbeat(
                progress, task_crawl, "[cyan]Tech detection",
                lambda tick: asyncio.to_thread(
                    detect_tech, tech_url, request_headers, config.verify_ssl, ctx.allowed
                ),
            )
            progress.advance(task_crawl)
            ctx.tech_stack = list(tech_stack)

            endpoints = extract_endpoints(urls, forms)
            ctx.endpoints = list(endpoints)
            progress.advance(task_crawl)
            await prime_404_baselines(ctx)
            tracker.complete("web_crawl")
        except Exception as exc:
            tracker.fail("web_crawl", exc)
            ctx.record_error("web_crawl", exc, kind="stage_error")
            urls, forms, endpoints, tech_stack = list(ctx.urls), list(ctx.forms), list(ctx.endpoints), list(ctx.tech_stack)
        results["recon"] = {
            "urls": urls, "forms": forms, "tech_stack": tech_stack,
            "endpoints": endpoints,
        }

        # Stage 6: browser-assisted crawling and Katana.
        if stage_enabled("browser"):
            tracker.start("browser")
            task = progress.add_task("[cyan]Browser automation...", total=4)
            try:
                async def browser_worker(tick):
                    return await run_stage_checks(
                        ctx, checks_for_stage(ctx, "browser"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]Browser", browser_worker
                )
                results["browser_stage"] = {"completed": done, "failed": failed}
                tracker.complete("browser", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("browser", exc)
                ctx.record_error("browser", exc, kind="stage_error")
        else:
            tracker.skip("browser", stage_reason("browser"))

        # Stage 7: API discovery.
        if stage_enabled("api_discovery"):
            tracker.start("api_discovery")
            task = progress.add_task("[cyan]API discovery...", total=2)
            try:
                async def api_disc_worker(tick):
                    return await run_stage_checks(
                        ctx,
                        checks_for_stage(ctx, "api_discovery"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]API discovery", api_disc_worker
                )
                results["api_discovery_stage"] = {"completed": done, "failed": failed}
                tracker.complete("api_discovery", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("api_discovery", exc)
                ctx.record_error("api_discovery", exc, kind="stage_error")
        else:
            tracker.skip("api_discovery", stage_reason("api_discovery"))

        # Stage 8: web security checks (Nuclei + legacy custom + checklist web modules).
        tracker.start("web_checks")
        task_web = progress.add_task("[magenta]Web checks...", total=None)
        try:
            if config.profile.run_nuclei:
                started = time.monotonic()
                nuclei_findings = await run_with_heartbeat(
                    progress, task_web, "[magenta]Nuclei",
                    lambda tick: run_nuclei(
                        config.target,
                        config.profile.nuclei_templates,
                        config.profile.nuclei_severity,
                        rate_limiter,
                        headers=request_headers,
                        on_progress=lambda count, elapsed, line: tick(count=count, line=line),
                        timeout=config.nuclei_timeout,
                        ctx=ctx,
                    ),
                    timeout=config.nuclei_timeout,
                )
                all_findings.extend(nuclei_findings)
                console.print(
                    f"  Nuclei: {len(nuclei_findings)} findings in "
                    f"{time.monotonic() - started:.1f}s"
                )

            custom_checks = []
            if config.profile.check_headers:
                custom_checks.append((
                    "Security Headers",
                    check_headers(
                        config.target, rate_limiter,
                        headers=request_headers, verify_ssl=config.verify_ssl, ctx=ctx,
                    ),
                ))
            if config.profile.check_idor:
                custom_checks.append((
                    "IDOR",
                    check_idor(
                        endpoints, rate_limiter,
                        headers=request_headers, verify_ssl=config.verify_ssl, ctx=ctx,
                    ),
                ))
            if config.profile.check_jwt:
                custom_checks.append((
                    "JWT",
                    check_jwt(
                        config.target, rate_limiter,
                        headers=request_headers, verify_ssl=config.verify_ssl, ctx=ctx,
                    ),
                ))
            if config.profile.check_forms:
                custom_checks.append((
                    "Form inputs",
                    check_forms(
                        endpoints, rate_limiter,
                        headers=request_headers, verify_ssl=config.verify_ssl,
                        include_post=config.fuzz_post, ctx=ctx,
                    ),
                ))
            for name, check_coro in custom_checks:
                findings = await run_with_heartbeat(
                    progress, task_web, f"[green]{name}", lambda tick, c=check_coro: c
                )
                all_findings.extend(findings)
                console.print(f"  {name}: {len(findings)} findings")
            # attribute_legacy annotates findings in place and returns a count.
            attribute_legacy(all_findings)

            checklist_task = progress.add_task(
                "[yellow]Web checklist...", total=0
            )
            async def web_worker(tick):
                checks = checks_for_stage(ctx, "web_checks")
                progress.update(checklist_task, total=len(checks))
                return await run_stage_checks(
                    ctx, checks, progress=progress,
                    task_id=checklist_task, tick=tick,
                )
            done, failed = await run_with_heartbeat(
                progress, checklist_task, "[yellow]Web checklist", web_worker
            )
            results["web_stage"] = {"completed": done, "failed": failed}
            tracker.complete("web_checks", findings=len(ctx.findings))
        except Exception as exc:
            tracker.fail("web_checks", exc)
            ctx.record_error("web_checks", exc, kind="stage_error")

        # Stage 9: API security checks.
        if stage_enabled("api_checks"):
            tracker.start("api_checks")
            task = progress.add_task("[cyan]API security checks...", total=12)
            try:
                async def api_worker(tick):
                    return await run_stage_checks(
                        ctx,
                        checks_for_stage(ctx, "api_checks"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]API checks", api_worker
                )
                results["api_checks_stage"] = {"completed": done, "failed": failed}
                tracker.complete("api_checks", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("api_checks", exc)
                ctx.record_error("api_checks", exc, kind="stage_error")
        else:
            tracker.skip("api_checks", stage_reason("api_checks"))

        # Stage 10: DNS security consolidation (findings already produced in stage 2).
        if tracker.status("dns_recon") == COMPLETED_STATUS:
            dns_findings = [f for f in ctx.findings if f.get("checklist_id") in range(101, 106)]
            tracker.complete("dns_checks", findings=len(dns_findings),
                             reason="consolidated from DNS reconnaissance")
        else:
            tracker.skip("dns_checks", stage_reason("dns_checks"))

        # Stage 11: network service consolidation (findings from stages 3-4).
        if tracker.status("network") == COMPLETED_STATUS or tracker.status("nmap") == COMPLETED_STATUS:
            net_findings = [f for f in ctx.findings if f.get("checklist_id") in range(94, 101)]
            tracker.complete("network_checks", findings=len(net_findings),
                             reason="consolidated from network discovery and Nmap")
        else:
            tracker.skip("network_checks", stage_reason("network_checks"))

        # Stage 12: infrastructure and cloud assessment.
        if stage_enabled("infrastructure"):
            tracker.start("infrastructure")
            task = progress.add_task("[cyan]Infrastructure assessment...", total=20)
            try:
                async def infra_worker(tick):
                    return await run_stage_checks(
                        ctx, checks_for_stage(ctx, "infrastructure"),
                        progress=progress, task_id=task, tick=tick,
                    )
                done, failed = await run_with_heartbeat(
                    progress, task, "[cyan]Infrastructure", infra_worker
                )
                results["infrastructure_stage"] = {"completed": done, "failed": failed}
                tracker.complete("infrastructure", findings=len(ctx.findings))
            except Exception as exc:
                tracker.fail("infrastructure", exc)
                ctx.record_error("infrastructure", exc, kind="stage_error")
        else:
            tracker.skip("infrastructure", stage_reason("infrastructure"))

        # Stage 13: external integrations provenance (tools run inside checks).
        tool_runs = list(getattr(ctx, "tool_runs", []))
        tracker.complete(
            "integrations", findings=len(tool_runs),
            reason=f"{len(tool_runs)} recorded tool execution(s); no duplicate run",
        )

        # Stage 14: evidence integrity verification.
        tracker.start("evidence")
        try:
            manifest = evidence.manifest()
            results["evidence"] = manifest
            integrity = verify_evidence_manifest(manifest)
            results["evidence_integrity"] = integrity
            if integrity["mismatches"]:
                tracker.fail("evidence", ValueError(
                    f"{len(integrity['mismatches'])} evidence artifact hash mismatch(es)"
                ))
            else:
                tracker.complete("evidence")
            evidence.finalize()
        except Exception as exc:
            tracker.fail("evidence", exc)
            ctx.record_error("evidence", exc, kind="stage_error")

        # Stage 15: report data preparation (files are written by main()).
        tracker.start("report")
        try:
            from scanner.dependencies import inventory as dependency_inventory
            results["dependencies"] = dependency_inventory(config, engagement)
            tracker.complete("report")
        except Exception as exc:
            tracker.fail("report", exc)
            ctx.record_error("report", exc, kind="stage_error")

    # Ensure every attributed check is accounted for, including checks that were
    # not selected by the active profile.
    selected_ids = {c.checklist_id for c in select_checks(ctx)}
    for item_id, status in list(coverage.statuses.items()):
        if item_id not in selected_ids and status not in (MANUAL, OUT_OF_SCOPE):
            coverage.note(item_id, SKIPPED, "not selected by profile")

    for finding in all_findings:
        if "checklist_id" not in finding:
            finding["checklist_id"] = None

    all_findings = enrich_findings(all_findings, ctx, scan_id, config)
    all_findings.extend(ctx.findings)
    all_findings = enrich_findings(all_findings, ctx, scan_id, config)
    results["validation"] = validation_summary(all_findings)
    coverage.apply_findings(all_findings)
    results["findings"] = all_findings
    results["coverage"] = coverage.summary()
    results["recon"] = ctx.recon_export()
    results.update(ctx.execution_export())
    results["tools"] = ctx.tools.describe(versions=True)
    results["stage_execution"] = tracker.summary()
    results["end_time"] = time.time()
    results["duration"] = results["end_time"] - results["start_time"]
    stage_summary = results["stage_execution"]
    results["success"] = bool(stage_summary.get("success")) and not any(
        row.get("status") == "FAILED" for row in results.get("errors", [])
    )
    return results


def print_summary(results: dict):
    """Print scan summary to console."""
    findings = results["findings"]
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        if severity in severity_counts:
            severity_counts[severity] += 1

    table = Table(title="Scan Summary", show_header=True, header_style="bold")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    colors = {"critical": "red", "high": "red", "medium": "yellow", "low": "green", "info": "blue"}
    for severity, count in severity_counts.items():
        table.add_row(f"[{colors[severity]}]{severity.upper()}[/{colors[severity]}]", str(count))

    table.add_row("[bold]TOTAL[/bold]", str(sum(severity_counts.values())))
    console.print(table)

    validation = results.get("validation")
    if validation and validation.get("statuses"):
        val_table = Table(title="Validation Summary", show_header=True, header_style="bold")
        val_table.add_column("Status", style="bold")
        val_table.add_column("Count", justify="right")
        val_colors = {
            "CONFIRMED": "green", "FALSE_POSITIVE": "red",
            "NEEDS_MANUAL_VERIFICATION": "yellow", "INCONCLUSIVE": "magenta",
            "NOT_TESTED": "blue",
        }
        for status, count in sorted(validation["statuses"].items()):
            color = val_colors.get(status, "white")
            val_table.add_row(f"[{color}]{status}[/{color}]", str(count))
        val_table.add_row("[bold]REPORTABLE[/bold]", str(validation.get("reportable", 0)))
        console.print(val_table)

    console.print(f"\nDuration: {results['duration']:.1f}s | Target: {results['target']}")

    coverage = results.get("coverage")
    if coverage:
        cov_table = Table(title="Checklist Coverage", show_header=True, header_style="bold")
        cov_table.add_column("Status", style="bold")
        cov_table.add_column("Count", justify="right")
        status_colors = {
            "COVERED": "green", "PARTIAL": "yellow", "NEEDS_CONFIG": "blue",
            "NEEDS_SOURCE": "blue", "SKIPPED": "red", "MANUAL": "dim",
            "OUT_OF_SCOPE": "dim", "PENDING": "dim",
        }
        for status, count in sorted(coverage["totals"].items()):
            color = status_colors.get(status, "white")
            cov_table.add_row(f"[{color}]{status}[/{color}]", str(count))
        cov_table.add_row("[bold]Coverage[/bold]", f"{coverage['percent']}%")
        console.print(cov_table)


class ShortHelpAction(argparse.Action):
    """Print the beginner help instead of the full option reference."""

    def __init__(self, option_strings, dest, **kwargs):
        kwargs["nargs"] = 0
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        print_short_help()
        parser.exit()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VAPT Scanner - Lightweight automated vulnerability scanner",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples (copy each as one line):
  python scan.py --target https://example.com --profile quick
  python scan.py --target https://example.com --profile checklist --output report.html
  python scan.py --target https://example.com --profile auth --engagement engagement.yaml --output report.html
  python scan.py --target https://example.com --profile intrusive --engagement engagement.yaml --intrusive
  python scan.py --target https://example.com --profile full --evidence-dir evidence --output report.html --csv findings.csv
  python scan.py -t https://example.com -A --engagement engagement.yaml -o final_report.html --json final_report.json --csv final_report.csv
  python scan.py --target https://example.com -A --engagement engagement.yaml --dry-run

Use -h/--help for short help and --help-all for the complete option reference.
        """,
    )
    parser.add_argument(
        "-h", "--help", action=ShortHelpAction,
        help="Show short beginner help (use --help-all for the full reference)",
    )
    parser.add_argument("--help-all", action="help", help="Show every CLI option")
    parser.add_argument(
        "--wizard", action="store_true",
        help=(
            "Guided builder: choose modules, confirm authorization, create a safe "
            "engagement file and use hidden credential prompts"
        ),
    )
    parser.add_argument("--list-profiles", action="store_true", help="Explain available scan profiles")
    parser.add_argument("--list-modules", action="store_true", help="Explain scanner modules")
    parser.add_argument("--examples", action="store_true", help="Show copy-paste command examples")
    parser.add_argument(
        "--explain", action="store_true",
        help="Explain a parsed command in plain English (use with -t and other flags)",
    )
    parser.add_argument(
        "--goal", choices=sorted(GOAL_PROFILES),
        help="Beginner preset: website, api, network, infrastructure or everything-safe",
    )
    parser.add_argument("--target", "-t", help="Target URL (e.g., https://example.com)")
    parser.add_argument(
        "--profile", "-p", default="full",
        choices=["quick", "full", "api", "headers", "recon", "safe", "auth", "intrusive", "checklist", "network", "dns", "browser", "api_advanced", "infrastructure"],
        help="Scan profile (default: full; ignored when -A/--all is supplied)",
    )
    parser.add_argument(
        "--all", "-A", action="store_true",
        help=(
            "Master scan: enable every implemented module and run every applicable check. "
            "Overrides --profile; never grants authorization or enables intrusive flags."
        ),
    )
    parser.add_argument("--output", "-o", help="Primary report file (JSON, HTML or CSV based on extension)")
    parser.add_argument(
        "--json", dest="json_report", metavar="PATH",
        help="Also write the consolidated machine-readable JSON report to this path",
    )
    parser.add_argument(
        "--csv", dest="csv_report",
        help="Also write a spreadsheet-friendly findings CSV to this path",
    )
    parser.add_argument(
        "--rate-limit", "-r", type=int, default=10,
        help="Max requests per second (default: 10)",
    )
    parser.add_argument("--max-depth", type=int, default=3, help="Max crawl depth (default: 3)")
    parser.add_argument("--max-urls", type=int, default=200, help="Max URLs to crawl (default: 200)")
    parser.add_argument("--auth-header", help="Authorization header value (visible in shell history; prefer --auth-header-env)")
    parser.add_argument("--cookie", help="Cookie string for authenticated scans (visible in shell history; prefer --cookie-env)")
    parser.add_argument(
        "--cookie-env", metavar="ENV_VAR",
        help="Read the cookie string from an environment variable (recommended)",
    )
    parser.add_argument(
        "--auth-header-env", metavar="ENV_VAR",
        help="Read the Authorization header value from an environment variable (recommended)",
    )
    parser.add_argument(
        "--basic-auth-env", metavar="ENV_VAR",
        help="Read 'username:password' from an environment variable and encode it as Basic auth",
    )
    parser.add_argument(
        "--credential-file", metavar="PATH",
        help="YAML credential file containing ${ENV_VAR} placeholders (never literal secrets)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Show plan without executing")
    parser.add_argument("--no-verify-ssl", action="store_true", help="Disable SSL verification")
    parser.add_argument("--scope-file", help="Path to signed scope authorization file")
    parser.add_argument(
        "--nuclei-timeout", type=int, default=300,
        help="Stop Nuclei after this many seconds (default: 300)",
    )
    parser.add_argument(
        "--fuzz-post", action="store_true",
        help="Also fuzz POST form inputs (may change state; use only on authorized targets)",
    )
    parser.add_argument(
        "--check-timeout", type=int, default=30,
        help="Maximum seconds for any single checklist check (default: 30)",
    )
    parser.add_argument(
        "--engagement", help="Engagement YAML with roles, workflows, exclusions and test window",
    )
    parser.add_argument(
        "--intrusive", action="store_true",
        help="Enable intrusive checks (brute force, injection, upload, logic mutation)",
    )
    parser.add_argument(
        "--allow-execution", action="store_true",
        help="Allow malicious file execution probes (requires --intrusive)",
    )
    parser.add_argument(
        "--headless", action="store_true",
        help="Enable headless-browser checks (DOM XSS)",
    )
    parser.add_argument(
        "--source-dir", help="Source tree or SBOM directory for SOURCE checklist items",
    )
    parser.add_argument(
        "--evidence-dir", default="evidence",
        help="Directory for request/response and finding evidence artifacts (default: evidence)",
    )
    parser.add_argument(
        "--min-confidence", type=int, default=0,
        help="Mark findings below this confidence score as non-reportable (0-100, default: 0)",
    )
    parser.add_argument(
        "--network-target", action="append", default=[], metavar="HOST",
        help="Authorized network target (host/IP); requires engagement with network_scan_authorization",
    )
    parser.add_argument(
        "--network-ports", default="1-1000",
        help="Port range for authorized Nmap scans (default: 1-1000)",
    )
    parser.add_argument(
        "--network-timeout", type=int, default=300,
        help="Maximum seconds for each Nmap scan (default: 300)",
    )
    parser.add_argument(
        "--network-rate", type=int, default=10,
        help="Max Nmap requests per second (default: 10)",
    )
    parser.add_argument(
        "--dns-domain", action="append", default=[], metavar="DOMAIN",
        help="Authorized domain for DNS assessment (repeatable; requires engagement with dns_scan_authorization)",
    )
    parser.add_argument(
        "--dns-timeout", type=int, default=120,
        help="Maximum seconds for each DNS tool execution (default: 120)",
    )
    parser.add_argument(
        "--dns-max-results", type=int, default=200,
        help="Maximum number of discovered subdomains to retain (default: 200)",
    )
    parser.add_argument(
        "--dns-axfr", action="store_true",
        help="Allow controlled AXFR against authorized authoritative nameservers",
    )
    parser.add_argument(
        "--dns-dkim-selector", action="append", default=[], metavar="SELECTOR",
        help="DKIM selector to verify (repeatable; never guessed)",
    )
    parser.add_argument(
        "--browser", action="store_true",
        help="Enable browser-assisted crawling (Playwright/Chromium; requires engagement with browser_scan_authorization)",
    )
    parser.add_argument(
        "--browser-executable", help="Explicit Chromium/Chrome executable path for Playwright",
    )
    parser.add_argument(
        "--browser-timeout", type=int, default=30,
        help="Maximum seconds for each browser navigation (default: 30)",
    )
    parser.add_argument(
        "--browser-wait-until", default="domcontentloaded",
        choices=["load", "domcontentloaded", "networkidle"],
        help="Playwright navigation wait condition (default: domcontentloaded)",
    )
    parser.add_argument(
        "--browser-max-urls", type=int, default=50,
        help="Maximum in-scope pages visited by the browser (default: 50)",
    )
    parser.add_argument(
        "--browser-max-depth", type=int, default=2,
        help="Maximum link depth for browser crawling (default: 2)",
    )
    parser.add_argument(
        "--browser-js-wait", type=int, default=500,
        help="Milliseconds to wait for JavaScript after navigation (default: 500)",
    )
    parser.add_argument(
        "--browser-js", action="store_true",
        help="Allow benign in-browser JS payload execution for runtime DOM XSS verification",
    )
    parser.add_argument(
        "--browser-auth", action="store_true",
        help="Use engagement role credentials/session headers for authenticated browser crawling",
    )
    parser.add_argument(
        "--katana", action="store_true",
        help="Enable complementary Katana JS-aware crawling",
    )
    parser.add_argument(
        "--katana-headless", action="store_true",
        help="Run Katana in headless browser mode (needs a browser installed)",
    )
    parser.add_argument(
        "--katana-timeout", type=int, default=180,
        help="Maximum seconds for each Katana crawl (default: 180)",
    )
    parser.add_argument(
        "--api", action="store_true",
        help="Enable advanced API checks (requires engagement with api_scan_authorization)",
    )
    parser.add_argument(
        "--api-spec", action="append", default=[], metavar="PATH_OR_URL",
        help="OpenAPI/Swagger document to review (repeatable; URLs must be in scope)",
    )
    parser.add_argument(
        "--api-prefix", action="append", default=[], metavar="PREFIX",
        help="Additional API URL prefix used for conservative surface discovery (repeatable)",
    )
    parser.add_argument(
        "--graphql-endpoint", action="append", default=[], metavar="URL",
        help="Authorized GraphQL endpoint for introspection and bounded probes (repeatable)",
    )
    parser.add_argument(
        "--api-disposable-resource", metavar="URL_OR_PATH",
        help="Disposable authorized resource used only for two-user/state-changing API checks",
    )
    parser.add_argument(
        "--api-resource-marker", metavar="TEXT",
        help="Non-secret marker present in the configured disposable test resource",
    )
    parser.add_argument(
        "--api-restricted-property", metavar="FIELD",
        help="Whitelisted test field for mass-assignment and GraphQL authorization checks",
    )
    parser.add_argument(
        "--api-max-operations", type=int, default=25,
        help="Maximum API operations to retain (1-200, default: 25)",
    )
    parser.add_argument(
        "--api-timeout", type=int, default=10,
        help="Per-request timeout for API checks (default: 10)",
    )
    parser.add_argument(
        "--api-tool-timeout", type=int, default=120,
        help="Maximum seconds for optional Schemathesis/ZAP executions (default: 120)",
    )
    parser.add_argument(
        "--api-rate-limit-samples", type=int, default=5,
        help="Client-paced sample count for bounded rate-limit observation (1-20, default: 5)",
    )
    parser.add_argument(
        "--schemathesis", action="store_true",
        help="Run optional Schemathesis contract tests (requires --api-spec)",
    )
    parser.add_argument(
        "--zap", action="store_true",
        help="Run optional OWASP ZAP API scan (requires --api-spec)",
    )
    parser.add_argument(
        "--infrastructure", action="store_true",
        help="Enable infrastructure/cloud review (requires engagement with infrastructure_scan_authorization)",
    )
    parser.add_argument(
        "--infra-target", action="append", default=[], metavar="HOST_OR_CIDR",
        help="Authorized infrastructure target for the single cached Nmap pass (repeatable)",
    )
    parser.add_argument(
        "--infra-ports", default="1-1000",
        help="Port specification for the cached infrastructure Nmap pass (default: 1-1000)",
    )
    parser.add_argument(
        "--infra-timeout", type=int, default=300,
        help="Maximum seconds for the cached infrastructure Nmap pass (default: 300)",
    )
    parser.add_argument(
        "--infra-rate", type=int, default=10,
        help="Max packets/second for the cached infrastructure Nmap pass (default: 10)",
    )
    parser.add_argument(
        "--cloud-config", metavar="PATH",
        help="Authorized local JSON/YAML cloud posture snapshot (no provider API is called)",
    )
    parser.add_argument(
        "--tls-evidence", action="append", default=[], metavar="PATH",
        help="Previously captured TLS observation JSON/YAML to reuse instead of a new handshake",
    )
    parser.add_argument(
        "--container-manifest", action="append", default=[], metavar="PATH_OR_DIR",
        help="Local container/Kubernetes manifest to review (repeatable)",
    )
    parser.add_argument(
        "--infrastructure-nuclei", action="store_true",
        help="Run curated exposure/misconfiguration Nuclei templates on the in-scope web target",
    )
    parser.add_argument(
        "--infra-tool-timeout", type=int, default=180,
        help="Maximum seconds for optional infrastructure tool executions (default: 180)",
    )
    return parser


def build_browser_config(args) -> BrowserConfig:
    """Build browser settings with independent activation flags."""
    return BrowserConfig(
        enabled=bool(args.browser),
        executable=args.browser_executable,
        headless=True,
        timeout=args.browser_timeout,
        wait_until=args.browser_wait_until,
        max_urls=args.browser_max_urls,
        max_depth=args.browser_max_depth,
        js_wait_ms=args.browser_js_wait,
        js_execution=args.browser_js,
        authenticated=args.browser_auth,
        katana=args.katana,
        katana_headless=args.katana_headless,
        katana_timeout=args.katana_timeout,
    )


def build_api_config(args) -> ApiSecurityConfig:
    """Build advanced API settings with independent activation flags."""
    return ApiSecurityConfig(
        enabled=bool(args.api),
        spec_paths=list(args.api_spec),
        api_prefixes=list(args.api_prefix),
        graphql_endpoints=list(args.graphql_endpoint),
        disposable_resource=args.api_disposable_resource or "",
        resource_marker=args.api_resource_marker or "",
        restricted_property=args.api_restricted_property or "",
        max_operations=args.api_max_operations,
        timeout=args.api_timeout,
        tool_timeout=args.api_tool_timeout,
        rate_limit_samples=args.api_rate_limit_samples,
        schemathesis=bool(args.schemathesis),
        zap=bool(args.zap),
    )


def build_infrastructure_config(args) -> InfrastructureConfig:
    """Build infrastructure settings; all inputs are explicit and local."""
    return InfrastructureConfig(
        enabled=bool(args.infrastructure),
        targets=list(args.infra_target),
        ports=args.infra_ports,
        timeout=args.infra_timeout,
        rate_limit=args.infra_rate,
        cloud_config=args.cloud_config or "",
        tls_evidence_paths=list(args.tls_evidence),
        container_manifests=list(args.container_manifest),
        nuclei=bool(args.infrastructure_nuclei),
        tool_timeout=args.infra_tool_timeout,
    )


ENV_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _env_credential(name: str, flag: str) -> str:
    value = os.environ.get(name)
    if value is None or not value.strip():
        raise ValueError(f"{flag} references environment variable {name}, which is unset or empty")
    return value.strip()


def _resolve_credential_placeholders(value: str, flag: str) -> str:
    text = str(value)
    if not ENV_PLACEHOLDER.search(text):
        raise ValueError(f"{flag} values must use ${{ENV_VAR}} placeholders; literal secrets are not allowed")
    missing: list[str] = []

    def replace(match: re.Match) -> str:
        name = match.group(1)
        resolved = os.environ.get(name)
        if resolved is None:
            missing.append(name)
            return ""
        return resolved

    resolved_value = ENV_PLACEHOLDER.sub(replace, text)
    if missing:
        names = ", ".join(sorted(set(missing)))
        raise ValueError(f"{flag} references unset environment variable(s): {names}")
    return resolved_value


def _basic_auth_header(raw: str, flag: str) -> str:
    if ":" not in raw:
        raise ValueError(f"{flag} must contain 'username:password'")
    if not raw.split(":", 1)[0]:
        raise ValueError(f"{flag} username cannot be empty")
    token = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def load_credential_file(path: str) -> dict:
    """Load a credential YAML containing only ${ENV_VAR} placeholders."""
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not read credential file {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"Credential file {path} must contain a YAML mapping")
    values = document.get("credentials", document)
    if not isinstance(values, dict):
        raise ValueError(f"Credential file {path} must contain a 'credentials' mapping")

    aliases = {
        "cookie": ("cookie", "session_cookie"),
        "auth_header": ("auth_header", "authorization", "bearer", "api_key_header"),
        "basic_auth": ("basic_auth", "basic", "username_password"),
    }
    resolved: dict = {}
    for key, names in aliases.items():
        for name in names:
            if name in values:
                resolved[key] = _resolve_credential_placeholders(
                    str(values[name]), f"{path}:{name}"
                )
                break
    if not resolved:
        raise ValueError(f"Credential file {path} has no supported credential entries")
    if "auth_header" in resolved and "basic_auth" in resolved:
        raise ValueError(f"Credential file {path} must choose one of auth_header or basic_auth")
    return resolved


def load_engagement_file(path: Optional[str]):
    """Load an engagement file with a clear CLI error instead of a traceback."""
    if not path:
        return None
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(
            f"Engagement file not found: {path}. "
            "Omit --engagement or create the file."
        )
    try:
        return Engagement.load(path)
    except (OSError, UnicodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError(f"Could not load engagement file {path}: {exc}") from exc


def resolve_auth_inputs(args):
    """Resolve credential flags into the values used by ScanConfig.

    Precedence is: legacy direct flags < credential file < environment flags.
    No resolved value is logged or printed.
    """
    cookie = args.cookie
    auth_header = args.auth_header

    if args.credential_file:
        values = load_credential_file(args.credential_file)
        if "cookie" in values:
            cookie = values["cookie"]
        if "auth_header" in values:
            auth_header = values["auth_header"]
        if "basic_auth" in values:
            auth_header = _basic_auth_header(values["basic_auth"], f"{args.credential_file}:basic_auth")

    if args.cookie_env:
        cookie = _env_credential(args.cookie_env, "--cookie-env")
    if args.auth_header_env and args.basic_auth_env:
        raise ValueError("Choose either --auth-header-env or --basic-auth-env, not both")
    if args.auth_header_env:
        auth_header = _env_credential(args.auth_header_env, "--auth-header-env")
    if args.basic_auth_env:
        auth_header = _basic_auth_header(
            _env_credential(args.basic_auth_env, "--basic-auth-env"), "--basic-auth-env"
        )
    return cookie, auth_header


def apply_goal(args):
    """Map a beginner --goal to existing profiles and module flags."""
    if not args.goal or args.all:
        return
    goal = args.goal
    profile = GOAL_PROFILES[goal]
    if goal == "everything-safe":
        args.all = True
        args.profile = "full"
        return
    args.profile = profile
    if goal == "api":
        args.api = True
    elif goal == "network" and args.target and not args.network_target:
        args.network_target = [urlparse(args.target).hostname or args.target]
    elif goal == "infrastructure":
        args.infrastructure = True


def run_cli(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.wizard:
        run_wizard(lambda child_argv: run_cli(child_argv))
        return
    if args.list_profiles:
        print_profiles()
        return
    if args.list_modules:
        print_modules()
        return
    if args.examples:
        print_examples()
        return
    if args.explain:
        if not args.target:
            parser.error("--target/-t is required with --explain")
        apply_goal(args)
        print_explanation(args)
        return
    if not args.target:
        parser.error("--target/-t is required unless a guide flag is used")

    if args.all and args.goal and args.goal != "everything-safe":
        console.print(
            f"[yellow]--goal {args.goal} was ignored because -A/--all is active.[/yellow]"
        )
    apply_goal(args)

    try:
        cookie, auth_header = resolve_auth_inputs(args)
    except ValueError as exc:
        console.print(f"\n[red]Credential error: {exc}[/red]")
        sys.exit(2)

    if credentials_configured(args):
        console.print("[cyan]Credential inputs: configured (values hidden)[/cyan]")

    print_banner()
    print_scope_warning(args.target)

    if args.all and args.profile != "full":
        console.print(
            "[yellow]-A/--all overrides --profile; module selection uses the master "
            f"plan, not '{args.profile}'.[/yellow]"
        )

    if args.allow_execution and not args.intrusive:
        console.print("[red]--allow-execution requires --intrusive[/red]")
        sys.exit(2)

    if args.browser_js and not args.engagement:
        console.print(
            "[red]--browser-js requires --engagement with "
            "browser_js_execution_authorization[/red]"
        )
        sys.exit(2)

    if (args.schemathesis or args.zap) and not args.api_spec:
        console.print("[red]--schemathesis/--zap require at least one --api-spec[/red]")
        sys.exit(2)
    if args.api_resource_marker and not args.api_disposable_resource:
        console.print("[red]--api-resource-marker requires --api-disposable-resource[/red]")
        sys.exit(2)
    if args.api_disposable_resource and not args.engagement:
        console.print(
            "[red]--api-disposable-resource requires --engagement with "
            "api_scan_authorization and two test roles[/red]"
        )
        sys.exit(2)

    if args.infrastructure and not args.engagement:
        console.print(
            "[red]--infrastructure requires --engagement with "
            "infrastructure_scan_authorization, an active testing window and explicit scope[/red]"
        )
        sys.exit(2)
    if args.infrastructure_nuclei and not args.infrastructure:
        console.print("[red]--infrastructure-nuclei requires --infrastructure[/red]")
        sys.exit(2)
    if args.cloud_config and not Path(args.cloud_config).is_file():
        console.print(f"[red]--cloud-config is not a file: {args.cloud_config}[/red]")
        sys.exit(2)
    for path in args.tls_evidence:
        if not Path(path).is_file():
            console.print(f"[red]--tls-evidence is not a file: {path}[/red]")
            sys.exit(2)
    for path in args.container_manifest:
        if not Path(path).exists():
            console.print(f"[red]--container-manifest does not exist: {path}[/red]")
            sys.exit(2)

    try:
        validated_engagement = load_engagement_file(args.engagement)
    except ValueError as exc:
        console.print(f"[red]Engagement error: {exc}[/red]")
        sys.exit(2)

    try:
        profile = ScanProfile.get("all" if args.all else args.profile)
        config = ScanConfig(
            target=args.target,
            profile=profile,
            all_mode=bool(args.all),
            rate_limit=args.rate_limit,
            max_depth=args.max_depth,
            max_urls=args.max_urls,
            auth_header=auth_header,
            cookie=cookie,
            verify_ssl=not args.no_verify_ssl,
            scope_file=args.scope_file,
            fuzz_post=args.fuzz_post,
            nuclei_timeout=args.nuclei_timeout,
            check_timeout=args.check_timeout,
            intrusive=args.intrusive,
            allow_execution=args.allow_execution,
            engagement_file=args.engagement,
            headless=args.headless,
            source_dir=args.source_dir,
            evidence_dir=args.evidence_dir,
            min_confidence=args.min_confidence,
            network=NetworkScanConfig(
                enabled=bool(args.network_target),
                targets=list(args.network_target),
                ports=args.network_ports,
                timeout=args.network_timeout,
                rate_limit=args.network_rate,
            ),
            dns=DnsConfig(
                enabled=bool(args.dns_domain or args.dns_axfr or args.dns_dkim_selector),
                domains=list(args.dns_domain),
                timeout=args.dns_timeout,
                max_results=args.dns_max_results,
                axfr=args.dns_axfr,
                dkim_selectors=list(args.dns_dkim_selector),
            ),
            browser=build_browser_config(args),
            api=build_api_config(args),
            infrastructure=build_infrastructure_config(args),
        )
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"\n[red]Configuration error: {exc}[/red]")
        sys.exit(2)

    if args.all:
        enabled_modules = enable_all_modules(config)
        console.print(
            "[cyan]Master mode: enabled modules[/cyan] " + ", ".join(enabled_modules) +
            ". Authorization and safety flags are unchanged."
        )

    if config.scope and not config.scope.signature_present:
        console.print(
            "[yellow]Warning: scope file has no verifiable signature; "
            "confirm authorization out of band.[/yellow]"
        )

    if args.dry_run:
        from scanner.dependencies import inventory as dependency_inventory
        from scanner.checklist import classify_applicability

        console.print("\n[bold]Dry Run - Scan Plan:[/bold]")
        console.print(f"  Target: {config.target}")
        console.print(f"  Profile: {profile.name}")
        console.print(f"  Master mode: {config.all_mode}")
        console.print(f"  Nuclei templates: {profile.nuclei_templates}")
        console.print(f"  Custom templates: {get_custom_template_dir() or 'none found'}")
        console.print(f"  Nuclei severity: {profile.nuclei_severity}")
        console.print(f"  Check headers: {profile.check_headers}")
        console.print(f"  Check IDOR: {profile.check_idor}")
        console.print(f"  Check JWT: {profile.check_jwt}")
        console.print(f"  Check form inputs: {profile.check_forms}")
        console.print(f"  Fuzz POST forms: {config.fuzz_post}")
        console.print(f"  Nuclei timeout: {config.nuclei_timeout}s")
        console.print(f"  Check timeout: {config.check_timeout}s")
        console.print(f"  Rate limit: {config.rate_limit} req/s")
        console.print(f"  Max depth: {config.max_depth}")
        console.print(f"  Max URLs: {config.max_urls}")
        console.print(f"  Auth header: {'configured' if config.auth_header else 'none'}")
        console.print(f"  Cookie: {'configured' if config.cookie else 'none'}")
        console.print(f"  SSL verification: {config.verify_ssl}")
        console.print(f"  Intrusive checks: {config.intrusive}")
        console.print(f"  Allow execution: {config.allow_execution}")
        console.print(f"  Headless: {config.headless}")
        console.print(f"  Source dir: {config.source_dir or 'none'}")
        console.print(f"  Engagement: {config.engagement_file or 'none'}")
        console.print(f"  Evidence dir: {config.evidence_dir}")
        console.print(f"  Min confidence: {config.min_confidence}")
        console.print(f"  DNS domains: {config.dns.domains or ['<target registrable domain>']}")
        console.print(f"  DNS timeout: {config.dns.timeout}s")
        console.print(f"  DNS AXFR: {config.dns.axfr}")
        console.print(f"  DKIM selectors: {config.dns.dkim_selectors or 'none'}")
        console.print(f"  Playwright crawl: {config.browser.enabled} (--browser)")
        console.print(f"  Browser executable: {config.browser.executable or '<playwright bundled>'}")
        console.print(f"  Browser timeout: {config.browser.timeout}s")
        console.print(f"  Browser max URLs/depth: {config.browser.max_urls}/{config.browser.max_depth}")
        console.print(f"  DOM XSS JS execution: {config.browser.js_execution} (--browser-js)")
        console.print(f"  Browser authenticated: {config.browser.authenticated} (--browser-auth)")
        console.print(f"  Katana crawl: {config.browser.katana} (--katana)")
        api_summary = config.api.summary()
        console.print(f"  Advanced API checks: {api_summary['enabled']} (--api)")
        console.print(f"  API specifications: {api_summary['spec_paths'] or 'none'}")
        console.print(f"  API URL prefixes: {api_summary['api_prefixes'] or 'none'}")
        console.print(f"  GraphQL endpoints: {api_summary['graphql_endpoints'] or 'none'}")
        console.print(f"  Disposable API resource: {api_summary['disposable_resource']}")
        console.print(f"  Protected resource marker configured: {api_summary['resource_marker_configured']}")
        console.print(f"  Restricted property configured: {api_summary['restricted_property_configured']}")
        console.print(f"  API max operations: {api_summary['max_operations']}")
        console.print(f"  API request timeout: {config.api.timeout}s")
        console.print(f"  API tool timeout: {config.api.tool_timeout}s")
        console.print(f"  Rate-limit samples: {config.api.rate_limit_samples}")
        console.print(f"  Schemathesis: {api_summary['schemathesis']}")
        console.print(f"  OWASP ZAP: {api_summary['zap']}")
        infra_summary = config.infrastructure.summary()
        console.print(f"  Infrastructure review: {infra_summary['enabled']} (--infrastructure)")
        console.print(f"  Infrastructure targets: {infra_summary['targets'] or 'target host fallback'}")
        console.print(f"  Infrastructure ports: {infra_summary['ports']}")
        console.print(f"  Infrastructure Nmap timeout: {config.infrastructure.timeout}s")
        console.print(f"  Cloud snapshot: {infra_summary['cloud_config_configured']}")
        console.print(f"  TLS evidence files: {infra_summary['tls_evidence_count']}")
        console.print(f"  Container manifests: {infra_summary['container_manifest_count']}")
        console.print(f"  Curated infrastructure Nuclei: {infra_summary['nuclei']}")
        console.print(f"  Infrastructure tool timeout: {config.infrastructure.tool_timeout}s")

        preview_engagement = validated_engagement

        console.print("\n[bold]Scope and authorization:[/bold]")
        if config.scope:
            console.print(f"  Scope source: {config.scope.source}")
            console.print(f"  Allowed patterns: {config.scope.allow or 'target only'}")
            console.print(f"  Denied patterns: {config.scope.deny or 'none'}")
        else:
            console.print("  Scope: target host only (no signed scope file supplied)")
        console.print(f"  Engagement: {preview_engagement.name if preview_engagement else 'none'}")
        if preview_engagement:
            console.print(f"  Testing window: {preview_engagement.testing_window or 'unspecified'}")
            console.print(f"  Exclusions: {preview_engagement.exclusions or 'none'}")
            auth_keys = (
                "network_scan_authorization", "dns_scan_authorization",
                "browser_scan_authorization", "browser_js_execution_authorization",
                "api_scan_authorization", "infrastructure_scan_authorization",
                "cloud_scan_authorization",
            )
            for key in auth_keys:
                console.print(f"  {key}: {bool(preview_engagement.raw.get(key))}")
            console.print(
                "  Never implied by -A: --intrusive, --allow-execution, --browser-js, "
                "--browser-auth, --dns-axfr, --api-disposable-resource"
            )
        else:
            console.print(
                "  No engagement supplied: every module requiring explicit "
                "authorization will be SKIPPED."
            )

        plan = build_execution_plan(config, preview_engagement)
        console.print("\n[bold]Execution plan (no tests executed):[/bold]")
        for row in plan:
            action = "RUN" if row["run"] else "SKIP"
            detail = f" - {row['reason']}" if row["reason"] else ""
            console.print(f"  [{row['index']:02d}/15] {action} {row['name']}{detail}")

        preview_ctx = ScanContext(
            config=config,
            rate_limiter=RateLimiter(requests_per_second=config.rate_limit),
            engagement=preview_engagement,
        )
        checks = select_checks(preview_ctx, modules=profile.checklist_modules or None)
        available = 0
        skip_reasons: Dict[str, int] = {}
        for check in checks:
            applicable, reason = check.applicability(preview_ctx)
            if applicable:
                available += 1
            else:
                status = classify_applicability(reason)
                label = f"{status}: {reason}"
                skip_reasons[label] = skip_reasons.get(label, 0) + 1
        if profile.run_checklist:
            console.print("\n[bold]Checklist coverage plan:[/bold]")
            console.print(f"  Checklist denominator: {len(load_checklist())} items (IDs 1-143)")
            console.print(f"  Checks selected: {len(checks)} ({available} applicable now)")
            console.print("  Skipped check reasons:")
            if skip_reasons:
                for reason, count in sorted(skip_reasons.items(), key=lambda item: (-item[1], item[0])):
                    console.print(f"    {count}x {reason}")
            else:
                console.print("    none")

        deps = dependency_inventory(config, preview_engagement)
        console.print("\n[bold]Dependencies:[/bold]")
        console.print(f"  Detected installed: {deps['installed']}/{deps['total']}; missing: {deps['missing']}")
        for row in deps["rows"]:
            if not row["installed"]:
                console.print(
                    f"    MISSING {row['name']} ({', '.join(row['applicable_modules'])}) "
                    f"- {row['install_hint']}",
                    markup=False,
                )
        console.print("  Missing optional tools are reported as SKIPPED; they do not stop the scan.")

        outputs = [path for path in (args.output, args.json_report, args.csv_report) if path]
        console.print("\n[bold]Expected outputs:[/bold]")
        for path in outputs:
            console.print(f"  {path}")
        console.print(f"  {Path(config.evidence_dir) / 'manifest.json'}")
        if not outputs:
            console.print("  JSON printed to stdout (no -o/--json/--csv supplied)")
        return

    try:
        results = asyncio.run(run_scan(config))
    except KeyboardInterrupt:
        console.print("\n[red]Scan interrupted by user[/red]")
        sys.exit(1)
    except Exception as exc:
        console.print(f"\n[red]Scan failed: {exc}[/red]")
        sys.exit(1)

    print_summary(results)

    reports_written = []
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        suffix = output_path.suffix.lower()
        if suffix == ".html":
            write_html_report(results, output_path)
        elif suffix == ".csv":
            write_csv_report(results, output_path)
        else:
            write_json_report(results, output_path)
        reports_written.append(output_path)

    if args.json_report:
        json_path = Path(args.json_report)
        if json_path.resolve() not in {path.resolve() for path in reports_written}:
            json_path.parent.mkdir(parents=True, exist_ok=True)
            write_json_report(results, json_path)
            reports_written.append(json_path)

    if args.csv_report:
        csv_path = Path(args.csv_report)
        if csv_path.resolve() not in {path.resolve() for path in reports_written}:
            write_csv_report(results, csv_path)
            reports_written.append(csv_path)

    if reports_written:
        console.print("\n[green]Reports saved:[/green]")
        for path in reports_written:
            console.print(f"  {path}")
    else:
        console.print("\n[bold]JSON Output:[/bold]")
        console.print(json.dumps(results, indent=2, default=str))

    if not results.get("success", True):
        console.print(
            "[red]Scan completed with failed stage(s); results are partial. "
            "Review stage_execution before relying on this report.[/red]"
        )
        sys.exit(3)


def main():
    run_cli()


if __name__ == "__main__":
    main()
