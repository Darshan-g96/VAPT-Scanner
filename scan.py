#!/usr/bin/env python3
"""
VAPT Scanner — Lightweight automated vulnerability scanner for web applications.

Hybrid approach: custom crawler + Nuclei templates + custom checks + a
93-item checklist coverage engine with external tool wrappers.
"""

import argparse
import asyncio
import json
import re
import sys
import time
from pathlib import Path
from typing import Dict, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn,
)
from rich.table import Table

from scanner.checklist import (
    MANUAL, OUT_OF_SCOPE, SKIPPED, Coverage, load_checklist,
)
from scanner.checks import run_check, select_checks
from scanner.checks.legacy import attribute as attribute_legacy
from scanner.config import ScanConfig, ScanProfile
from scanner.context import ScanContext
from scanner.engagement import Engagement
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
from scanner.report.html_report import write_html_report
from scanner.tools.registry import ToolRegistry

console = Console()

BANNER = """
╔══════════════════════════════════════════════════════════════╗
║                    VAPT Scanner v1.0                         ║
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


async def run_scan(config: ScanConfig) -> dict:
    """Main scan orchestration with checklist coverage."""
    checklist_items = load_checklist()
    coverage = Coverage(checklist_items)
    engagement = None
    if config.engagement_file:
        engagement = Engagement.load(config.engagement_file)
        within = engagement.within_window()
        if within is False:
            raise ValueError(
                f"Current date is outside engagement testing window: {engagement.testing_window}"
            )

    results = {
        "target": config.target,
        "profile": config.profile.name,
        "start_time": time.time(),
        "recon": {},
        "findings": [],
        "errors": [],
    }
    if config.scope:
        results["scope"] = config.scope.summary()
    if engagement:
        results["engagement"] = engagement.summary()

    rate_limiter = RateLimiter(requests_per_second=config.rate_limit)
    request_headers: Dict[str, str] = config.http_headers()

    with Progress(
        SpinnerColumn("dots12", style="bold magenta"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(pulse_style="bold magenta"),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        refresh_per_second=4,
    ) as progress:

        # Phase 1: Recon
        task_recon = progress.add_task("[cyan]Reconnaissance...", total=3)
        console.print("\n[bold]Phase 1: Reconnaissance[/bold]")
        urls, forms = await run_with_heartbeat(
            progress,
            task_recon,
            "[cyan]Crawling",
            lambda tick: crawl(
                config.target,
                config.max_depth,
                config.max_urls,
                rate_limiter,
                headers=request_headers,
                verify_ssl=config.verify_ssl,
            ),
        )
        progress.advance(task_recon)
        progress.update(task_recon, description="[cyan]Crawling complete")

        tech_url = urls[0] if urls else config.target
        tech_stack = await run_with_heartbeat(
            progress,
            task_recon,
            "[cyan]Tech detection",
            lambda tick: asyncio.to_thread(
                detect_tech, tech_url, request_headers, config.verify_ssl
            ),
        )
        progress.advance(task_recon)
        progress.update(task_recon, description="[cyan]Tech detection complete")

        endpoints = extract_endpoints(urls, forms)
        progress.advance(task_recon)
        progress.update(task_recon, description="[cyan]Endpoint extraction complete")

        results["recon"] = {
            "urls": urls,
            "forms": forms,
            "tech_stack": tech_stack,
            "endpoints": endpoints,
        }
        console.print(f"  Found {len(urls)} URLs, {len(forms)} forms, {len(endpoints)} endpoints")
        console.print(f"  Tech stack: {', '.join(tech_stack) if tech_stack else 'Unknown'}")

        # Build shared context for checklist checks.
        ctx = ScanContext(
            config=config,
            rate_limiter=rate_limiter,
            tools=ToolRegistry(),
            coverage=coverage,
            engagement=engagement,
            urls=list(urls),
            forms=list(forms),
            endpoints=list(endpoints),
            tech_stack=list(tech_stack),
        )
        if config.scope:
            # Scope is already enforced by config; share it for tool wrappers.
            ctx.config.scope = config.scope

        # Phase 2: Existing vulnerability scanning (Nuclei + legacy custom checks)
        console.print("\n[bold]Phase 2: Vulnerability Scanning[/bold]")
        all_findings = []

        if config.profile.run_nuclei:
            task_nuclei = progress.add_task("[magenta]Nuclei: starting...", total=None)
            started = time.monotonic()
            nuclei_findings = await run_with_heartbeat(
                progress,
                task_nuclei,
                "[magenta]Nuclei",
                lambda tick: run_nuclei(
                    config.target,
                    config.profile.nuclei_templates,
                    config.profile.nuclei_severity,
                    rate_limiter,
                    headers=request_headers,
                    on_progress=lambda count, elapsed, line: tick(count=count, line=line),
                    timeout=config.nuclei_timeout,
                ),
                timeout=config.nuclei_timeout,
            )
            all_findings.extend(nuclei_findings)
            progress.update(
                task_nuclei,
                description=(
                    f"[magenta]Nuclei complete: {len(nuclei_findings)} findings "
                    f"in {time.monotonic() - started:.1f}s"
                ),
                total=1,
                completed=1,
            )
            console.print(f"  Nuclei: {len(nuclei_findings)} findings")

        custom_checks = []
        if config.profile.check_headers:
            custom_checks.append((
                "Security Headers",
                check_headers(
                    config.target, rate_limiter,
                    headers=request_headers, verify_ssl=config.verify_ssl,
                ),
            ))
        if config.profile.check_idor:
            custom_checks.append((
                "IDOR",
                check_idor(
                    endpoints, rate_limiter,
                    headers=request_headers, verify_ssl=config.verify_ssl,
                ),
            ))
        if config.profile.check_jwt:
            custom_checks.append((
                "JWT",
                check_jwt(
                    config.target, rate_limiter,
                    headers=request_headers, verify_ssl=config.verify_ssl,
                ),
            ))
        if config.profile.check_forms:
            custom_checks.append((
                "Form inputs",
                check_forms(
                    endpoints, rate_limiter,
                    headers=request_headers, verify_ssl=config.verify_ssl,
                    include_post=config.fuzz_post,
                ),
            ))

        for check_name, check_coro in custom_checks:
            task_custom = progress.add_task(f"[green]{check_name}: starting...", total=None)
            findings = await run_with_heartbeat(
                progress,
                task_custom,
                f"[green]{check_name}",
                lambda tick, coro=check_coro: coro,
            )
            all_findings.extend(findings)
            progress.update(
                task_custom,
                description=f"[green]{check_name}: {len(findings)} findings",
                total=1,
                completed=1,
            )
            console.print(f"  {check_name}: {len(findings)} findings")

        # Attribute legacy findings to checklist items.
        attributed = attribute_legacy(all_findings)

        # Phase 3: Checklist coverage engine
        if config.profile.run_checklist:
            console.print("\n[bold]Phase 3: Checklist Coverage Engine[/bold]")
            modules = config.profile.checklist_modules or None
            selected = select_checks(ctx, modules=modules)
            task_checklist = progress.add_task(
                f"[yellow]Checklist: 0/{len(selected)}...", total=len(selected)
            )

            async def checklist_worker(tick):
                for index, check in enumerate(selected, 1):
                    tick(count=index, line=f"#{check.checklist_id} {check.title}")
                    try:
                        await asyncio.wait_for(
                            run_check(ctx, check), timeout=config.check_timeout
                        )
                    except asyncio.TimeoutError:
                        coverage.note(
                            check.checklist_id, SKIPPED,
                            f"check timed out after {config.check_timeout}s",
                        )
                    progress.advance(task_checklist)
                return len(selected)

            await run_with_heartbeat(
                progress, task_checklist, "[yellow]Checklist", checklist_worker
            )
            progress.update(
                task_checklist,
                description=f"[yellow]Checklist complete: {len(selected)} checks",
                completed=len(selected),
            )
            all_findings.extend(ctx.findings)

            selected_ids = {c.checklist_id for c in selected}
            for item_id, status in list(coverage.statuses.items()):
                if item_id not in selected_ids and status not in (MANUAL, OUT_OF_SCOPE):
                    coverage.note(item_id, SKIPPED, "not selected by profile")

        # Apply all attributed findings to coverage.
        coverage.apply_findings(all_findings)
        for finding in all_findings:
            if "checklist_id" not in finding:
                finding["checklist_id"] = None

        results["findings"] = all_findings
        results["coverage"] = coverage.summary()
        results["tools"] = [
            row for row in ctx.tools.describe() if row["available"]
        ]
        results["end_time"] = time.time()
        results["duration"] = results["end_time"] - results["start_time"]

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VAPT Scanner - Lightweight automated vulnerability scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Quick scan (headers + basic Nuclei)
  python scan.py --target https://example.com --profile quick

  # Full checklist coverage scan
  python scan.py --target https://example.com --profile checklist --output report.html

  # Authenticated scan with engagement roles
  python scan.py --target https://example.com --profile auth \\
      --engagement engagement.yaml --output report.html

  # Intrusive checks (only on authorized targets!)
  python scan.py --target https://example.com --profile intrusive \\
      --engagement engagement.yaml --intrusive

  # Dry run (show what would be scanned)
  python scan.py --target https://example.com --profile full --dry-run
        """,
    )
    parser.add_argument("--target", "-t", required=True, help="Target URL (e.g., https://example.com)")
    parser.add_argument(
        "--profile", "-p", default="full",
        choices=["quick", "full", "api", "headers", "recon", "safe", "auth", "intrusive", "checklist"],
        help="Scan profile (default: full)",
    )
    parser.add_argument("--output", "-o", help="Output file (JSON or HTML based on extension)")
    parser.add_argument(
        "--rate-limit", "-r", type=int, default=10,
        help="Max requests per second (default: 10)",
    )
    parser.add_argument("--max-depth", type=int, default=3, help="Max crawl depth (default: 3)")
    parser.add_argument("--max-urls", type=int, default=200, help="Max URLs to crawl (default: 200)")
    parser.add_argument("--auth-header", help="Authorization header value")
    parser.add_argument("--cookie", help="Cookie string for authenticated scans")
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
    return parser


def main():
    args = build_parser().parse_args()

    print_banner()
    print_scope_warning(args.target)

    if args.allow_execution and not args.intrusive:
        console.print("[red]--allow-execution requires --intrusive[/red]")
        sys.exit(2)

    try:
        profile = ScanProfile.get(args.profile)
        config = ScanConfig(
            target=args.target,
            profile=profile,
            rate_limit=args.rate_limit,
            max_depth=args.max_depth,
            max_urls=args.max_urls,
            auth_header=args.auth_header,
            cookie=args.cookie,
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
        )
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"\n[red]Configuration error: {exc}[/red]")
        sys.exit(2)

    if config.scope and not config.scope.signature_present:
        console.print(
            "[yellow]Warning: scope file has no verifiable signature; "
            "confirm authorization out of band.[/yellow]"
        )

    if args.dry_run:
        console.print("\n[bold]Dry Run - Scan Plan:[/bold]")
        console.print(f"  Target: {config.target}")
        console.print(f"  Profile: {profile.name}")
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
        if config.scope:
            console.print(f"  Scope: {config.scope.source}")
        if profile.run_checklist:
            checklist = load_checklist()
            console.print(f"  Checklist items: {len(checklist)}")
            preview_engagement = None
            if config.engagement_file:
                preview_engagement = Engagement.load(config.engagement_file)
            preview_ctx = ScanContext(
                config=config,
                rate_limiter=RateLimiter(requests_per_second=config.rate_limit),
                engagement=preview_engagement,
            )
            checks = select_checks(preview_ctx, modules=profile.checklist_modules or None)
            available = sum(1 for c in checks if c.applicability(preview_ctx)[0])
            console.print(f"  Checklist checks selected: {len(checks)} ({available} applicable)")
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

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if output_path.suffix.lower() == ".html":
            write_html_report(results, output_path)
        else:
            write_json_report(results, output_path)
        console.print(f"\n[green]Report saved to:[/green] {output_path}")
    else:
        console.print("\n[bold]JSON Output:[/bold]")
        console.print(json.dumps(results, indent=2, default=str))


if __name__ == "__main__":
    main()
