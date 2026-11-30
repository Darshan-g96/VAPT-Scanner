"""Centralized scan orchestration for the v1.6.0 master command.

This module owns the canonical stage list, execution planning, progress
tracking and per-stage failure isolation. It deliberately delegates all actual
security work to the existing recon functions, tool wrappers and check
registry: no assessment logic is duplicated here.

``-A``/``--all`` enables *module* flags only. Authorization and safety gates
continue to be evaluated by ``Check.applicability`` and the engagement model,
so missing authorization always produces SKIPPED rather than silent execution.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from rich.console import Console

from scanner.checklist import FAILED, NOT_APPLICABLE
from scanner.checks import Check, run_check, select_checks
from scanner.config import ScanConfig
from scanner.context import ScanContext
from scanner.engagement import Engagement

console = Console()

# Status values used for stage progress in addition to checklist statuses.
PENDING = "PENDING"
RUNNING = "RUNNING"
COMPLETED = "COMPLETED"

STAGES: Tuple[Tuple[str, str], ...] = (
    ("config", "Configuration validation"),
    ("dns_recon", "DNS reconnaissance"),
    ("network", "Network discovery"),
    ("nmap", "Nmap assessment"),
    ("web_crawl", "Web crawling"),
    ("browser", "Browser automation"),
    ("api_discovery", "API discovery"),
    ("web_checks", "Web security checks"),
    ("api_checks", "API security checks"),
    ("dns_checks", "DNS security checks"),
    ("network_checks", "Network service checks"),
    ("infrastructure", "Infrastructure assessment"),
    ("integrations", "External integrations"),
    ("evidence", "Evidence validation"),
    ("report", "Report generation"),
)

STAGE_INDEX: Dict[str, int] = {key: index for index, (key, _) in enumerate(STAGES)}
TOTAL_STAGES = len(STAGES)

WEB_MODULES: Tuple[str, ...] = (
    "recon", "auth_session", "authorization", "injection", "upload_path",
    "business_logic", "client_side", "transport", "misconfig",
    "logging_monitoring", "resilience",
)

# A check belongs to exactly one stage. This mapping is the single source of
# truth for both live execution and offline orchestration tests.
_STAGE_CHECK_FILTERS: Dict[str, Callable[[ScanContext], List[Check]]] = {
    "dns_recon": lambda ctx: select_checks(ctx, modules=["dns"]),
    "network": lambda ctx: [
        c for c in select_checks(ctx, modules=["network"]) if c.checklist_id in (94, 95)
    ],
    "nmap": lambda ctx: [
        c for c in select_checks(ctx, modules=["network"]) if 96 <= c.checklist_id <= 100
    ],
    "browser": lambda ctx: select_checks(ctx, modules=["browser"]),
    "api_discovery": lambda ctx: [
        c for c in select_checks(ctx, modules=["api"]) if c.checklist_id in (110, 111)
    ],
    "web_checks": lambda ctx: select_checks(ctx, modules=list(WEB_MODULES)),
    "api_checks": lambda ctx: [
        c for c in select_checks(ctx, modules=["api"]) if c.checklist_id >= 112
    ],
    "infrastructure": lambda ctx: select_checks(ctx, modules=["infrastructure"]),
}


def _dedupe_by_checklist(ctx: ScanContext, checks: List[Check]) -> List[Check]:
    """Run one implementation per checklist item.

    The registry intentionally contains a safe SSTI check and a separately
    gated dangerous OS-shell proof for checklist item 39. The master scan runs
    the strongest *applicable* implementation, never both for the same ID.
    """
    priority = {"D": 0, "I": 1, "A": 2, "S": 3, "P": 4}
    chosen: Dict[int, Check] = {}
    for check in checks:
        current = chosen.get(check.checklist_id)
        if current is None:
            chosen[check.checklist_id] = check
            continue
        current_ok, _ = current.applicability(ctx)
        candidate_ok, _ = check.applicability(ctx)
        candidate_rank = priority.get(check.safety, 9) if candidate_ok else 99
        current_rank = priority.get(current.safety, 9) if current_ok else 99
        if candidate_rank < current_rank:
            chosen[check.checklist_id] = check
    return [check for check in checks if chosen.get(check.checklist_id) is check]


def checks_for_stage(ctx: ScanContext, key: str) -> List[Check]:
    """Return the checks owned by one stage (empty for consolidation stages)."""
    selector = _STAGE_CHECK_FILTERS.get(key)
    return _dedupe_by_checklist(ctx, selector(ctx)) if selector else []


def enable_all_modules(config: ScanConfig) -> List[str]:
    """Enable every implemented module without touching safety flags.

    Returns a short list of module names that were enabled. Engagement
    authorization, testing windows, disposable resources and explicit safety
    opt-ins are intentionally left untouched.
    """
    enabled: List[str] = []
    config.all_mode = True

    config.browser.enabled = True
    enabled.append("browser")

    config.api.enabled = True
    enabled.append("api")

    config.infrastructure.enabled = True
    enabled.append("infrastructure")

    # DNS and network require explicit destinations. Derive conservative
    # defaults from the authorized target so they can be gated by engagement
    # authorization instead of being silently unavailable.
    if not config.dns.domains and config.dns.enabled is False:
        from urllib.parse import urlparse
        host = urlparse(config.target).hostname or ""
        if host:
            config.dns.domains = [host]
    config.dns.enabled = True
    enabled.append("dns")

    if not config.network.targets and not config.network.enabled:
        from urllib.parse import urlparse
        host = urlparse(config.target).hostname or ""
        if host:
            config.network.targets = [host]
    config.network.enabled = True
    enabled.append("network")

    # Active tool integrations are enabled only when their inputs are present;
    # the applicability gate still requires the tool itself and authorization.
    if config.api.spec_paths:
        config.api.schemathesis = True
        config.api.zap = True
    if config.infrastructure.cloud_config or config.infrastructure.container_manifests:
        config.infrastructure.nuclei = True
    return enabled


class StageTracker:
    """Records stage progress, timing and failure isolation decisions."""

    def __init__(self, *, quiet: bool = False):
        self.quiet = quiet
        self.started_at = time.monotonic()
        self.rows: List[Dict[str, Any]] = []
        for index, (key, name) in enumerate(STAGES, 1):
            self.rows.append({
                "index": index,
                "key": key,
                "name": name,
                "status": PENDING,
                "reason": "",
                "findings": 0,
                "duration_ms": 0,
                "error": "",
            })

    def start(self, key: str) -> None:
        row = self.rows[STAGE_INDEX[key]]
        row["status"] = RUNNING
        row["_start"] = time.monotonic()
        self._print(row, "RUNNING")

    def complete(self, key: str, findings: int = 0, reason: str = "") -> None:
        row = self.rows[STAGE_INDEX[key]]
        row["status"] = COMPLETED
        row["findings"] = int(findings or 0)
        row["reason"] = str(reason or "")
        self._finish(row)

    def skip(self, key: str, reason: str) -> None:
        row = self.rows[STAGE_INDEX[key]]
        row["status"] = "SKIPPED"
        row["reason"] = str(reason or "skipped")
        self._finish(row)

    def fail(self, key: str, error: Any) -> None:
        row = self.rows[STAGE_INDEX[key]]
        row["status"] = FAILED
        row["error"] = f"{type(error).__name__}: {error}"[:500]
        self._finish(row)

    def _finish(self, row: Dict[str, Any]) -> None:
        start = row.pop("_start", None)
        if start is not None:
            row["duration_ms"] = int((time.monotonic() - start) * 1000)
        self._print(row, row["status"])

    def _print(self, row: Dict[str, Any], status: str) -> None:
        if self.quiet:
            return
        colors = {
            RUNNING: "cyan", COMPLETED: "green", "SKIPPED": "yellow",
            FAILED: "red", NOT_APPLICABLE: "magenta",
        }
        color = colors.get(status, "white")
        detail = row.get("reason") or row.get("error") or ""
        suffix = f" — {detail}" if detail else ""
        console.print(
            f"[dim][{row['index']:02d}/{TOTAL_STAGES}][/dim] "
            f"[{color}]{status}[/{color}] {row['name']}{suffix}"
        )

    def status(self, key: str) -> str:
        return self.rows[STAGE_INDEX[key]]["status"]

    def summary(self) -> Dict[str, Any]:
        rows = [{k: v for k, v in row.items() if not k.startswith("_")} for row in self.rows]
        statuses: Dict[str, int] = {}
        for row in rows:
            statuses[row["status"]] = statuses.get(row["status"], 0) + 1
        failed = [row["name"] for row in rows if row["status"] == FAILED]
        return {
            "total": len(rows),
            "completed": statuses.get(COMPLETED, 0),
            "skipped": statuses.get("SKIPPED", 0),
            "failed": statuses.get(FAILED, 0),
            "statuses": statuses,
            "rows": rows,
            "success": not failed,
            "failed_stages": failed,
        }


def build_execution_plan(config: ScanConfig,
                         engagement: Optional[Engagement] = None) -> List[Dict[str, Any]]:
    """Return the planned stage list with run/skip decisions and reasons.

    Used by ``--dry-run`` and by the live orchestrator. A stage marked ``False``
    never runs; the reason is reported to the operator instead.
    """
    plan: List[Dict[str, Any]] = []

    def authorization_gate(property_name: str, flag_name: str):
        if engagement is None:
            return False, f"requires --engagement with {flag_name}"
        if not getattr(engagement, property_name, False):
            return False, f"requires {flag_name} in engagement"
        return True, ""

    for key, name in STAGES:
        run = True
        reason = ""
        if key in ("dns_recon", "dns_checks"):
            if not config.dns.enabled:
                run, reason = False, "DNS module not enabled"
            else:
                run, reason = authorization_gate(
                    "dns_scan_authorized", "dns_scan_authorization"
                )
        elif key in ("network", "nmap", "network_checks"):
            if not config.network.enabled:
                run, reason = False, "network module not enabled"
            else:
                run, reason = authorization_gate(
                    "network_scan_authorized", "network_scan_authorization"
                )
        elif key == "browser":
            if not (config.browser.enabled or config.browser.katana):
                run, reason = False, "requires --browser or --katana"
            else:
                run, reason = authorization_gate(
                    "browser_scan_authorized", "browser_scan_authorization"
                )
        elif key in ("api_discovery", "api_checks"):
            if not config.api.enabled:
                run, reason = False, "requires --api"
            else:
                run, reason = authorization_gate(
                    "api_scan_authorized", "api_scan_authorization"
                )
        elif key == "infrastructure":
            if not config.infrastructure.enabled:
                run, reason = False, "requires --infrastructure"
            else:
                run, reason = authorization_gate(
                    "infrastructure_scan_authorized", "infrastructure_scan_authorization"
                )
        plan.append({
            "index": len(plan) + 1,
            "key": key,
            "name": name,
            "run": run,
            "reason": reason,
        })
    return plan


async def run_stage_checks(
    ctx: ScanContext,
    checks: Iterable[Check],
    *,
    progress: Any = None,
    task_id: Any = None,
    tick: Optional[Callable[..., None]] = None,
) -> Tuple[int, int]:
    """Run checks with per-check failure isolation.

    Returns ``(completed, failed)`` counts. Every check outcome is recorded on
    the context as a structured execution row for coverage reporting.
    """
    completed = failed = 0
    for check in checks:
        if tick:
            tick(line=f"#{check.checklist_id} {check.title}")
        try:
            status = await run_check(ctx, check)
            if status == FAILED:
                failed += 1
            else:
                completed += 1
        except Exception as exc:
            status = FAILED
            failed += 1
            ctx.record_error(check.id, exc, kind="check_error")
            ctx.record_check_execution(check=check, status=FAILED, reason=str(exc))
        if task_id is not None and progress is not None:
            progress.advance(task_id)
    return completed, failed
