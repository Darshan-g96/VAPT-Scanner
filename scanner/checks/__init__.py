"""Check registry and orchestration."""

import asyncio
import importlib
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from scanner.checklist import COVERED, MANUAL, PARTIAL, SKIPPED
from scanner.context import ScanContext

Runner = Callable[[ScanContext], Awaitable[List[dict]]]

MODULE_NAMES = (
    "recon", "auth_session", "authorization", "injection", "upload_path",
    "business_logic", "client_side", "transport", "misconfig",
    "logging_monitoring", "resilience",
)


@dataclass
class Check:
    id: str
    checklist_id: int
    title: str
    runner: Runner
    needs: Tuple[str, ...] = ()
    safety: str = "S"
    fallback: bool = False
    module: str = ""

    def applicability(self, ctx: ScanContext) -> Tuple[bool, str]:
        engagement = ctx.engagement
        if engagement and engagement.is_excluded(self.id, self.safety):
            return False, "excluded by engagement"

        if self.safety in ("I", "D") and not ctx.config.intrusive:
            return False, "requires --intrusive"
        if self.safety == "D" and not ctx.config.allow_execution:
            return False, "requires --allow-execution"

        for need in self.needs:
            if need == "engagement" and not engagement:
                return False, "requires --engagement"
            if need == "roles" and not (engagement and engagement.has_roles):
                return False, "requires roles in engagement file"
            if need == "workflows" and not (engagement and engagement.has_workflows):
                return False, "requires workflows in engagement file"
            if need == "admin_paths" and not (engagement and engagement.admin_paths):
                return False, "requires admin_paths in engagement file"
            if need == "upload_endpoints" and not (engagement and engagement.upload_endpoints):
                return False, "requires upload_endpoints in engagement file"
            if need == "wordlists" and not engagement:
                return False, "requires engagement wordlists"
            if need == "source_dir" and not ctx.source_dir():
                return False, "requires --source-dir or engagement.source_dir"
            if need == "intrusive" and not ctx.config.intrusive:
                return False, "requires --intrusive"
            if need == "allow_execution" and not ctx.config.allow_execution:
                return False, "requires --allow-execution"
            if need == "headless" and not (ctx.config.headless or (engagement and engagement.headless)):
                return False, "requires --headless"
            if need.startswith("tool:") and not ctx.tools.available(need.split(":", 1)[1]):
                return False, f"requires {need.split(':', 1)[1]} ({ctx.tools.missing_hint(need.split(':', 1)[1])})"
        return True, ""


CHECKS: Dict[str, Check] = {}
_REGISTERED = False


def register(check_id: str, checklist_id: int, title: str, *, needs=(), safety="S", fallback=False):
    def decorator(func: Runner) -> Runner:
        if check_id in CHECKS:
            raise ValueError(f"Duplicate check id: {check_id}")
        CHECKS[check_id] = Check(
            check_id, checklist_id, title, func, tuple(needs), safety, fallback,
            module=func.__module__.rsplit(".", 1)[-1],
        )
        return func
    return decorator


def load_modules() -> None:
    global _REGISTERED
    if _REGISTERED:
        return
    for name in MODULE_NAMES:
        importlib.import_module(f"scanner.checks.{name}")
    _REGISTERED = True


def all_checks() -> List[Check]:
    load_modules()
    return sorted(CHECKS.values(), key=lambda check: (check.checklist_id, check.id))


def select_checks(ctx: ScanContext, modules: Optional[List[str]] = None,
                  only: Optional[List[str]] = None) -> List[Check]:
    checks = all_checks()
    if modules:
        checks = [c for c in checks if c.module in modules]
    if only:
        wanted = set(only)
        checks = [c for c in checks if c.checklist_id in wanted or c.id in wanted]
    return checks


async def run_check(ctx: ScanContext, check: Check, *, progress=None, label="") -> str:
    """Run one check, record findings and return its final coverage status."""
    applicable, reason = check.applicability(ctx)
    if not applicable:
        status = MANUAL if ctx.coverage.items[check.checklist_id].status == "MANUAL" else SKIPPED
        ctx.coverage.note(check.checklist_id, status, reason)
        return status

    match = ctx.coverage.items.get(check.checklist_id)
    try:
        findings = await check.runner(ctx) or []
    except Exception as exc:
        ctx.coverage.note(check.checklist_id, SKIPPED, f"error: {type(exc).__name__}: {exc}")
        return SKIPPED

    for finding in findings:
        finding.setdefault("checklist_id", check.checklist_id)
        finding.setdefault("check_id", check.id)
        finding.setdefault("tool", "scanner")
        ctx.add(finding)

    if findings:
        ctx.coverage.note(check.checklist_id, COVERED, findings=len(findings))
    else:
        ctx.coverage.note(check.checklist_id, COVERED)

    if check.checklist_id in ctx.notes:
        ctx.coverage.note(check.checklist_id, PARTIAL, ctx.notes[check.checklist_id])
    if progress and label:
        progress.update(label, description=label)
    return ctx.coverage.statuses[check.checklist_id]


async def run_checks(ctx: ScanContext, *, modules=None, only=None, tick=None) -> None:
    """Run all selected checks sequentially; heartbeat is handled by the caller."""
    for check in select_checks(ctx, modules=modules, only=only):
        if tick:
            tick(line=f"checklist #{check.checklist_id}: {check.title}")
        await run_check(ctx, check)
