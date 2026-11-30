"""Check registry and orchestration."""

import asyncio
import importlib
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from scanner.checklist import (
    COVERED, FAILED, MANUAL, PARTIAL, SKIPPED, classify_applicability,
)
from scanner.context import ScanContext

Runner = Callable[[ScanContext], Awaitable[List[dict]]]

MODULE_NAMES = (
    "recon", "auth_session", "authorization", "injection", "upload_path",
    "business_logic", "client_side", "transport", "misconfig",
    "logging_monitoring", "resilience", "network", "dns", "browser", "api",
    "infrastructure",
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
            if need == "network_authorization" and not (
                engagement and engagement.raw.get("network_scan_authorization")
            ):
                return False, "requires explicit network_scan_authorization in engagement"
            if need == "dns_authorization" and not (
                engagement and engagement.dns_scan_authorized
            ):
                return False, "requires explicit dns_scan_authorization in engagement"
            if need == "dns_axfr" and not getattr(getattr(ctx.config, "dns", None), "axfr", False):
                return False, "requires --dns-axfr"
            if need == "browser_authorization" and not (
                engagement and engagement.browser_scan_authorized
            ):
                return False, "requires explicit browser_scan_authorization in engagement"
            if need == "browser" and not getattr(
                getattr(ctx.config, "browser", None), "enabled", False
            ):
                return False, "requires --browser"
            if need == "browser_js" and not getattr(
                getattr(ctx.config, "browser", None), "js_execution", False
            ):
                return False, "requires --browser-js"
            if need == "katana" and not getattr(
                getattr(ctx.config, "browser", None), "katana", False
            ):
                return False, "requires --katana"
            if need == "browser_js_execution" and not (
                engagement and engagement.browser_js_execution_authorized
                and getattr(getattr(ctx.config, "browser", None), "js_execution", False)
            ):
                return False, "requires browser_js_execution_authorization and --browser-js"
            if need == "intrusive" and not ctx.config.intrusive:
                return False, "requires --intrusive"
            if need == "allow_execution" and not ctx.config.allow_execution:
                return False, "requires --allow-execution"
            if need == "headless" and not (ctx.config.headless or (engagement and engagement.headless)):
                return False, "requires --headless"
            api_cfg = getattr(ctx.config, "api", None)
            if need == "api" and not getattr(api_cfg, "enabled", False):
                return False, "requires --api"
            if need == "api_authorization" and not (
                engagement and engagement.api_scan_authorized
            ):
                return False, "requires explicit api_scan_authorization in engagement"
            if need == "api_spec" and not (
                api_cfg and getattr(api_cfg, "spec_paths", None)
            ):
                return False, "requires --api-spec"
            if need == "graphql" and not (
                api_cfg and getattr(api_cfg, "graphql_endpoints", None)
            ):
                return False, "requires --graphql-endpoint"
            if need == "schemathesis" and not getattr(api_cfg, "schemathesis", False):
                return False, "requires --schemathesis"
            if need == "zap" and not getattr(api_cfg, "zap", False):
                return False, "requires --zap"
            if need == "two_roles" and not (engagement and len(engagement.roles) >= 2):
                return False, "requires at least two configured test accounts"
            if need == "disposable_resource" and not (
                api_cfg and getattr(api_cfg, "disposable_resource", "")
            ):
                return False, "requires --api-disposable-resource"
            if need == "api_multi_user" and not (
                engagement and engagement.api_scan_authorized
                and engagement.api_testing_window_active
                and (ctx.config.scope is not None or engagement.api_scope_configured)
                and len(engagement.roles) >= 2
            ):
                return False, (
                    "requires api_scan_authorization, active testing window, "
                    "explicit scope and two configured test accounts"
                )
            infra_cfg = getattr(ctx.config, "infrastructure", None)
            if need == "infrastructure" and not getattr(infra_cfg, "enabled", False):
                return False, "requires --infrastructure"
            if need == "infrastructure_authorization" and not (
                engagement and engagement.infrastructure_scan_authorized
            ):
                return False, "requires explicit infrastructure_scan_authorization in engagement"
            if need == "infrastructure_ready" and not (
                engagement and engagement.infrastructure_ready
                and (ctx.config.scope is not None or engagement.infrastructure_scope_configured)
            ):
                return False, (
                    "requires infrastructure_scan_authorization, active testing window "
                    "and explicit scope"
                )
            if need == "cloud_authorization" and not (
                engagement and engagement.cloud_scan_authorized
            ):
                return False, "requires explicit cloud_scan_authorization in engagement"
            if need == "cloud_config" and not (
                infra_cfg and getattr(infra_cfg, "cloud_config", "")
            ):
                return False, "requires --cloud-config"
            if need == "cloud_scope":
                from scanner.infrastructure.review import authorized_cloud_ids
                if not engagement or not authorized_cloud_ids(ctx):
                    return False, (
                        "requires explicit cloud account/subscription/project identifiers "
                        "in the engagement"
                    )
            if need == "tls_evidence" and not (
                (infra_cfg and getattr(infra_cfg, "tls_evidence_paths", None))
                or getattr(ctx, "_tls_cache", None)
            ):
                return False, "requires --tls-evidence or a captured transport TLS observation"
            if need == "container_manifests" and not (
                (infra_cfg and getattr(infra_cfg, "container_manifests", None))
                or (infra_cfg and getattr(infra_cfg, "cloud_config", ""))
            ):
                return False, "requires --container-manifest or --cloud-config"
            if need == "infrastructure_nuclei" and not (
                infra_cfg and getattr(infra_cfg, "nuclei", False)
            ):
                return False, "requires --infrastructure-nuclei"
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
        status = (
            MANUAL if ctx.coverage.items[check.checklist_id].status == "MANUAL"
            else classify_applicability(reason)
        )
        ctx.coverage.note(check.checklist_id, status, reason)
        if hasattr(ctx, "record_skip"):
            ctx.record_skip(check.id, reason)
        if hasattr(ctx, "record_check_execution"):
            ctx.record_check_execution(check=check, status=status, reason=reason)
        return status

    try:
        skip_before = len(getattr(ctx, "skipped", []))
        findings = await check.runner(ctx) or []
    except Exception as exc:
        message = f"error: {type(exc).__name__}: {exc}"
        ctx.coverage.note(check.checklist_id, FAILED, message)
        if hasattr(ctx, "record_error"):
            ctx.record_error(check.id, exc, kind="check_error")
        if hasattr(ctx, "record_check_execution"):
            ctx.record_check_execution(check=check, status=FAILED, reason=message)
        return FAILED

    # A check can explicitly skip itself (e.g. an optional dependency is
    # missing). That must never be reported as COVERED just because it produced
    # no findings.
    skips = [
        entry for entry in getattr(ctx, "skipped", [])[skip_before:]
        if entry.get("module") == check.id
    ]
    if skips:
        reason = skips[-1].get("reason") or "skipped"
        status = classify_applicability(reason)
        ctx.coverage.note(check.checklist_id, status, reason)
        if hasattr(ctx, "record_check_execution"):
            ctx.record_check_execution(check=check, status=status, reason=reason)
        return status

    for finding in findings:
        finding.setdefault("checklist_id", check.checklist_id)
        finding.setdefault("check_id", check.id)
        finding.setdefault("tool", "scanner")
        ctx.add(finding)

    if findings:
        ctx.coverage.note(check.checklist_id, COVERED, findings=len(findings))
    else:
        ctx.coverage.note(check.checklist_id, COVERED)

    final_status = ctx.coverage.statuses[check.checklist_id]
    if check.checklist_id in ctx.notes:
        ctx.coverage.note(check.checklist_id, PARTIAL, ctx.notes[check.checklist_id])
        final_status = ctx.coverage.statuses[check.checklist_id]
    if hasattr(ctx, "record_check_execution"):
        ctx.record_check_execution(
            check=check,
            status=final_status,
            reason=ctx.notes.get(check.checklist_id, ""),
        )
    if progress and label:
        progress.update(label, description=label)
    return final_status


async def run_checks(ctx: ScanContext, *, modules=None, only=None, tick=None) -> None:
    """Run all selected checks sequentially; heartbeat is handled by the caller."""
    for check in select_checks(ctx, modules=modules, only=only):
        if tick:
            tick(line=f"checklist #{check.checklist_id}: {check.title}")
        await run_check(ctx, check)
