"""Shared state passed to every checklist check."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from scanner.checklist import Coverage
from scanner.config import ScanConfig
from scanner.engagement import Engagement
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.fingerprint import FingerprintIndex
from scanner.evidence.http_capture import install_capture
from scanner.evidence.store import EvidenceStore, HttpExchange, utc_now
from scanner.scope import allowed_url, install_guard
from scanner.tools.registry import ToolRegistry


@dataclass
class ScanContext:
    config: ScanConfig
    rate_limiter: RateLimiter
    tools: ToolRegistry = field(default_factory=ToolRegistry)
    coverage: Coverage = field(default_factory=Coverage)
    engagement: Optional[Engagement] = None
    findings: List[dict] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    forms: List[dict] = field(default_factory=list)
    endpoints: List[dict] = field(default_factory=list)
    tech_stack: List[str] = field(default_factory=list)
    js_urls: List[str] = field(default_factory=list)
    recon: Dict[str, Any] = field(default_factory=dict)
    notes: Dict[int, str] = field(default_factory=dict)
    scan_id: str = ""
    evidence: Optional[EvidenceStore] = None
    fingerprints: FingerprintIndex = field(default_factory=FingerprintIndex)
    exchanges: List[HttpExchange] = field(default_factory=list)
    capture_start: Dict[int, float] = field(default_factory=dict)
    tool_artifacts: List[str] = field(default_factory=list)
    tool_runs: List[dict] = field(default_factory=list)
    errors: List[dict] = field(default_factory=list)
    timeouts: List[dict] = field(default_factory=list)
    skipped: List[dict] = field(default_factory=list)
    check_executions: List[dict] = field(default_factory=list)

    @property
    def target(self) -> str:
        return self.config.target

    @property
    def target_host(self) -> str:
        return urlparse(self.target).hostname or ""

    @property
    def headers(self) -> Dict[str, str]:
        return self.config.http_headers()

    def allowed(self, url: str) -> bool:
        """Enforce same-origin and engagement/scope authorization."""
        return allowed_url(url, self.target, self.config.scope, self.engagement)

    def auth_context_label(self) -> str:
        """Sanitized authentication context label (never contains the secret)."""
        labels: List[str] = []
        if self.config.auth_header or self.config.cookie:
            labels.append("global-header")
        if self.engagement and self.engagement.has_roles:
            labels.append("engagement-roles")
        return "+".join(labels) if labels else "none"

    def http_client(self, *, extra_headers: Optional[Dict[str, str]] = None,
                    timeout: float = 10.0, follow_redirects: bool = True) -> httpx.AsyncClient:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
        }
        headers.update(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        client = httpx.AsyncClient(
            headers=headers, timeout=timeout, follow_redirects=follow_redirects,
            verify=self.config.verify_ssl,
        )
        install_guard(client, self.allowed)
        if self.evidence is not None:
            install_capture(client, self)
        return client

    def record_tool_output(self, tool: str, output: str, *, command: str = "") -> Optional[str]:
        """Persist raw external-tool output and return its relative path."""
        if self.evidence is None:
            return None
        path = self.evidence.write_tool_output(tool, output, command=command)
        if path:
            self.tool_artifacts.append(path)
        return path

    def record_error(self, module: str, error: Any, *, kind: str = "error") -> dict:
        """Record a structured scanner error without aborting the whole run."""
        entry = {
            "module": module,
            "kind": kind,
            "message": str(error)[:500],
            "type": type(error).__name__ if isinstance(error, BaseException) else "string",
            "at": utc_now(),
        }
        self.errors.append(entry)
        return entry

    def record_timeout(self, module: str, reason: str) -> dict:
        entry = {"module": module, "reason": reason, "at": utc_now()}
        self.timeouts.append(entry)
        self.record_error(module, reason, kind="timeout")
        return entry

    def record_skip(self, module: str, reason: str) -> dict:
        entry = {"module": module, "reason": reason, "at": utc_now()}
        self.skipped.append(entry)
        return entry

    def record_tool_run(self, row: dict) -> dict:
        """Record tool execution metadata for the final results object."""
        self.tool_runs.append(row)
        return row

    def record_check_execution(self, *, check: Any, status: str,
                               reason: str = "", evidence_ref: str = "") -> dict:
        """Record one checklist execution row for consolidated coverage."""
        row = {
            "check_id": getattr(check, "id", ""),
            "checklist_id": getattr(check, "checklist_id", None),
            "name": getattr(check, "title", ""),
            "module": getattr(check, "module", ""),
            "status": str(status),
            "reason": str(reason or ""),
            "evidence_ref": str(evidence_ref or ""),
            "at": utc_now(),
        }
        self.check_executions.append(row)
        return row

    def recon_export(self) -> Dict[str, Any]:
        """Complete reconnaissance export (keeps legacy top-level keys)."""
        tool_outputs = {
            key: value for key, value in self.recon.items()
            if isinstance(value, (str, list, dict))
        }
        dns = {
            key: value for key, value in self.recon.items()
            if key in ("subdomains", "dns", "dns_records", "reverse_dns")
        }
        browser = {
            key: value for key, value in self.recon.items()
            if key in (
                "browser", "browser_endpoints", "browser_endpoint_summary",
                "browser_versions", "browser_third_party", "katana",
            )
        }
        api = {
            key: value for key, value in self.recon.items()
            if key in (
                "api", "api_endpoints", "api_specs", "api_spec_summaries",
                "api_auth_matrix", "api_graphql", "api_business_flow",
            )
        }
        infrastructure = {
            key: value for key, value in self.recon.items()
            if key in (
                "infrastructure", "infrastructure_scan", "infrastructure_tls",
                "infrastructure_cloud", "infrastructure_containers",
            )
        }
        return {
            "urls": list(self.urls),
            "forms": list(self.forms),
            "endpoints": list(self.endpoints),
            "js_urls": list(self.js_urls),
            "tech_stack": list(self.tech_stack),
            "dns": dns,
            "browser": browser,
            "api": api,
            "infrastructure": infrastructure,
            "tool_outputs": tool_outputs,
            "details": dict(self.recon),
        }

    def execution_export(self) -> Dict[str, Any]:
        """Errors, timeouts, skipped modules and external-tool executions."""
        return {
            "errors": list(self.errors),
            "timeouts": list(self.timeouts),
            "skipped": list(self.skipped),
            "tool_runs": list(self.tool_runs),
            "check_executions": list(self.check_executions),
        }

    def add(self, finding: dict) -> None:
        """Append a finding and attribute it to a checklist item."""
        finding.setdefault("tool", "scanner")
        self.findings.append(finding)

    def add_info(self, checklist_id: int, name: str, description: str, **extra: Any) -> None:
        finding = {
            "type": "recon_info",
            "name": name,
            "severity": "info",
            "description": description,
            "checklist_id": checklist_id,
        }
        finding.update(extra)
        self.add(finding)

    def source_dir(self) -> Optional[Path]:
        value = self.config.source_dir or (self.engagement.source_dir if self.engagement else "")
        return Path(value) if value and Path(value).is_dir() else None

    def summary(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "urls": len(self.urls),
            "forms": len(self.forms),
            "endpoints": len(self.endpoints),
            "js_files": len(self.js_urls),
            "tech_stack": self.tech_stack,
            "engagement": self.engagement.summary() if self.engagement else None,
            "tools": [
                row["name"] for row in self.tools.describe() if row["available"]
            ],
        }
