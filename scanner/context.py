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
        """Enforce authorization on every outbound request."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if self.config.scope and not self.config.scope.allows(url):
            return False
        return True

    def http_client(self, *, extra_headers: Optional[Dict[str, str]] = None,
                    timeout: float = 10.0, follow_redirects: bool = True) -> httpx.AsyncClient:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
        }
        headers.update(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        return httpx.AsyncClient(
            headers=headers, timeout=timeout, follow_redirects=follow_redirects,
            verify=self.config.verify_ssl,
        )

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
