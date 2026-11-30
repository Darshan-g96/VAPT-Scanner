"""Configuration models, scan profiles, and scope authorization handling."""

import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import yaml


@dataclass
class ScanProfile:
    """Defines what checks to run for a scan profile."""
    name: str
    description: str
    run_nuclei: bool = True
    nuclei_templates: List[str] = field(default_factory=lambda: ["cves", "vulnerabilities", "misconfiguration"])
    nuclei_severity: List[str] = field(default_factory=lambda: ["critical", "high", "medium"])
    check_headers: bool = True
    check_idor: bool = True
    check_jwt: bool = False
    check_forms: bool = False
    run_checklist: bool = False
    checklist_modules: List[str] = field(default_factory=list)

    @classmethod
    def get(cls, name: str) -> "ScanProfile":
        profiles = {
            "quick": cls(
                name="quick",
                description="Fast scan: headers + critical/high Nuclei templates only",
                run_nuclei=True,
                nuclei_templates=["vulnerabilities"],
                nuclei_severity=["critical", "high"],
                check_headers=True,
                check_idor=False,
                check_jwt=False
            ),
            "full": cls(
                name="full",
                description="Comprehensive scan: all Nuclei templates + all custom checks + checklist coverage",
                run_nuclei=True,
                nuclei_templates=["cves", "vulnerabilities", "misconfiguration", "exposures", "tokens"],
                nuclei_severity=["critical", "high", "medium", "low"],
                check_headers=True,
                check_idor=True,
                check_jwt=True,
                check_forms=True,
                run_checklist=True,
            ),
            "api": cls(
                name="api",
                description="API-focused: no crawling, headers + IDOR + JWT + API Nuclei templates",
                run_nuclei=True,
                nuclei_templates=["vulnerabilities", "misconfiguration", "tokens"],
                nuclei_severity=["critical", "high", "medium"],
                check_headers=True,
                check_idor=True,
                check_jwt=True
            ),
            "headers": cls(
                name="headers",
                description="Security headers and configuration only",
                run_nuclei=False,
                nuclei_templates=[],
                nuclei_severity=[],
                check_headers=True,
                check_idor=False,
                check_jwt=False
            ),
            "recon": cls(
                name="recon",
                description="Passive reconnaissance and fingerprinting only",
                run_nuclei=False,
                check_headers=False,
                check_idor=False,
                check_jwt=False,
                check_forms=False,
                run_checklist=True,
                checklist_modules=["recon"],
            ),
            "safe": cls(
                name="safe",
                description="All non-intrusive checklist checks (no brute-force, uploads, logic mutation)",
                run_nuclei=True,
                nuclei_templates=["vulnerabilities", "misconfiguration", "exposures"],
                nuclei_severity=["critical", "high", "medium"],
                check_headers=True,
                check_idor=False,
                check_jwt=True,
                check_forms=True,
                run_checklist=True,
            ),
            "auth": cls(
                name="auth",
                description="Authentication and authorization checks (needs --engagement)",
                run_nuclei=False,
                check_headers=True,
                check_idor=True,
                check_jwt=True,
                run_checklist=True,
                checklist_modules=["auth_session", "authorization"],
            ),
            "intrusive": cls(
                name="intrusive",
                description="All checks including intrusive ones (requires --intrusive)",
                run_nuclei=True,
                check_headers=True,
                check_idor=True,
                check_jwt=True,
                check_forms=True,
                run_checklist=True,
            ),
            "checklist": cls(
                name="checklist",
                description="Run all checklist checks with coverage reporting",
                run_nuclei=True,
                nuclei_templates=["cves", "vulnerabilities", "misconfiguration", "exposures", "tokens"],
                nuclei_severity=["critical", "high", "medium", "low"],
                check_headers=True,
                check_idor=True,
                check_jwt=True,
                check_forms=True,
                run_checklist=True,
            ),
            "network": cls(
                name="network",
                description="Authorized Nmap/NSE network discovery (requires engagement authorization)",
                run_nuclei=False,
                check_headers=False,
                check_idor=False,
                check_jwt=False,
                check_forms=False,
                run_checklist=True,
                checklist_modules=["network"],
            ),
            "dns": cls(
                name="dns",
                description="DNS enumeration, subdomain discovery and email security (v1.2.1)",
                run_nuclei=False,
                check_headers=False,
                check_idor=False,
                check_jwt=False,
                check_forms=False,
                run_checklist=True,
                checklist_modules=["dns"],
            ),
            "browser": cls(
                name="browser",
                description="Browser-assisted crawling, JS endpoint discovery and runtime checks (v1.3.0)",
                run_nuclei=False,
                check_headers=False,
                check_idor=False,
                check_jwt=False,
                check_forms=False,
                run_checklist=True,
                checklist_modules=["browser"],
            ),
            "api_advanced": cls(
                name="api_advanced",
                description="Advanced API security (v1.4.0): discovery, roles, BOLA/BFLA, GraphQL and contracts",
                run_nuclei=False,
                check_headers=False,
                check_idor=False,
                check_jwt=False,
                check_forms=False,
                run_checklist=True,
                checklist_modules=["api"],
            ),
            "infrastructure": cls(
                name="infrastructure",
                description="Infrastructure and cloud review (v1.5.0): authorized services, TLS, declared cloud posture and containers",
                run_nuclei=False,
                check_headers=False,
                check_idor=False,
                check_jwt=False,
                check_forms=False,
                run_checklist=True,
                checklist_modules=["infrastructure"],
            ),
            # Internal profile used by -A/--all. It is intentionally not a CLI
            # choice: existing profiles keep their exact behaviour.
            "all": cls(
                name="all",
                description="Master scan (v1.6.0): every implemented module; active modules still require engagement authorization",
                run_nuclei=True,
                nuclei_templates=["cves", "vulnerabilities", "misconfiguration", "exposures", "tokens"],
                nuclei_severity=["critical", "high", "medium", "low"],
                check_headers=True,
                check_idor=True,
                check_jwt=True,
                check_forms=True,
                run_checklist=True,
                checklist_modules=[],
            ),
        }
        if name not in profiles:
            raise ValueError(f"Unknown profile: {name}. Choose from: {list(profiles.keys())}")
        return profiles[name]


@dataclass
class ScopeRules:
    """Parsed authorization scope. Enforced before any request is sent."""
    target: str
    in_scope: List[str]
    out_of_scope: List[str]
    max_requests_per_second: Optional[int] = None
    signature_present: bool = False
    source: str = ""
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @staticmethod
    def _matches(url: str, pattern: str) -> bool:
        pattern = pattern.strip()
        if not pattern:
            return False
        if fnmatch(url, pattern) or fnmatch(url + "/", pattern) or fnmatch(url.rstrip("/"), pattern.rstrip("/")):
            return True

        # Also allow host-only patterns such as "example.com" or "*.example.com".
        parsed_url = urlparse(url)
        parsed_pattern = urlparse(pattern if "://" in pattern else "https://" + pattern)
        if parsed_pattern.netloc and not parsed_pattern.path.strip("/"):
            return fnmatch(parsed_url.netloc, parsed_pattern.netloc)
        return False

    def allows(self, url: str) -> bool:
        """Return True when *url* is inside the authorized scope."""
        if self.in_scope and not any(self._matches(url, pattern) for pattern in self.in_scope):
            return False
        if any(self._matches(url, pattern) for pattern in self.out_of_scope):
            return False
        return True

    def summary(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "max_requests_per_second": self.max_requests_per_second,
            "signature_present": self.signature_present,
        }


def load_scope(path: Path, target: str, rate_limit: int) -> ScopeRules:
    """Load and validate a YAML scope authorization file."""
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not read scope file {path}: {exc}") from exc

    scope = document.get("scope") if isinstance(document, dict) else None
    if not isinstance(scope, dict):
        raise ValueError(f"Scope file {path} must contain a top-level 'scope' mapping")

    in_scope = [str(p) for p in (scope.get("in_scope") or [])]
    out_of_scope = [str(p) for p in (scope.get("out_of_scope") or [])]
    constraints = scope.get("constraints") or {}
    max_rps = None
    if isinstance(constraints, dict) and constraints.get("max_requests_per_second") is not None:
        max_rps = int(constraints["max_requests_per_second"])
        if rate_limit > max_rps:
            raise ValueError(
                f"Rate limit {rate_limit} req/s exceeds scope maximum of {max_rps} req/s"
            )

    signature = str(scope.get("signature") or "")
    signature_present = (
        "BEGIN PGP" in signature
        and "Replace with actual" not in signature
        and signature.strip().endswith("-----END PGP SIGNATURE-----")
    )

    rules = ScopeRules(
        target=str(scope.get("target") or target),
        in_scope=in_scope,
        out_of_scope=out_of_scope,
        max_requests_per_second=max_rps,
        signature_present=signature_present,
        source=str(path),
        raw=scope,
    )
    if not rules.allows(target):
        raise ValueError(f"Target {target} is not authorized by scope file {path}")
    return rules


@dataclass
class NetworkScanConfig:
    """Controlled network scanning settings (v1.2.0)."""

    enabled: bool = False
    targets: List[str] = field(default_factory=list)
    ports: str = "1-1000"
    timeout: int = 300
    rate_limit: int = 10
    max_parallel: int = 4

    def __post_init__(self):
        if self.timeout < 1:
            raise ValueError("network timeout must be at least 1 second")
        if self.rate_limit < 1:
            raise ValueError("network rate limit must be at least 1")
        if not 1 <= self.max_parallel <= 16:
            raise ValueError("network max_parallel must be between 1 and 16")


@dataclass
class DnsConfig:
    """DNS and domain security assessment settings (v1.2.1)."""

    enabled: bool = False
    domains: List[str] = field(default_factory=list)
    timeout: int = 120
    max_results: int = 200
    axfr: bool = False
    dkim_selectors: List[str] = field(default_factory=list)

    def __post_init__(self):
        if self.timeout < 1:
            raise ValueError("DNS timeout must be at least 1 second")
        if self.max_results < 1:
            raise ValueError("DNS max_results must be at least 1")
        if not 1 <= self.max_results <= 10000:
            raise ValueError("DNS max_results must be between 1 and 10000")


@dataclass
class BrowserConfig:
    """Optional Playwright/Chromium browser automation settings (v1.3.0)."""

    enabled: bool = False
    executable: Optional[str] = None
    headless: bool = True
    timeout: int = 30
    wait_until: str = "domcontentloaded"
    max_urls: int = 50
    max_depth: int = 2
    js_wait_ms: int = 500
    js_execution: bool = False
    authenticated: bool = False
    katana: bool = False
    katana_headless: bool = False
    katana_timeout: int = 180

    def __post_init__(self):
        if self.timeout < 1:
            raise ValueError("browser timeout must be at least 1 second")
        if self.max_urls < 1:
            raise ValueError("browser max_urls must be at least 1")
        if not 1 <= self.max_urls <= 1000:
            raise ValueError("browser max_urls must be between 1 and 1000")
        if self.max_depth < 0:
            raise ValueError("browser max_depth cannot be negative")
        if self.js_wait_ms < 0:
            raise ValueError("browser js_wait_ms cannot be negative")
        if self.katana_timeout < 1:
            raise ValueError("katana timeout must be at least 1 second")
        if self.wait_until not in ("load", "domcontentloaded", "networkidle"):
            raise ValueError("browser wait_until must be load, domcontentloaded or networkidle")


@dataclass
class ApiSecurityConfig:
    """Optional advanced API security settings (v1.4.0)."""

    enabled: bool = False
    spec_paths: List[str] = field(default_factory=list)
    api_prefixes: List[str] = field(default_factory=list)
    graphql_endpoints: List[str] = field(default_factory=list)
    disposable_resource: str = ""
    resource_marker: str = ""
    restricted_property: str = ""
    max_operations: int = 25
    timeout: int = 10
    tool_timeout: int = 120
    rate_limit_samples: int = 5
    schemathesis: bool = False
    zap: bool = False

    def __post_init__(self):
        if not 1 <= self.max_operations <= 200:
            raise ValueError("api max_operations must be between 1 and 200")
        if self.timeout < 1:
            raise ValueError("api timeout must be at least 1 second")
        if self.tool_timeout < 1:
            raise ValueError("api tool_timeout must be at least 1 second")
        if not 1 <= self.rate_limit_samples <= 20:
            raise ValueError("api rate_limit_samples must be between 1 and 20")

    def summary(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "spec_paths": [str(path) for path in self.spec_paths],
            "api_prefixes": list(self.api_prefixes),
            "graphql_endpoints": list(self.graphql_endpoints),
            "disposable_resource": bool(self.disposable_resource),
            "resource_marker_configured": bool(self.resource_marker),
            "restricted_property_configured": bool(self.restricted_property),
            "max_operations": self.max_operations,
            "schemathesis": self.schemathesis,
            "zap": self.zap,
        }


@dataclass
class InfrastructureConfig:
    """Optional infrastructure/cloud assessment settings (v1.5.0).

    No cloud provider API is called. Provider posture is reviewed only from
    explicitly supplied, authorized configuration snapshots. Network discovery
    reuses the shared Nmap runner exactly once per scan.
    """

    enabled: bool = False
    targets: List[str] = field(default_factory=list)
    ports: str = "1-1000"
    timeout: int = 300
    rate_limit: int = 10
    cloud_config: str = ""
    tls_evidence_paths: List[str] = field(default_factory=list)
    container_manifests: List[str] = field(default_factory=list)
    nuclei: bool = False
    nuclei_tags: List[str] = field(
        default_factory=lambda: ["exposure", "misconfiguration"]
    )
    tool_timeout: int = 180
    max_assets: int = 100

    def __post_init__(self):
        if not re.fullmatch(r"[0-9,\-\s]+", self.ports or ""):
            raise ValueError("infrastructure ports must be a plain Nmap port specification")
        if self.timeout < 1:
            raise ValueError("infrastructure timeout must be at least 1 second")
        if self.rate_limit < 1:
            raise ValueError("infrastructure rate limit must be at least 1")
        if self.tool_timeout < 1:
            raise ValueError("infrastructure tool_timeout must be at least 1 second")
        if not 1 <= self.max_assets <= 500:
            raise ValueError("infrastructure max_assets must be between 1 and 500")
        # Brute-force, fuzz, dos and exploit template tags are intentionally
        # excluded: infrastructure Nuclei runs stay read-only and bounded.
        allowed_tags = {"exposure", "misconfiguration"}
        cleaned = [str(tag).strip() for tag in self.nuclei_tags if str(tag).strip()]
        if any(tag not in allowed_tags for tag in cleaned):
            raise ValueError("only curated Nuclei infrastructure tags are permitted")
        self.nuclei_tags = cleaned or ["exposure", "misconfiguration"]

    def summary(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "targets": [str(target) for target in self.targets],
            "ports": self.ports,
            "cloud_config_configured": bool(self.cloud_config),
            "tls_evidence_count": len(self.tls_evidence_paths),
            "container_manifest_count": len(self.container_manifests),
            "nuclei": self.nuclei,
            "nuclei_tags": list(self.nuclei_tags),
            "max_assets": self.max_assets,
        }


@dataclass
class ScanConfig:
    """Runtime scan configuration."""
    target: str
    profile: ScanProfile
    rate_limit: int = 10
    max_depth: int = 3
    max_urls: int = 200
    auth_header: Optional[str] = None
    cookie: Optional[str] = None
    verify_ssl: bool = True
    scope_file: Optional[str] = None
    fuzz_post: bool = False
    nuclei_timeout: int = 300
    check_timeout: int = 30
    intrusive: bool = False
    allow_execution: bool = False
    engagement_file: Optional[str] = None
    headless: bool = False
    source_dir: Optional[str] = None
    evidence_dir: str = "evidence"
    min_confidence: int = 0
    network: NetworkScanConfig = field(default_factory=NetworkScanConfig)
    dns: DnsConfig = field(default_factory=DnsConfig)
    browser: BrowserConfig = field(default_factory=BrowserConfig)
    api: ApiSecurityConfig = field(default_factory=ApiSecurityConfig)
    infrastructure: InfrastructureConfig = field(default_factory=InfrastructureConfig)
    all_mode: bool = False
    scope: Optional[ScopeRules] = field(default=None, init=False)

    def __post_init__(self):
        self.target = self.target.strip()
        if not self.target.startswith(("http://", "https://")):
            self.target = "https://" + self.target
        parsed = urlparse(self.target)
        if not parsed.netloc:
            raise ValueError(f"Invalid target URL: {self.target}")
        self.target = self.target.rstrip("/")

        if self.rate_limit < 1:
            raise ValueError("rate_limit must be at least 1 request per second")
        if self.max_depth < 0:
            raise ValueError("max_depth cannot be negative")
        if self.max_urls < 1:
            raise ValueError("max_urls must be at least 1")
        if self.nuclei_timeout < 1:
            raise ValueError("nuclei_timeout must be at least 1 second")
        if self.check_timeout < 1:
            raise ValueError("check_timeout must be at least 1 second")
        if not 0 <= self.min_confidence <= 100:
            raise ValueError("min_confidence must be between 0 and 100")

        if self.scope_file:
            path = Path(self.scope_file)
            if not path.exists():
                raise FileNotFoundError(f"Scope file not found: {self.scope_file}")
            self.scope = load_scope(path, self.target, self.rate_limit)

    def http_headers(self) -> Dict[str, str]:
        """Build authentication headers shared by every HTTP client."""
        headers: Dict[str, str] = {}
        if self.auth_header:
            value = self.auth_header.strip()
            if value.lower().startswith("authorization:"):
                value = value.split(":", 1)[1].strip()
            if value:
                headers["Authorization"] = value
        if self.cookie:
            value = self.cookie.strip()
            if value.lower().startswith("cookie:"):
                value = value.split(":", 1)[1].strip()
            if value:
                headers["Cookie"] = value
        return headers
