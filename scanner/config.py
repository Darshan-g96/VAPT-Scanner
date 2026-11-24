"""Configuration models, scan profiles, and scope authorization handling."""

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
                description="Run all 93 checklist checks with coverage reporting",
                run_nuclei=True,
                nuclei_templates=["cves", "vulnerabilities", "misconfiguration", "exposures", "tokens"],
                nuclei_severity=["critical", "high", "medium", "low"],
                check_headers=True,
                check_idor=True,
                check_jwt=True,
                check_forms=True,
                run_checklist=True,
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
