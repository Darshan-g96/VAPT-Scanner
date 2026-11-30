"""External dependency inventory for the consolidated scan report.

Detection is local and passive: ``shutil.which`` for binaries and
``importlib.util.find_spec`` for Python packages. Nothing is installed,
downloaded or executed by this module. Missing dependencies are reported with
installation hints and their affected modules; they never terminate a scan and
never turn a module into COVERED.
"""

from __future__ import annotations

import importlib.util
import shutil
from typing import Any, Dict, List, Optional

from scanner.config import ScanConfig
from scanner.engagement import Engagement

# Name, binary or import name, kind, applicable modules, install hint.
_DEPENDENCIES: tuple[tuple[str, Any, str, tuple[str, ...], str], ...] = (
    ("nmap", "nmap", "binary", ("network", "infrastructure"), "apt install nmap"),
    ("dnsrecon", "dnsrecon", "binary", ("dns",), "pip install dnsrecon"),
    ("subfinder", "subfinder", "binary", ("dns", "recon"), "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ("amass", "amass", "binary", ("dns", "recon"), "apt install amass"),
    ("testssl.sh", ("testssl.sh", "testssl"), "binary", ("transport", "tls"), "git clone https://github.com/drwetter/testssl.sh"),
    ("nuclei", "nuclei", "binary", ("web", "infrastructure"), "apt install nuclei / see README"),
    ("katana", "katana", "binary", ("browser",), "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    ("playwright", "playwright", "python", ("browser",), 'pip install "vapt-scanner[browser]" && playwright install chromium'),
    ("chromium", "chromium", "binary", ("browser",), "playwright install chromium (or install Chrome/Chromium)"),
    ("schemathesis", "schemathesis", "python", ("api",), 'pip install "vapt-scanner[api]"'),
    ("zap", "zap-api-scan.py", "binary", ("api",), "install OWASP ZAP and use zap-api-scan.py"),
    ("trivy", "trivy", "binary", ("infrastructure",), "apt install trivy"),
    ("gitleaks", "gitleaks", "binary", ("infrastructure", "recon"), "go install github.com/gitleaks/gitleaks/v8@latest"),
)

_AUTHORIZATION_KEYS: Dict[str, str] = {
    "nmap": "network_scan_authorization",
    "dnsrecon": "dns_scan_authorization",
    "subfinder": "dns_scan_authorization",
    "amass": "dns_scan_authorization",
    "katana": "browser_scan_authorization",
    "playwright": "browser_scan_authorization",
    "chromium": "browser_scan_authorization",
    "schemathesis": "api_scan_authorization",
    "zap": "api_scan_authorization",
    "trivy": "infrastructure_scan_authorization",
    "gitleaks": "infrastructure_scan_authorization",
}


def _version(name: str, kind: str, path: str) -> str:
    """Best-effort version string without executing project-supplied files."""
    if kind == "python":
        try:
            module = importlib.import_module(name)
        except Exception:
            return "not installed"
        return str(getattr(module, "__version__", "") or "installed")[:120]
    return "installed" if path else "not installed"


def inventory(config: ScanConfig, engagement: Optional[Engagement] = None) -> Dict[str, Any]:
    """Return a deterministic dependency report for all relevant tools."""
    rows: List[Dict[str, Any]] = []
    for name, target, kind, modules, hint in _DEPENDENCIES:
        targets = target if isinstance(target, tuple) else (target,)
        path = ""
        for candidate in targets:
            path = shutil.which(candidate) if kind == "binary" else (
                candidate if importlib.util.find_spec(candidate) is not None else ""
            )
            if path:
                break
        available = bool(path)
        version = _version(name, kind, path) if available else "not installed"
        auth_key = _AUTHORIZATION_KEYS.get(name)
        authorized = bool(engagement and auth_key and engagement.raw.get(auth_key))
        rows.append({
            "name": name,
            "kind": kind,
            "installed": available,
            "version": version,
            "applicable_modules": list(modules),
            "install_hint": hint,
            "authorization_required": bool(auth_key),
            "authorization_key": auth_key or "",
            "execution_authorized": authorized,
            "status": (
                "AVAILABLE" if available and authorized else
                "AVAILABLE_UNAUTHORIZED" if available and auth_key else
                "AVAILABLE" if available else "MISSING"
            ),
        })
    installed = sum(1 for row in rows if row["installed"])
    return {
        "total": len(rows),
        "installed": installed,
        "missing": len(rows) - installed,
        "rows": rows,
        "note": (
            "Detection only. Missing tools are reported as SKIPPED with install "
            "hints; tool presence never implies a COVERED check or authorization."
        ),
    }
