"""
Capability registry for external security tools.

A missing tool is always reported as SKIPPED with an install hint — never as a
pass. All runs are bounded by a timeout and use a private process group so a
hung child cannot outlive the scan.
"""

import os
import shutil
import signal
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class ToolSpec:
    name: str
    binary: str
    install_hint: str
    capabilities: tuple = ()
    safety: str = "S"
    version_flag: str = "-version"
    timeout: int = 300

    def path(self) -> Optional[str]:
        return shutil.which(self.binary)

    @property
    def available(self) -> bool:
        return self.path() is not None

    def version(self) -> str:
        binary = self.path()
        if not binary:
            return "not installed"
        try:
            result = subprocess.run(
                [binary, self.version_flag], capture_output=True, text=True, timeout=3,
                start_new_session=True,
            )
            return " ".join((result.stdout + result.stderr).split())[:120] or "unknown"
        except subprocess.TimeoutExpired:
            return "version check timed out"
        except Exception as exc:
            return f"unavailable ({type(exc).__name__})"


@dataclass
class ToolResult:
    tool: str
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: Optional[int] = None
    error: str = ""

    @property
    def output(self) -> str:
        return self.stdout + self.stderr


SPECS: Dict[str, ToolSpec] = {
    spec.name: spec for spec in [
        ToolSpec("nuclei", "nuclei", "apt install nuclei / see README", ("templates", "web"), "A", "-version", 300),
        ToolSpec("subfinder", "subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", ("recon",), "P", "-version", 180),
        ToolSpec("amass", "amass", "apt install amass", ("recon",), "P", "-version", 180),
        ToolSpec("dnsx", "dnsx", "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest", ("recon",), "P", "-version", 120),
        ToolSpec("nmap", "nmap", "apt install nmap", ("recon", "tls"), "A", "--version", 180),
        ToolSpec("whatweb", "whatweb", "apt install whatweb", ("recon",), "P", "--version", 120),
        ToolSpec("wafw00f", "wafw00f", "pip install wafw00f", ("recon",), "P", "--version", 120),
        ToolSpec("ffuf", "ffuf", "apt install ffuf", ("content", "fuzz"), "A", "-V", 180),
        ToolSpec("arjun", "arjun", "pip install arjun", ("fuzz",), "A", "--version", 120),
        ToolSpec("sqlmap", "sqlmap", "apt install sqlmap", ("sqli",), "I", "--version", 120),
        ToolSpec("dalfox", "dalfox", "go install github.com/hahwul/dalfox/v2@latest", ("xss",), "A", "version", 120),
        ToolSpec("commix", "commix", "apt install commix", ("cmdi",), "I", "--version", 120),
        ToolSpec("tplmap", "tplmap", "git clone https://github.com/epinna/tplmap", ("ssti",), "I", "--version", 120),
        ToolSpec("testssl", "testssl.sh", "git clone https://github.com/drwetter/testssl.sh", ("tls",), "P", "--version", 300),
        ToolSpec("sslscan", "sslscan", "apt install sslscan", ("tls",), "P", "--version", 120),
        ToolSpec("gitleaks", "gitleaks", "go install github.com/gitleaks/gitleaks/v8@latest", ("secrets",), "P", "version", 180),
        ToolSpec("trufflehog", "trufflehog", "go install github.com/trufflesecurity/trufflehog/v3@latest", ("secrets",), "P", "--version", 180),
        ToolSpec("linkfinder", "linkfinder", "pip install linkfinder", ("js",), "P", "--help", 120),
        ToolSpec("trivy", "trivy", "apt install trivy", ("deps",), "P", "--version", 300),
        ToolSpec("pip-audit", "pip-audit", "pip install pip-audit", ("deps",), "P", "--version", 180),
        ToolSpec("npm-audit", "npm", "apt install npm", ("deps",), "P", "--version", 120),
        ToolSpec("retire", "retire", "npm install -g retire", ("deps",), "P", "--version", 120),
        ToolSpec("hydra", "hydra", "apt install hydra", ("auth",), "I", "-h", 120),
    ]
}


class ToolRegistry:
    """Detects and runs external tools with consistent timeouts and reporting."""

    def __init__(self, specs: Optional[Dict[str, ToolSpec]] = None):
        self.specs = dict(specs or SPECS)

    def __contains__(self, name: str) -> bool:
        return name in self.specs

    def get(self, name: str) -> Optional[ToolSpec]:
        return self.specs.get(name)

    def available(self, name: str) -> bool:
        spec = self.get(name)
        return bool(spec and spec.available)

    def missing_hint(self, name: str) -> str:
        spec = self.get(name)
        return spec.install_hint if spec else f"install {name}"

    def require(self, name: str) -> ToolSpec:
        spec = self.get(name)
        if spec is None:
            raise ValueError(f"Unknown tool: {name}")
        return spec

    def describe(self, *, versions: bool = False) -> List[dict]:
        rows = []
        for name, spec in sorted(self.specs.items()):
            rows.append({
                "name": name,
                "binary": spec.binary,
                "available": spec.available,
                "version": spec.version() if (versions and spec.available) else "",
                "install_hint": spec.install_hint,
                "capabilities": list(spec.capabilities),
                "safety": spec.safety,
            })
        return rows

    def run(self, name: str, args: List[str], *, timeout: Optional[int] = None,
            input_text: Optional[str] = None) -> ToolResult:
        spec = self.require(name)
        binary = spec.path()
        if not binary:
            return ToolResult(name, False, error=f"{name} not installed: {spec.install_hint}")
        cmd = [binary] + [str(arg) for arg in args]
        limit = timeout or spec.timeout
        process = None
        try:
            process = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if input_text is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            stdout, stderr = process.communicate(input=input_text, timeout=limit)
            return ToolResult(
                name, process.returncode in (0, 1),
                stdout=stdout or "", stderr=stderr or "",
                returncode=process.returncode,
            )
        except subprocess.TimeoutExpired:
            # Kill only the child's process group, never our own.
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, AttributeError):
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                try:
                    process.communicate(timeout=2)
                except Exception:
                    pass
            return ToolResult(name, False, error=f"{name} timed out after {limit}s")
        except OSError as exc:
            return ToolResult(name, False, error=f"{name} failed to start: {exc}")
