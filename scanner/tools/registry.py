"""
Capability registry for external security tools.

A missing tool is always reported as SKIPPED with an install hint — never as a
pass. All runs are bounded by a timeout and use a private process group so a
hung child cannot outlive the scan. Every execution records stdout, stderr,
redacted arguments, timings, exit status and a real evidence artifact.
"""

import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from scanner.evidence.redaction import redact_command
from scanner.evidence.store import utc_now


@dataclass
class ToolSpec:
    name: str
    binary: str
    install_hint: str
    capabilities: tuple = ()
    safety: str = "S"
    version_flag: str = "-version"
    timeout: int = 300
    aliases: tuple = ()

    def candidates(self) -> tuple:
        """Executable names accepted for this tool, in detection order."""
        return (self.binary, *self.aliases)

    def path(self) -> Optional[str]:
        for candidate in self.candidates():
            found = shutil.which(candidate)
            if found:
                return found
        return None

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
    command: List[str] = field(default_factory=list)
    redacted_command: str = ""
    version: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_ms: int = 0
    timed_out: bool = False
    artifact: Optional[Dict[str, str]] = None

    @property
    def output(self) -> str:
        return self.stdout + self.stderr

    @property
    def artifact_path(self) -> str:
        return self.artifact["relative_path"] if self.artifact else ""


SPECS: Dict[str, ToolSpec] = {
    spec.name: spec for spec in [
        ToolSpec("nuclei", "nuclei", "apt install nuclei / see README", ("templates", "web"), "A", "-version", 300),
        ToolSpec("subfinder", "subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", ("recon",), "P", "-version", 180),
        ToolSpec("amass", "amass", "apt install amass", ("recon",), "P", "-version", 180),
        ToolSpec("dnsx", "dnsx", "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest", ("recon",), "P", "-version", 120),
        ToolSpec("katana", "katana", "go install github.com/projectdiscovery/katana/cmd/katana@latest", ("crawl", "browser"), "A", "-version", 180),
        ToolSpec("dnsrecon", "dnsrecon", "pip install dnsrecon", ("dns", "recon"), "P", "--version", 120),
        # DNSenum is deliberately NOT registered: every version of dnsenum 1.3.x
        # performs AXFR during ordinary enumeration and offers no flag to disable
        # it. AXFR is only performed by check 103 via `dig` under explicit
        # --dns-axfr authorization. Registering dnsenum would allow an accidental
        # zone transfer through the generic tool runner.
        ToolSpec("dig", "dig", "apt install dnsutils", ("dns",), "P", "--version", 30),
        ToolSpec("nmap", "nmap", "apt install nmap", ("recon", "network"), "A", "--version", 180),
        ToolSpec("whatweb", "whatweb", "apt install whatweb", ("recon",), "P", "--version", 120),
        ToolSpec("wafw00f", "wafw00f", "pip install wafw00f", ("recon",), "P", "--version", 120),
        ToolSpec("ffuf", "ffuf", "apt install ffuf", ("content", "fuzz"), "A", "-V", 180),
        ToolSpec("arjun", "arjun", "pip install arjun", ("fuzz",), "A", "--version", 120),
        ToolSpec("sqlmap", "sqlmap", "apt install sqlmap", ("sqli",), "I", "--version", 120),
        ToolSpec("dalfox", "dalfox", "go install github.com/hahwul/dalfox/v2@latest", ("xss",), "A", "version", 120),
        ToolSpec("commix", "commix", "apt install commix", ("cmdi",), "I", "--version", 120),
        ToolSpec("tplmap", "tplmap", "git clone https://github.com/epinna/tplmap", ("ssti", "execution"), "D", "--version", 120),
        ToolSpec("testssl", "testssl.sh", "git clone https://github.com/drwetter/testssl.sh", ("tls",), "P", "--version", 300, ("testssl",)),
        ToolSpec("sslscan", "sslscan", "apt install sslscan", ("tls",), "P", "--version", 120),
        ToolSpec("gitleaks", "gitleaks", "go install github.com/gitleaks/gitleaks/v8@latest", ("secrets",), "P", "version", 180),
        ToolSpec("trufflehog", "trufflehog", "go install github.com/trufflesecurity/trufflehog/v3@latest", ("secrets",), "P", "--version", 180),
        ToolSpec("linkfinder", "linkfinder", "pip install linkfinder", ("js",), "P", "--help", 120),
        ToolSpec("trivy", "trivy", "apt install trivy", ("deps",), "P", "--version", 300),
        ToolSpec("pip-audit", "pip-audit", "pip install pip-audit", ("deps",), "P", "--version", 180),
        ToolSpec("npm-audit", "npm", "apt install npm", ("deps",), "P", "--version", 120),
        ToolSpec("retire", "retire", "npm install -g retire", ("deps",), "P", "--version", 120),
        ToolSpec("hydra", "hydra", "apt install hydra", ("auth",), "I", "-h", 120),
        ToolSpec("schemathesis", "schemathesis", "pip install schemathesis", ("api", "contract"), "A", "--version", 180),
        ToolSpec("zap", "zap-api-scan.py", "install OWASP ZAP and use zap-api-scan.py", ("api",), "A", "-version", 300),
    ]
}


class ToolRegistry:
    """Detects and runs external tools with consistent evidence and reporting."""

    def __init__(self, specs: Optional[Dict[str, ToolSpec]] = None,
                 context: Any = None):
        self.specs = dict(specs or SPECS)
        self.context = context
        self._versions: Dict[str, str] = {}

    def bind_context(self, context: Any) -> None:
        """Bind the scan context so tool runs can persist evidence centrally."""
        self.context = context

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

    def version(self, name: str) -> str:
        spec = self.require(name)
        if name not in self._versions:
            self._versions[name] = spec.version()
        return self._versions[name]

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
                "aliases": list(spec.aliases),
                "available": spec.available,
                "version": self.version(name) if (versions and spec.available) else "",
                "install_hint": spec.install_hint,
                "capabilities": list(spec.capabilities),
                "safety": spec.safety,
            })
        return rows

    def _persist(self, result: ToolResult, context: Any, started: str,
                 finished: str, duration_ms: int) -> None:
        ctx = context if context is not None else self.context
        if ctx is None:
            return
        store = getattr(ctx, "evidence", None)
        if store is not None and hasattr(store, "write_tool_run"):
            ref = store.write_tool_run(
                result.tool,
                command=result.command,
                started_at=started,
                finished_at=finished,
                duration_ms=duration_ms,
                returncode=result.returncode,
                timed_out=result.timed_out,
                version=result.version,
                stdout=result.stdout,
                stderr=result.stderr,
                error=result.error,
            )
            if ref:
                result.artifact = ref
                artifacts = getattr(ctx, "tool_artifacts", None)
                if artifacts is not None and ref.get("relative_path") not in artifacts:
                    artifacts.append(ref["relative_path"])
        row = {
            "tool": result.tool,
            "version": result.version,
            "command": result.redacted_command,
            "started_at": started,
            "finished_at": finished,
            "duration_ms": duration_ms,
            "returncode": result.returncode,
            "timed_out": result.timed_out,
            "ok": result.ok,
            "error": result.error,
            "stdout_bytes": len(result.stdout),
            "stderr_bytes": len(result.stderr),
            "artifact": result.artifact_path,
            "artifact_sha256": result.artifact.get("sha256", "") if result.artifact else "",
        }
        if hasattr(ctx, "record_tool_run"):
            ctx.record_tool_run(row)

    def run(self, name: str, args: List[str], *, timeout: Optional[int] = None,
            input_text: Optional[str] = None, context: Any = None) -> ToolResult:
        spec = self.require(name)
        binary = spec.path()
        limit = int(timeout or spec.timeout)
        started = utc_now()
        monotonic_start = time.monotonic()
        version = self.version(name)
        command = [binary] + [str(arg) for arg in args] if binary else [spec.binary] + [str(arg) for arg in args]
        safe_args = redact_command(args)
        redacted = " ".join([spec.binary, *safe_args])

        def finish(result: ToolResult) -> ToolResult:
            result.command = command
            result.redacted_command = redacted
            result.version = version
            result.started_at = started
            result.finished_at = utc_now()
            result.duration_ms = int((time.monotonic() - monotonic_start) * 1000)
            self._persist(result, context, result.started_at, result.finished_at,
                          result.duration_ms)
            return result

        if not binary:
            return finish(ToolResult(
                name, False, error=f"{name} not installed: {spec.install_hint}"
            ))

        process = None
        stdout, stderr = "", ""
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE if input_text is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            stdout, stderr = process.communicate(input=input_text, timeout=limit)
            return finish(ToolResult(
                name, process.returncode in (0, 1),
                stdout=stdout or "", stderr=stderr or "",
                returncode=process.returncode,
            ))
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
                    stdout, stderr = process.communicate(timeout=2)
                except Exception:
                    pass
            return finish(ToolResult(
                name, False, stdout=stdout or "", stderr=stderr or "",
                timed_out=True,
                error=f"{name} timed out after {limit}s",
            ))
        except OSError as exc:
            return finish(ToolResult(name, False, error=f"{name} failed to start: {exc}"))
        except Exception as exc:  # pragma: no cover - defensive
            return finish(ToolResult(
                name, False, stdout=stdout, stderr=stderr,
                error=f"{name} execution error: {type(exc).__name__}: {exc}",
            ))
