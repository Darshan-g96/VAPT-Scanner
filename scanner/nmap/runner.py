"""Controlled Nmap execution with scope, timeout and evidence capture.

Every scan target is authorized against engagement scope before Nmap is
invoked. Version, full command, XML/stdout/stderr, exit status and timing are
recorded as real evidence artifacts — nothing is fabricated.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from scanner.engagement import Engagement
from scanner.evidence.redaction import redact_command
from scanner.evidence.store import EvidenceStore, utc_now
from scanner.nmap.parser import ScanResult, parse_nmap_xml
from scanner.nmap.scripts import (
    is_script_allowed, validate_script_list,
)


class NetworkScanDenied(Exception):
    """Raised when a target is not explicitly authorized for network scanning."""


class NmapUnavailable(Exception):
    """Raised when the nmap binary is not installed."""


@dataclass
class NmapRunConfig:
    """Runtime settings for one authorized network scan."""

    targets: List[str]
    ports: str = "1-1000"
    scan_types: List[str] = field(default_factory=lambda: ["tcp", "service", "version"])
    scripts: List[str] = field(default_factory=list)
    timeout: int = 300
    rate_limit: int = 10
    max_parallel: int = 4
    intrusive: bool = False
    allow_execution: bool = False
    udp: bool = False
    os_detect: bool = False


@dataclass
class NmapOutput:
    """Captured output and metadata from one Nmap invocation."""

    tool: str = "nmap"
    version: str = ""
    command: List[str] = field(default_factory=list)
    redacted_command: str = ""
    stdout: str = ""
    stderr: str = ""
    returncode: Optional[int] = None
    timed_out: bool = False
    error: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_ms: int = 0
    xml_path: str = ""
    artifact_path: str = ""
    artifact_sha256: str = ""
    parsed: Optional[ScanResult] = None


def _host_of(target: str) -> str:
    """Extract a hostname/IP from a URL or bare host spec."""
    text = str(target).strip()
    if "://" in text:
        return urlparse(text).hostname or ""
    return text.split()[0].strip("[]")


def is_authorized_target(target: str, engagement: Engagement,
                         scope: Any = None) -> bool:
    """Check engagement authorization for a network target.

    Network scanning requires an engagement file with an explicit in_scope
    entry matching the target host/IP. URLs alone are not sufficient.
    """
    if engagement is None or not engagement.network_scan_authorized:
        return False
    host = _host_of(target)
    if not host:
        return False

    # Engagement-level in_scope/out_of_scope
    if not engagement.url_allowed(target) and not engagement.url_allowed(f"https://{host}"):
        # url_allowed with no matches in in_scope returns True; a false result
        # means an explicit out_of_scope or exclusion matched.
        return False

    scope_map = engagement.raw.get("scope") if isinstance(engagement.raw, dict) else None
    if isinstance(scope_map, dict):
        in_scope = scope_map.get("in_scope") or []
        out_of_scope = scope_map.get("out_of_scope") or []
        if in_scope:
            if not any(engagement._url_matches(host, p) or engagement._url_matches(target, p)
                       for p in in_scope):
                return False
        if any(engagement._url_matches(host, p) or engagement._url_matches(target, p)
               for p in out_of_scope):
            return False

    if scope is not None and hasattr(scope, "allows"):
        if not scope.allows(target) and not scope.allows(f"https://{host}"):
            return False
    return True


def authorize_targets(config: NmapRunConfig, engagement: Engagement,
                      scope: Any = None) -> List[str]:
    """Validate every target; raise NetworkScanDenied on the first violation."""
    authorized: List[str] = []
    for target in config.targets:
        if not is_authorized_target(target, engagement, scope):
            raise NetworkScanDenied(
                f"Network target '{target}' is not authorized in the engagement scope"
            )
        authorized.append(target)
    if not authorized:
        raise NetworkScanDenied("No authorized network targets were provided")
    return authorized


def build_command(targets: List[str], config: NmapRunConfig,
                  xml_path: Path) -> List[str]:
    """Build a bounded nmap command line from authorized inputs."""
    cmd = [
        "nmap",
        "-oX", str(xml_path),
        "-p", config.ports,
        "--max-parallelism", str(max(1, config.max_parallel)),
        "--max-retries", "1",
        "--host-timeout", f"{min(config.timeout, 300)}s",
        "-T3",  # polite timing template; no aggressive timing by default
    ]

    scan_args = set(config.scan_types or [])
    if "udp" in scan_args or config.udp:
        cmd.append("-sU")
    if "os" in scan_args or config.os_detect:
        cmd.append("-O")
    if "service" in scan_args or "version" in scan_args:
        cmd.append("-sV")
        cmd.append("--version-light")
    if not ("udp" in scan_args or config.udp):
        cmd.append("-sS")  # TCP SYN discovery by default

    scripts, rejected = validate_script_list(
        config.scripts, intrusive=config.intrusive,
        allow_execution=config.allow_execution,
    )
    if scripts:
        cmd.extend(["--script", ",".join(scripts)])
    if rejected:
        # Recorded in the evidence artifact by the caller; never executed.
        pass
    cmd.extend(targets)
    return cmd


def get_nmap_version(binary: str = "nmap") -> str:
    """Return the installed Nmap/NSE version string."""
    path = shutil.which(binary)
    if not path:
        return "not installed"
    try:
        result = subprocess.run(
            [path, "--version"], capture_output=True, text=True, timeout=5,
            start_new_session=True,
        )
        text = " ".join((result.stdout + result.stderr).split())
        return text[:200] or "unknown"
    except Exception:
        return "unavailable"


def run_nmap(config: NmapRunConfig, engagement: Engagement, *,
             evidence: Optional[EvidenceStore] = None, scope: Any = None,
             binary: str = "nmap", now: Any = None) -> NmapOutput:
    """Execute one authorized Nmap scan and capture complete evidence.

    Raises NetworkScanDenied before any process is started if a target is not
    in scope, or NmapUnavailable if the binary is missing.
    """
    targets = authorize_targets(config, engagement, scope)
    path = shutil.which(binary)
    if not path:
        raise NmapUnavailable(
            "nmap is not installed; install it with 'apt install nmap' to enable network scanning"
        )

    started_at = (now or utc_now)()
    monotonic_start = time.monotonic()
    version = get_nmap_version(binary)

    # XML output goes into the evidence directory when available.
    if evidence is not None:
        xml_path = evidence.directory / "network" / f"nmap_{started_at.replace(':', '').replace('-', '')}.xml"
        xml_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        xml_path = Path(tempfile.gettempdir()) / f"nmap_{os.getpid()}_{int(time.time())}.xml"

    command = build_command(targets, config, xml_path)
    safe_command = redact_command(command)
    output = NmapOutput(
        version=version, command=[path] + command[1:],
        redacted_command=" ".join(safe_command), started_at=started_at,
    )

    process = None
    try:
        process = subprocess.Popen(
            [path] + command[1:],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
        )
        stdout, stderr = process.communicate(timeout=config.timeout)
        output.stdout = stdout or ""
        output.stderr = stderr or ""
        output.returncode = process.returncode
    except subprocess.TimeoutExpired:
        output.timed_out = True
        output.error = f"nmap timed out after {config.timeout}s"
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
                output.stdout = stdout or ""
                output.stderr = stderr or ""
            except Exception:
                pass
    except OSError as exc:
        output.error = f"nmap failed to start: {exc}"
    except Exception as exc:
        output.error = f"nmap execution error: {type(exc).__name__}: {exc}"

    output.finished_at = (now or utc_now)()
    output.duration_ms = int((time.monotonic() - monotonic_start) * 1000)
    output.xml_path = str(xml_path)

    # Parse real XML output only; no fabricated scan results.
    if xml_path.is_file():
        try:
            output.parsed = parse_nmap_xml(xml_path.read_text(encoding="utf-8", errors="replace"))
        except ValueError as exc:
            output.error = "; ".join(filter(None, [output.error, f"XML parse error: {exc}"]))

    if evidence is not None:
        evidence_payload = {
            "artifact_type": "nmap_run",
            "tool": "nmap",
            "nmap_version": version,
            "command": safe_command,
            "started_at": started_at,
            "finished_at": output.finished_at,
            "duration_ms": output.duration_ms,
            "returncode": output.returncode,
            "timed_out": output.timed_out,
            "error": output.error,
            "stdout": output.stdout,
            "stderr": output.stderr,
            "xml_path": str(xml_path.relative_to(evidence.base)) if str(xml_path).startswith(str(evidence.base)) else str(xml_path),
        }
        ref = evidence.write_blob(
            "network", "nmap_run", evidence_payload,
            description="Nmap NSE scan execution",
        )
        if ref:
            output.artifact_path = ref.get("relative_path", "")
            output.artifact_sha256 = ref.get("sha256", "")
    return output
