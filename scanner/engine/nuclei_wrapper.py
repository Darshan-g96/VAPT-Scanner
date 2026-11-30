"""
Nuclei template engine wrapper.
Finds or downloads the Nuclei binary, resolves community/custom templates,
runs them and normalizes the JSONL output into scanner findings.
"""

import asyncio
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.redaction import redact_command
from scanner.evidence.store import utc_now

NUCLEI_VERSION = "v3.3.2"
PROJECT_ROOT = Path(__file__).resolve().parents[2]

ARCH_ALIASES = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}

# Nuclei keeps community templates under http/<category>. Some profile names
# use friendlier aliases.
CATEGORY_ALIASES = {
    "tokens": "token-spray",
    "misconfigurations": "misconfiguration",
    "exposures": "exposures",
}

_JSON_FLAG_CACHE: Dict[str, str] = {}


def _nuclei_release_url() -> str:
    system = platform.system().lower()
    arch = ARCH_ALIASES.get(platform.machine().lower(), "amd64")
    if system not in ("linux", "darwin", "windows"):
        raise RuntimeError(f"Unsupported platform: {system}")
    asset = f"nuclei_{NUCLEI_VERSION[1:]}_{system}_{arch}.zip"
    return f"https://github.com/projectdiscovery/nuclei/releases/download/{NUCLEI_VERSION}/{asset}"


def _candidate_roots() -> List[Path]:
    roots = []
    env_dir = os.getenv("VAPT_TEMPLATES_DIR")
    if env_dir:
        roots.append(Path(env_dir))
    roots.extend([
        PROJECT_ROOT / "templates",
        Path(__file__).resolve().parents[1] / "templates",
        Path(sys.prefix) / "share" / "vapt-scanner" / "templates",
        Path.home() / ".config" / "nuclei" / "templates",
        Path.home() / "nuclei-templates",
    ])
    return roots


def get_template_dir() -> Path:
    """Locate a Nuclei community template tree, ignoring custom-only roots."""
    roots = _candidate_roots()
    for root in roots:
        if not root.is_dir():
            continue
        if (root / "http").is_dir() or any(
            (root / category).is_dir() for category in CATEGORY_ALIASES.values()
        ):
            return root
    return roots[0] if roots else PROJECT_ROOT / "templates"


def get_custom_template_dir() -> Optional[Path]:
    """Locate the repository's custom templates, including installed wheels."""
    for root in _candidate_roots():
        custom = root / "custom"
        if custom.is_dir() and list(custom.glob("*.yaml")):
            return custom
    return None


def get_nuclei_path() -> Path:
    """Return an executable Nuclei binary, downloading it only when necessary."""
    configured = os.getenv("VAPT_NUCLEI_PATH")
    if configured and Path(configured).is_file() and os.access(configured, os.X_OK):
        return Path(configured)

    # Prefer an already installed binary; this also avoids a network download.
    installed = shutil.which("nuclei")
    if installed:
        return Path(installed).resolve()

    binary_name = "nuclei.exe" if platform.system().lower() == "windows" else "nuclei"
    vendor_dir = PROJECT_ROOT / "vendor" / "nuclei"
    if not os.access(vendor_dir.parent, os.W_OK):
        vendor_dir = Path.home() / ".cache" / "vapt-scanner" / "nuclei"
    vendor_dir.mkdir(parents=True, exist_ok=True)
    binary_path = vendor_dir / binary_name
    if binary_path.is_file() and os.access(binary_path, os.X_OK):
        return binary_path

    url = _nuclei_release_url()
    print(f"Downloading Nuclei {NUCLEI_VERSION} from {url} ...")
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        zip_path = tmpdir / "nuclei.zip"
        # GitHub redirects release assets to a signed asset host.
        with httpx.Client(follow_redirects=True, timeout=60.0) as client:
            with client.stream("GET", url) as response:
                response.raise_for_status()
                with zip_path.open("wb") as output:
                    for chunk in response.iter_bytes():
                        output.write(chunk)

        with zipfile.ZipFile(zip_path) as archive:
            extracted = None
            for member in archive.namelist():
                if member.endswith("/"):
                    continue
                if Path(member).name in (binary_name, "nuclei"):
                    extracted = archive.extract(member, tmpdir)
                    break
            if extracted is None:
                raise RuntimeError("Nuclei binary was not found in the downloaded archive")
            shutil.move(str(extracted), str(binary_path))

    binary_path.chmod(0o755)
    try:
        subprocess.run(
            [str(binary_path), "-version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Downloaded Nuclei binary failed to start: {exc}") from exc

    print(f"Nuclei installed to {binary_path}")
    return binary_path


def _json_flag(binary: Path) -> str:
    """Nuclei renamed -json to -jsonl/-j in newer releases; detect at runtime."""
    key = str(binary)
    if key in _JSON_FLAG_CACHE:
        return _JSON_FLAG_CACHE[key]
    try:
        completed = subprocess.run(
            [key, "-h"], capture_output=True, text=True, timeout=15
        )
        help_text = (completed.stdout or "") + (completed.stderr or "")
        flag = "-j" if "-jsonl" in help_text else "-json"
    except (OSError, subprocess.SubprocessError):
        flag = "-json"
    _JSON_FLAG_CACHE[key] = flag
    return flag


def resolve_template_paths(template_dir: Path, categories: List[str]) -> Tuple[List[Path], List[str]]:
    """Map profile categories to template directories; unknown ones become tags."""
    paths: List[Path] = []
    tags: List[str] = []
    for category in categories:
        name = CATEGORY_ALIASES.get(category, category)
        candidates = [template_dir / name, template_dir / "http" / name]
        for candidate in candidates:
            if candidate.is_dir():
                paths.append(candidate)
                break
        else:
            tags.append(name)
    return paths, tags


def _as_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    return [str(value)]


async def run_nuclei(
    target: str,
    template_categories: List[str],
    severity: List[str],
    rate_limiter: RateLimiter,
    custom_templates: Optional[Path] = None,
    headers: Optional[Dict[str, str]] = None,
    on_progress: Optional[Callable[[int, float, str], None]] = None,
    timeout: int = 300,
    ctx: Any = None,
    use_custom_templates: bool = True,
) -> List[dict]:
    """
    Run Nuclei against *target* and return normalized findings.

    stdout/stderr are consumed as they arrive so callers can show live status.
    on_progress(finding_count, elapsed_seconds, last_nuclei_line) is called for
    every finding and every non-empty Nuclei status line.
    """
    binary = get_nuclei_path()
    template_dir = get_template_dir()
    template_paths, tags = resolve_template_paths(template_dir, template_categories)

    if use_custom_templates:
        if custom_templates is None:
            custom_templates = get_custom_template_dir()
        if custom_templates and custom_templates.exists():
            template_paths.append(custom_templates)

    cmd = [
        str(binary),
        "-u", target,
        "-silent",
        _json_flag(binary),
        "-rate-limit", str(max(1, int(rate_limiter.rate))),
        "-bulk-size", "25",
        "-c", "25",
        "-timeout", "10",
        "-retries", "1",
        "-no-mhe",
        "-pt", "http",        # avoid headless/javascript templates hanging the scan
        "-stats",             # emit periodic progress to stderr
        "-si", "10",
    ]
    if severity:
        cmd.extend(["-severity", ",".join(severity)])
    if tags:
        cmd.extend(["-tags", ",".join(tags)])
    for path in template_paths:
        cmd.extend(["-t", str(path)])
    for name, value in (headers or {}).items():
        cmd.extend(["-H", f"{name}: {value}"])

    findings: List[dict] = []
    stderr_tail: List[str] = []
    stdout_lines: List[str] = []
    stderr_lines: List[str] = []
    started = time.monotonic()
    started_at = utc_now()
    process = None
    timed_out = False
    error = ""
    returncode: Optional[int] = None

    def report(line: str = "") -> None:
        if on_progress:
            on_progress(len(findings), time.monotonic() - started, line)

    def persist() -> None:
        store = getattr(ctx, "evidence", None) if ctx is not None else None
        if store is None or not hasattr(store, "write_tool_run"):
            return
        ref = store.write_tool_run(
            "nuclei",
            command=redact_command(cmd),
            started_at=started_at,
            finished_at=utc_now(),
            duration_ms=int((time.monotonic() - started) * 1000),
            returncode=returncode,
            timed_out=timed_out,
            version=str(Path(binary).name),
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            error=error,
        )
        if ref:
            artifacts = getattr(ctx, "tool_artifacts", [])
            if ref.get("relative_path") not in artifacts:
                artifacts.append(ref["relative_path"])
            if hasattr(ctx, "record_tool_run"):
                ctx.record_tool_run({
                    "tool": "nuclei", "version": str(Path(binary).name),
                    "command": " ".join(redact_command(cmd)),
                    "started_at": started_at, "finished_at": utc_now(),
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "returncode": returncode, "timed_out": timed_out,
                    "error": error, "artifact": ref.get("relative_path", ""),
                    "artifact_sha256": ref.get("sha256", ""),
                })
            if timed_out and hasattr(ctx, "record_timeout"):
                ctx.record_timeout("nuclei", error or f"nuclei timed out after {timeout}s")
        if ctx is not None and hasattr(ctx, "recon") and hasattr(ctx.recon, "__setitem__"):
            ctx.recon["nuclei"] = "\n".join(stdout_lines + stderr_lines)[:20000]

    async def consume_stdout() -> None:
        if process is None or process.stdout is None:
            return
        async for line in process.stdout:
            text = line.decode("utf-8", "replace").rstrip()
            if not text:
                continue
            stdout_lines.append(text)
            if not text.startswith("{"):
                continue
            try:
                findings.append(normalize_nuclei_finding(json.loads(text)))
            except json.JSONDecodeError:
                continue
            report()

    async def consume_stderr() -> None:
        if process is None or process.stderr is None:
            return
        async for line in process.stderr:
            text = line.decode("utf-8", "replace").rstrip()
            if not text:
                continue
            stderr_lines.append(text)
            stderr_tail.append(text)
            if len(stderr_tail) > 20:
                stderr_tail.pop(0)
            report(text)

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,  # own process group so timeout can kill children too
        )
        await asyncio.wait_for(
            asyncio.gather(consume_stdout(), consume_stderr(), process.wait()),
            timeout=timeout,
        )
        returncode = process.returncode
    except asyncio.TimeoutError:
        # Report FIRST: awaiting a stuck child here would hide the timeout for
        # as long as the child sleeps (the old 0%-forever symptom).
        timed_out = True
        error = f"nuclei timed out after {timeout}s"
        report(f"TIMEOUT after {timeout}s - stopping Nuclei")
        if process is not None and process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, AttributeError):
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except asyncio.TimeoutError:
                pass
        persist()
        return findings
    except (OSError, ValueError) as exc:
        error = f"{type(exc).__name__}: {exc}"
        report(f"ERROR: {exc}")
        persist()
        return findings

    if returncode not in (0, 1):
        report("Nuclei warning: " + " | ".join(stderr_tail[-3:])[:500])
    persist()
    return findings


def normalize_nuclei_finding(raw: dict) -> dict:
    """Convert one Nuclei JSONL result to the scanner's finding format."""
    info = raw.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    severity = str(info.get("severity") or raw.get("severity") or "info").lower()
    allowed = {"critical", "high", "medium", "low", "info"}
    if severity not in allowed:
        severity = "info"

    return {
        "type": "nuclei",
        "template_id": raw.get("template-id", ""),
        "name": info.get("name") or raw.get("template-id") or "Unknown",
        "severity": severity,
        "description": info.get("description", ""),
        "url": raw.get("matched-at") or raw.get("url") or raw.get("host") or "",
        "matcher_name": raw.get("matcher-name", ""),
        "extracted_results": _as_list(raw.get("extracted-results")),
        "curl_command": raw.get("curl-command", "") or "",
        "references": _as_list(info.get("reference") or info.get("references")),
        "tags": _as_list(info.get("tags")),
    }
