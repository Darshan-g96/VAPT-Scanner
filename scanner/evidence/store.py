"""On-disk evidence artifact store.

Every artifact written here is a real JSON file. Finding records contain
relative paths to those files, never invented paths or placeholder URLs.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from scanner.evidence.fingerprint import ResponseSnapshot
from scanner.evidence.redaction import redact_mapping, redact_text

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(value: str, *, fallback: str = "artifact") -> str:
    cleaned = _SAFE.sub("_", str(value)).strip("._")
    return cleaned[:120] or fallback


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class HttpExchange:
    """A captured HTTP request/response pair (already redacted)."""

    snapshot: ResponseSnapshot
    sequence: int
    artifact: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = self.snapshot.to_dict()
        data["sequence"] = self.sequence
        data["evidence_file"] = self.artifact
        return data


class EvidenceStore:
    """Creates and indexes evidence files beneath a per-scan directory."""

    def __init__(self, root: Path, scan_id: str, *, enabled: bool = True):
        self.enabled = enabled
        self.scan_id = safe_name(scan_id, fallback="scan")
        self.base = Path(root).resolve()
        self.directory = self.base / self.scan_id
        self.findings_dir = self.directory / "findings"
        self.http_dir = self.directory / "http"
        self.tool_dir = self.directory / "tools"
        self.manifest_path = self.directory / "manifest.json"
        self._artifacts: List[Dict[str, str]] = []
        if self.enabled:
            for path in (self.findings_dir, self.http_dir, self.tool_dir):
                path.mkdir(parents=True, exist_ok=True)
        self._sequence = 0

    # -- writing ---------------------------------------------------------

    def _write(self, path: Path, data: Any, *, kind: str,
               description: str) -> Optional[Dict[str, str]]:
        if not self.enabled:
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = redact_mapping(data)
        raw = json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")
        path.write_bytes(raw)
        ref = {
            "path": str(path),
            "file_name": path.name,
            "directory": str(path.parent),
            "relative_path": str(path.relative_to(self.base)),
            "kind": kind,
            "description": description,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
        self._artifacts.append(ref)
        return ref

    def write_exchange(self, snapshot: ResponseSnapshot) -> Optional[HttpExchange]:
        self._sequence += 1
        seq = self._sequence
        name = f"{seq:05d}_{safe_name(snapshot.method)}.json"
        path = self.http_dir / name
        ref = self._write(
            path, snapshot.to_dict(), kind="http",
            description=f"HTTP {snapshot.method} {snapshot.url} -> {snapshot.status_code}",
        )
        return HttpExchange(snapshot=snapshot, sequence=seq, artifact=ref["relative_path"] if ref else "")

    def write_blob(self, directory: str, name: str, data: Any, *,
                   description: str = "") -> Optional[Dict[str, str]]:
        """Write a generic evidence artifact in a named subdirectory."""
        self._sequence += 1
        path = self.directory / directory / f"{safe_name(name)}_{self._sequence:05d}.json"
        return self._write(
            path, data, kind=directory,
            description=description or f"{name} evidence artifact",
        )

    def write_tool_output(self, tool: str, output: str, *, command: str = "") -> Optional[str]:
        name = f"{safe_name(tool)}_{self._sequence:05d}.json"
        data = {"tool": tool, "command": command, "captured_at": utc_now(), "output": output}
        ref = self._write(path=self.tool_dir / name, data=data, kind="tool",
                          description=f"{tool} raw output")
        return ref["relative_path"] if ref else None

    def write_tool_run(
        self, tool: str, *, command: List[str], started_at: str,
        finished_at: str, duration_ms: int, returncode: Optional[int],
        timed_out: bool, version: str, stdout: str, stderr: str,
        error: str = "",
    ) -> Optional[Dict[str, str]]:
        """Persist a complete external-tool execution record as evidence."""
        self._sequence += 1
        name = f"{safe_name(tool)}_run_{self._sequence:05d}.json"
        payload = {
            "artifact_type": "tool_run",
            "tool": tool,
            "tool_version": version,
            "command": command,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_ms": duration_ms,
            "returncode": returncode,
            "timed_out": timed_out,
            "error": error,
            # Full, untruncated output (redacted for safe storage). The raw
            # digests allow integrity checks against the original streams.
            "stdout": redact_text(stdout),
            "stderr": redact_text(stderr),
            "stdout_raw_sha256": hashlib.sha256((stdout or "").encode("utf-8", "replace")).hexdigest(),
            "stderr_raw_sha256": hashlib.sha256((stderr or "").encode("utf-8", "replace")).hexdigest(),
        }
        return self._write(
            self.tool_dir / name, payload, kind="tool",
            description=f"{tool} execution (exit={returncode}, timeout={timed_out})",
        )

    def write_finding(self, finding_id: str, payload: Dict[str, Any],
                      *, referenced: Optional[List[str]] = None) -> List[Dict[str, str]]:
        """Persist the complete finding record and return all evidence refs."""
        refs: List[Dict[str, str]] = []
        name = f"{safe_name(finding_id)}.json"
        main = self._write(
            self.findings_dir / name, payload, kind="finding",
            description=f"Complete evidence record for {finding_id}",
        )
        if main:
            refs.append(main)
        for relative in referenced or []:
            path = self.base / relative
            if path.is_file():
                refs.append({
                    "path": str(path),
                    "file_name": path.name,
                    "directory": str(path.parent),
                    "relative_path": relative,
                    "kind": "http" if "/http/" in relative else "tool",
                    "description": "Captured request/response or tool output",
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "bytes": path.stat().st_size,
                })
        return refs

    # -- manifest --------------------------------------------------------

    def manifest(self) -> Dict[str, Any]:
        existing = [r for r in self._artifacts if (self.base / r["relative_path"]).is_file()]
        return {
            "scan_id": self.scan_id,
            "generated_at": utc_now(),
            "directory": str(self.directory),
            "artifact_count": len(existing),
            "artifacts": existing,
        }

    def finalize(self) -> Optional[str]:
        if not self.enabled:
            return None
        payload = self.manifest()
        raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.manifest_path.write_bytes(raw)
        return str(self.manifest_path)
