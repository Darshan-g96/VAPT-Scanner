"""Evidence and authorization helpers for infrastructure/cloud review.

All inputs are local, explicitly supplied configuration snapshots or manifests.
The helpers deliberately keep only redacted summaries: no credential, token,
banner-derived claim or unvalidated tool line is copied into evidence.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from scanner.evidence.redaction import PATTERNS, SENSITIVE_KEYS, redact_mapping, redact_text
from scanner.validation.status import NEEDS_MANUAL_VERIFICATION, NOT_TESTED

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 256 * 1024
MAX_SOURCE_FILES = 200

CLOUD_PROVIDERS = ("aws", "azure", "gcp")
ID_KEYS: Dict[str, Tuple[str, ...]] = {
    "aws": ("account_id", "account", "id"),
    "azure": ("subscription_id", "subscription", "id"),
    "gcp": ("project_id", "project", "id"),
}
_NAME_KEYS = ("name", "resource", "bucket", "account", "instance", "role")
_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules",
    "evidence", "dist", "build", ".mypy_cache", ".pytest_cache",
})
_SKIP_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar", ".exe",
    ".dll", ".so", ".pyc", ".woff", ".woff2", ".ttf", ".lock",
})
LOCAL_SECRET_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("assigned_secret", re.compile(
        r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)"
        r"\s*[:=]\s*['\"]?[^\s'\"#]{8,}"
    )),
)


def _local_path(value: Any, *, label: str) -> Path:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label} is not configured")
    if "://" in text:
        raise ValueError(f"{label} must be a local file or directory, not a URL")
    path = Path(text).expanduser()
    if not path.exists():
        raise ValueError(f"{label} does not exist: {redact_text(text, limit=200)}")
    return path.resolve()


def read_structured_file(value: Any, *, label: str = "configuration snapshot") -> Dict[str, Any]:
    """Read a bounded JSON/YAML mapping and redact it before returning it."""
    path = _local_path(value, label=label)
    if not path.is_file():
        raise ValueError(f"{label} is not a file: {redact_text(str(path), limit=200)}")
    if path.stat().st_size > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"{label} exceeds the {MAX_SNAPSHOT_BYTES} byte review limit")
    text = path.read_text(encoding="utf-8", errors="replace")
    document: Any = None
    try:
        document = json.loads(text)
    except (TypeError, ValueError):
        try:
            document = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"Could not parse {label}: {type(exc).__name__}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{label} must contain a JSON/YAML mapping")
    result = redact_mapping(document)
    return result if isinstance(result, dict) else {}


def write_artifact(ctx: Any, name: str, payload: Any, *, description: str = "") -> Optional[Dict[str, str]]:
    """Persist a redacted infrastructure artifact and return its real reference."""
    store = getattr(ctx, "evidence", None)
    if store is None:
        return None
    return store.write_blob(
        "infrastructure",
        name,
        redact_mapping(payload),
        description=description or f"Redacted infrastructure evidence: {name}",
    )


def artifact_refs(*refs: Optional[Dict[str, str]]) -> List[Dict[str, str]]:
    """Drop missing references; never substitute a placeholder evidence path."""
    result: List[Dict[str, str]] = []
    seen: set[str] = set()
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        relative = str(ref.get("relative_path") or "")
        if relative and relative not in seen:
            seen.add(relative)
            result.append(ref)
    return result


def infra_finding(
    *,
    check_id: str,
    checklist_id: int,
    finding_type: str,
    name: str,
    description: str,
    severity: str = "medium",
    category: str = "infrastructure_exposure",
    url: str = "",
    evidence_refs: Optional[Iterable[Dict[str, str]]] = None,
    status: str = NEEDS_MANUAL_VERIFICATION,
    **extra: Any,
) -> Dict[str, Any]:
    """Build a conservative, review-ready infrastructure finding."""
    finding: Dict[str, Any] = {
        "type": finding_type,
        "name": redact_text(name, limit=200),
        "severity": severity,
        "description": redact_text(description, limit=700),
        "url": redact_text(url, limit=400),
        "category": category,
        "check_id": check_id,
        "checklist_id": checklist_id,
        "validation_status": status,
        "tool": "scanner",
        "source": "infrastructure_review",
        "evidence_refs": artifact_refs(*(evidence_refs or [])),
        "recommendation": (
            "Verify this observation against the authoritative configuration and apply the "
            "documented hardened baseline before closing the finding."
        ),
    }
    finding.update(extra)
    return finding


def info_finding(**kwargs: Any) -> Dict[str, Any]:
    """Informational inventory record; never a vulnerability assertion."""
    kwargs.setdefault("severity", "info")
    kwargs.setdefault("category", "info")
    kwargs.setdefault("status", NOT_TESTED)
    return infra_finding(**kwargs)


def dig(data: Any, path: str, default: Any = None) -> Any:
    """Safe nested lookup using dotted paths."""
    current = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def is_true(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"true", "yes", "1", "enabled", "public", "all"}


def is_false(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    return str(value or "").strip().lower() in {"false", "no", "0", "disabled", "private", "none"}


def _id_fields(provider: str) -> Tuple[str, ...]:
    return ID_KEYS.get(provider, ("id",))


def authorized_cloud_ids(ctx: Any) -> set[str]:
    """Read the explicit cloud asset allow-list from the engagement."""
    engagement = getattr(ctx, "engagement", None)
    raw = getattr(engagement, "raw", {}) if engagement else {}
    if not isinstance(raw, dict):
        return set()
    values: List[Any] = []
    for key in ("cloud_accounts", "authorized_cloud_accounts"):
        if key in raw:
            values.append(raw[key])
    scope = raw.get("cloud_scope")
    if isinstance(scope, dict):
        values.append(scope.get("account_ids") or scope.get("accounts") or scope.get("resources"))
    elif isinstance(scope, (list, tuple)):
        values.append(scope)

    result: set[str] = set()
    for value in values:
        if isinstance(value, dict):
            candidates: Sequence[Any] = list(value.keys()) + list(value.values())
        elif isinstance(value, (list, tuple, set)):
            candidates = list(value)
        else:
            candidates = [value]
        for candidate in candidates:
            if isinstance(candidate, dict):
                for keys in ID_KEYS.values():
                    for key in keys:
                        if candidate.get(key):
                            result.add(str(candidate[key]).strip())
                            break
            elif candidate is not None:
                text = str(candidate).strip()
                if text:
                    result.add(text)
    return {item for item in result if item and item.lower() != "none"}


def _provider_section(document: Dict[str, Any], provider: str) -> Any:
    root = document.get("cloud") if isinstance(document.get("cloud"), dict) else document
    if not isinstance(root, dict):
        return None
    for key in (provider, provider.upper()):
        if key in root:
            return root[key]
    return None


def _normalize_records(provider: str, section: Any) -> List[Dict[str, Any]]:
    """Split a provider section into explicitly identified account records.

    A nested account/subscription/project is reviewed (or skipped) on its own
    identifier instead of being silently absorbed into its parent. This keeps
    the allow-list check meaningful and records how many declared assets were
    excluded from review.
    """
    specific_ids = _id_fields(provider)[:2]

    def identified(value: Any) -> bool:
        return isinstance(value, dict) and any(key in value for key in specific_ids)

    if isinstance(section, dict):
        nested: List[Dict[str, Any]] = []
        for value in section.values():
            if identified(value):
                nested.append(dict(value))
        if any(key in section for key in _id_fields(provider)):
            parent = {
                key: value for key, value in section.items()
                if not identified(value)
            }
            return [parent] + nested
        records: List[Dict[str, Any]] = []
        for key, value in section.items():
            if isinstance(value, dict):
                record = dict(value)
                if not any(field in record for field in _id_fields(provider)):
                    id_field = _id_fields(provider)[0]
                    record[id_field] = key
                records.append(record)
        return records + nested
    if isinstance(section, list):
        return [dict(item) for item in section if isinstance(item, dict)]
    return []


def record_id(provider: str, record: Dict[str, Any]) -> str:
    for key in _id_fields(provider):
        if record.get(key):
            return str(record[key]).strip()
    return ""


def record_label(provider: str, record: Dict[str, Any]) -> str:
    rid = record_id(provider, record) or "unidentified"
    for key in _NAME_KEYS:
        if record.get(key):
            return f"{rid}/{redact_text(str(record[key]), limit=80)}"
    return rid


def cloud_records(ctx: Any, provider: str) -> Tuple[List[Dict[str, Any]], int]:
    """Return only records whose identifiers appear in the engagement allow-list."""
    if provider not in CLOUD_PROVIDERS:
        raise ValueError(f"unsupported cloud provider: {provider}")
    document = ctx.recon.get("infrastructure_cloud")
    if not isinstance(document, dict):
        document = read_structured_file(
            getattr(getattr(ctx.config, "infrastructure", None), "cloud_config", ""),
            label="cloud configuration snapshot",
        )
        ctx.recon["infrastructure_cloud"] = document
    section = _provider_section(document, provider)
    allowed_ids = authorized_cloud_ids(ctx)
    permitted: List[Dict[str, Any]] = []
    skipped = 0
    for record in _normalize_records(provider, section):
        identifier = record_id(provider, record)
        if identifier and identifier in allowed_ids:
            permitted.append(record)
        else:
            skipped += 1
    return permitted, skipped


def cloud_artifact(
    ctx: Any,
    *,
    check_id: str,
    provider: str,
    records: Sequence[Dict[str, Any]],
    skipped: int,
    indicators: Sequence[Dict[str, Any]],
) -> Optional[Dict[str, str]]:
    """Write a compact summary of reviewed records without credential values."""
    payload = {
        "check_id": check_id,
        "provider": provider,
        "authorized_record_count": len(records),
        "unauthorized_record_count_skipped": skipped,
        "reviewed_assets": [
            {"id": redact_text(record_id(provider, record), limit=120),
             "label": redact_text(record_label(provider, record), limit=160)}
            for record in records[:20]
        ],
        "indicators": list(indicators)[:50],
        "note": "Derived only from an explicitly supplied local configuration snapshot; no provider API was called.",
    }
    return write_artifact(
        ctx, f"cloud_{provider}_{check_id}", payload,
        description=f"Redacted {provider.upper()} posture review evidence",
    )


def scan_local_secrets(source_dir: Path) -> List[Dict[str, Any]]:
    """Find redacted secret *indicators* in a bounded local source/config tree."""
    findings: List[Dict[str, Any]] = []
    files_seen = 0
    for path in sorted(source_dir.rglob("*")):
        if files_seen >= MAX_SOURCE_FILES or len(findings) >= 20:
            break
        if not path.is_file() or path.suffix.lower() in _SKIP_SUFFIXES:
            continue
        if any(part in _SKIP_DIRS for part in path.relative_to(source_dir).parts):
            continue
        try:
            if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_seen += 1
        for line_number, line in enumerate(text.splitlines(), 1):
            for rule, pattern in LOCAL_SECRET_RULES:
                if pattern.search(line):
                    findings.append({
                        "rule": rule,
                        "file": redact_text(path.relative_to(source_dir).as_posix(), limit=200),
                        "line": line_number,
                    })
                    break
            if len(findings) >= 20:
                break
    return findings


def value_is_secret_named(key: Any) -> bool:
    return bool(SENSITIVE_KEYS.search(str(key or "")))


def redacted(value: Any, *, limit: int = 200) -> str:
    return redact_text(str(value or ""), limit=limit)
