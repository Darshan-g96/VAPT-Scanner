"""Shared report normalization for audit-ready JSON, HTML and CSV output.

The enrichment stage already assigns identity, validation status and evidence
references. This module keeps the three report formats consistent by rebuilding
the validation summary from the findings, normalizing statuses and attaching
real, relative evidence links when the report output location is known.
"""

from __future__ import annotations

import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from scanner.validation.status import VALID_STATUSES, normalize_status
from scanner import __version__
from scanner.evidence.redaction import (
    REDACTED, SENSITIVE_HEADERS, SENSITIVE_KEYS, redact_text,
)

REPORT_SCHEMA = "vapt-audit/1.0"
CONFIDENCE_BANDS = (
    (80, "Strong"),
    (60, "Moderate"),
    (40, "Weak"),
    (0, "Insufficient"),
)


def confidence_band(score: Any) -> str:
    """Return a human-readable, deterministic confidence band."""
    try:
        value = int(score)
    except (TypeError, ValueError):
        value = 0
    for threshold, label in CONFIDENCE_BANDS:
        if value >= threshold:
            return label
    return "Insufficient"


def _copy_results(results: dict) -> dict:
    """Deep-copy and JSON-normalize results without mutating scan state."""
    return json.loads(json.dumps(results, default=str))


def _redact_report_data(value: Any, key: str = "", _depth: int = 0) -> Any:
    """Redact secrets from every serialized report field.

    Authorization booleans (``*_authorization``) are metadata, not credentials,
    so they are preserved; credential-bearing keys and values are never written.
    """
    if _depth > 14:
        return "...[DEPTH_LIMIT]"
    normalized_key = str(key).lower()
    sensitive = (
        normalized_key in SENSITIVE_HEADERS
        or bool(SENSITIVE_KEYS.search(normalized_key))
    ) and not normalized_key.endswith("_authorization")
    if sensitive:
        return REDACTED
    if isinstance(value, dict):
        return {
            str(k): _redact_report_data(v, str(k), _depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [_redact_report_data(v, key, _depth + 1) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value))


def _evidence_base(results: dict) -> Path:
    directory = str(results.get("evidence_directory") or "evidence")
    path = Path(directory)
    # relative_path values are relative to the evidence root, while
    # evidence_directory points at this scan's subdirectory.
    return path.parent if path.name else path


def _evidence_href(ref: dict, results: dict, output_path: Optional[Path]) -> str:
    candidate = str(ref.get("path") or "")
    path = Path(candidate) if candidate else None
    if path is None or not path.is_absolute():
        relative = str(ref.get("relative_path") or candidate)
        if relative:
            path = _evidence_base(results) / relative
    if path is None or not path.is_file():
        return ""
    if output_path is None:
        return str(path)
    return Path(os.path.relpath(path, output_path.parent)).as_posix()


def _augment_finding(finding: dict, results: dict, output_path: Optional[Path]) -> dict:
    finding["validation_status"] = normalize_status(finding.get("validation_status"))
    finding.setdefault("id", "")
    finding.setdefault("scan_id", results.get("scan_id", ""))
    finding.setdefault("evidence_refs", [])
    finding.setdefault("evidence_available", False)
    try:
        finding["confidence"] = max(0, min(100, int(finding.get("confidence", 0))))
    except (TypeError, ValueError):
        finding["confidence"] = 0
    finding["confidence_band"] = confidence_band(finding["confidence"])

    refs = finding.get("evidence_refs")
    if not isinstance(refs, list):
        refs = []
        finding["evidence_refs"] = refs
    for ref in refs:
        if isinstance(ref, dict):
            href = _evidence_href(ref, results, output_path)
            if href:
                ref["href"] = href

    finding["reportable"] = bool(finding.get("reportable"))
    return finding


def _validation_summary(findings: List[dict]) -> dict:
    counts = {status: 0 for status in sorted(VALID_STATUSES)}
    for finding in findings:
        status = finding.get("validation_status")
        if status in counts:
            counts[status] += 1
    return {
        "statuses": counts,
        "reportable": sum(1 for finding in findings if finding.get("reportable")),
        "confirmed": counts.get("CONFIRMED", 0),
        "needs_manual_verification": counts.get("NEEDS_MANUAL_VERIFICATION", 0),
        "false_positives": counts.get("FALSE_POSITIVE", 0),
    }


def _audit_section(results: dict, findings: List[dict]) -> dict:
    groups: Dict[str, List[dict]] = defaultdict(list)
    for finding in findings:
        key = str(finding.get("fingerprint") or finding.get("id") or "")
        groups[key].append(finding)

    duplicate_groups = []
    for fingerprint, group in groups.items():
        if len(group) < 2:
            continue
        primary = next(
            (row for row in group if not row.get("duplicate_of")), group[0]
        )
        duplicate_groups.append({
            "fingerprint": fingerprint,
            "primary_id": primary.get("id", ""),
            "finding_ids": [row.get("id", "") for row in group],
            "affected_urls": primary.get("affected_urls", []),
            "duplicate_count": len(group) - 1,
        })

    evidence_refs = [
        ref for finding in findings for ref in finding.get("evidence_refs", [])
        if isinstance(ref, dict)
    ]
    evidence_files = [ref for ref in evidence_refs if ref.get("href") or ref.get("path")]
    hashes = [str(ref.get("sha256", "")) for ref in evidence_files if ref.get("sha256")]

    return {
        "finding_count": len(findings),
        "duplicate_groups": duplicate_groups,
        "duplicate_finding_count": sum(g["duplicate_count"] for g in duplicate_groups),
        "evidence_reference_count": len(evidence_refs),
        "evidence_files_referenced": len(evidence_files),
        "unique_evidence_hashes": len(set(hashes)),
        "findings_without_evidence": [
            finding.get("id", "") for finding in findings
            if not finding.get("evidence_available")
        ],
        "confidence_bands": dict(Counter(
            finding.get("confidence_band", "Insufficient") for finding in findings
        )),
        "validation_statuses": sorted(VALID_STATUSES),
    }


def _label_list(value: Any) -> List[str]:
    """Normalize taxonomy references to stable display labels."""
    if value is None:
        return []
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    labels: List[str] = []
    for item in value:
        if isinstance(item, dict):
            label = item.get("name") or item.get("id") or item.get("title") or item.get("url")
        else:
            label = item
        if label:
            labels.append(str(label)[:120])
    return labels


def _taxonomy_summary(findings: List[dict]) -> dict:
    severity: Counter = Counter()
    categories: Counter = Counter()
    cwe: Counter = Counter()
    owasp: Counter = Counter()
    owasp_api: Counter = Counter()
    for finding in findings:
        severity[str(finding.get("severity", "info")).lower()] += 1
        categories[str(finding.get("category") or finding.get("type") or "uncategorized")] += 1
        for label in _label_list(finding.get("cwe")):
            cwe[label] += 1
        for label in _label_list(finding.get("owasp")):
            owasp[label] += 1
        for label in _label_list(finding.get("owasp_api")):
            owasp_api[label] += 1
    return {
        "severity_counts": dict(sorted(severity.items())),
        "category_counts": dict(sorted(categories.items())),
        "cwe_counts": dict(sorted(cwe.items())),
        "owasp_counts": dict(sorted(owasp.items())),
        "owasp_api_counts": dict(sorted(owasp_api.items())),
    }


def _affected_assets(data: dict, findings: List[dict]) -> List[str]:
    assets = set()
    for finding in findings:
        url = finding.get("url")
        if url:
            assets.add(str(url))
        for item in _label_list(finding.get("affected_urls")):
            assets.add(item)
    recon = data.get("recon")
    if isinstance(recon, dict):
        for url in recon.get("urls") or []:
            if isinstance(url, str) and url:
                assets.add(url)
    return sorted(assets)[:500]


def _executive_summary(data: dict, findings: List[dict]) -> dict:
    coverage = data.get("coverage") if isinstance(data.get("coverage"), dict) else {}
    stages = data.get("stage_execution") if isinstance(data.get("stage_execution"), dict) else {}
    validation = data.get("validation") if isinstance(data.get("validation"), dict) else {}
    taxonomy = _taxonomy_summary(findings)
    return {
        "target": data.get("target", ""),
        "scan_id": data.get("scan_id", ""),
        "profile": data.get("profile", ""),
        "master_mode": bool(data.get("all_mode")),
        "started_at": data.get("start_time"),
        "ended_at": data.get("end_time"),
        "duration_seconds": data.get("duration"),
        "finding_count": len(findings),
        "reportable_count": validation.get("reportable", 0),
        "confirmed_count": validation.get("confirmed", 0),
        "severity_counts": taxonomy["severity_counts"],
        "coverage_percent": coverage.get("percent", 0.0),
        "coverage_denominator": coverage.get("denominator", coverage.get("total", 0)),
        "covered": coverage.get("covered", 0),
        "partial": coverage.get("partial", 0),
        "skipped": coverage.get("skipped", 0),
        "failed": coverage.get("failed", 0),
        "not_applicable": coverage.get("not_applicable", 0),
        "stage_success": bool(stages.get("success", data.get("success", True))),
        "overall_success": bool(data.get("success", stages.get("success", True))),
        "scope": data.get("scope") or {"target": data.get("target", "")},
        "engagement": data.get("engagement") or {},
    }


LIMITATIONS = (
    "Only targets explicitly in scope and covered by written authorization were tested.",
    "-A/--all never grants authorization or enables intrusive, execution, AXFR, "
    "browser JS, authenticated browser or multi-user state-changing checks.",
    "DNSenum is intentionally excluded from active execution; its parser is offline-only.",
    "Cloud checks review only explicitly supplied local snapshots; no provider API is called.",
    "TLS findings reuse previously captured evidence via --tls-evidence or ctx._tls_cache; "
    "no duplicate handshake is performed.",
    "Nuclei infrastructure templates are limited to curated exposure and misconfiguration "
    "checks; brute, fuzz, dos and exploit tags are excluded.",
    "Missing optional tools are reported as SKIPPED with install hints, never as a pass.",
    "ASSIST, SOURCE and MANUAL checklist items require configuration, source access or "
    "human verification and are not represented as COVERED.",
    "Confidence measures evidence strength and is independent of severity; status-code "
    "changes alone never confirm authorization findings.",
    "Rate-limit observations are client-paced and never produce a CONFIRMED finding.",
    "Secrets, cookies, tokens, private keys and detected secret values are redacted from "
    "evidence, logs and reports.",
)


def prepare_report_data(
    results: dict, output_path: Optional[Path] = None
) -> dict:
    """Return a normalized copy of results ready for any report format."""
    data = _redact_report_data(_copy_results(results))
    for key, default in (
        ("recon", {}), ("errors", []), ("timeouts", []),
        ("skipped", []), ("tool_runs", []), ("findings", []),
    ):
        if not isinstance(data.get(key), type(default)):
            data[key] = default
    findings_raw = data.get("findings")
    findings: List[dict] = []
    if isinstance(findings_raw, list):
        findings = [
            _augment_finding(row, data, output_path)
            for row in findings_raw if isinstance(row, dict)
        ]

    for index, finding in enumerate(findings, 1):
        if not finding.get("id"):
            finding["id"] = f"VAPT-{index:04d}"

    data["findings"] = findings
    data["validation"] = _validation_summary(findings)
    data["report_schema"] = REPORT_SCHEMA
    data["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    data["report"] = {
        "schema": REPORT_SCHEMA,
        "generated_at": data["generated_at"],
        "validation_statuses": sorted(VALID_STATUSES),
        "confidence_scale": {
            "min": 0,
            "max": 100,
            "meaning": "Evidence strength; independent of severity.",
        },
        "evidence_policy": (
            "Finding links point to preserved artifacts. Missing evidence is "
            "reported as missing, never converted into a false positive."
        ),
        "output": str(output_path) if output_path else None,
    }
    data["audit"] = _audit_section(data, findings)

    # v1.6.0 master-report additions. Every value is additive: older consumers
    # keep the existing top-level fields, schema and finding columns.
    validation = _validation_summary(findings)
    taxonomy = _taxonomy_summary(findings)
    data["executive_summary"] = _executive_summary(data, findings)
    data["scan_configuration"] = (
        data.get("scan_config") if isinstance(data.get("scan_config"), dict) else {}
    )
    data["modules"] = {
        "stage_execution": data.get("stage_execution") or {},
        "execution_plan": data.get("execution_plan") or [],
        "check_executions": data.get("check_executions") or [],
    }
    data["tool_versions"] = {
        "scanner_version": __version__,
        "tools": data.get("tools") or [],
        "dependencies": data.get("dependencies") or {},
    }
    data["validation_categories"] = {
        "statuses": validation["statuses"],
        "reportable": validation["reportable"],
        "confirmed": validation["confirmed"],
        "needs_manual_verification": validation["needs_manual_verification"],
        "false_positives": validation["false_positives"],
        "categories": taxonomy["category_counts"],
        "confidence_bands": dict(Counter(
            finding.get("confidence_band", "Insufficient") for finding in findings
        )),
    }
    data["taxonomy"] = taxonomy
    data["affected_assets"] = _affected_assets(data, findings)
    data["evidence_verification"] = {
        "integrity": data.get("evidence_integrity") or {},
        "manifest": data.get("evidence") or {},
        "audit": data["audit"],
        "policy": (
            "Evidence files carry SHA-256 values captured at write time. Re-hash "
            "artifacts before relying on them for closure decisions."
        ),
    }
    data["limitations"] = list(LIMITATIONS)
    return data
