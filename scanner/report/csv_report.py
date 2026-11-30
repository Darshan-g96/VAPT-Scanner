"""Spreadsheet-friendly audit export for normalized scan findings."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List

from scanner.report.common import prepare_report_data

CSV_COLUMNS = (
    "scan_id",
    "finding_id",
    "detection_id",
    "validation_status",
    "reportable",
    "severity",
    "category",
    "type",
    "name",
    "description",
    "url",
    "affected_urls",
    "parameter",
    "payloads",
    "detected_at",
    "updated_at",
    "auth_context",
    "confidence",
    "confidence_band",
    "cvss_base_score",
    "cvss_qualitative",
    "cvss_vector",
    "cvss_provisional",
    "cwe",
    "owasp",
    "wstg",
    "cheat_sheets",
    "owasp_api",
    "api_operation_id",
    "api_roles_compared",
    "api_state_verified",
    "infra_provider",
    "infra_host",
    "infra_port",
    "infra_service",
    "infra_indicator_count",
    "infra_source",
    "root_cause",
    "technical_proof",
    "technical_impact",
    "scanner_evidence",
    "baseline_comparison",
    "contradictions",
    "missing_evidence",
    "reproduction_steps",
    "reproduction_curl",
    "reproduction_burp",
    "reproduction_expected",
    "reproduction_actual",
    "reproduction_cleanup",
    "evidence_location",
    "evidence_refs",
    "evidence_sha256",
    "duplicate_of",
    "duplicate_count",
    "related_findings",
    "original_detection_ids",
    "remediation",
    "retest_required",
    "recon_url_count",
    "recon_endpoint_count",
    "dns_subdomain_count",
    "tool_run_count",
    "error_count",
    "timeout_count",
    "skipped_count",
    "finding_tool_runs",
    "executive_summary",
    "scope",
    "scan_configuration",
    "module_stages",
    "tool_versions",
    "coverage_summary",
    "validation_categories",
    "severity_owasp_cwe_mapping",
    "affected_assets",
    "evidence_verification",
    "limitations",
)


def _string(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return str(value)


def _join_refs(value: Any) -> tuple[str, str]:
    paths: List[str] = []
    hashes: List[str] = []
    if isinstance(value, list):
        for ref in value:
            if not isinstance(ref, dict):
                continue
            path = str(ref.get("relative_path") or ref.get("href") or ref.get("path") or "")
            digest = str(ref.get("sha256") or "")
            if path and path not in paths:
                paths.append(path)
            if digest and digest not in hashes:
                hashes.append(digest)
    return "; ".join(paths), "; ".join(hashes)


def _cell(value: Any) -> str:
    """Return a spreadsheet-safe string (no accidental formula execution)."""
    text = _string(value)
    if text[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text


def finding_csv_row(finding: Dict[str, Any], results: Dict[str, Any] | None = None) -> Dict[str, str]:
    """Flatten one enriched finding into stable audit columns."""
    results = results or {}
    recon = results.get("recon") if isinstance(results.get("recon"), dict) else {}
    dns = recon.get("dns") if isinstance(recon.get("dns"), dict) else {}
    subs = dns.get("subdomains") or []
    cvss = finding.get("cvss") if isinstance(finding.get("cvss"), dict) else {}
    taxonomy = finding.get("taxonomy") if isinstance(finding.get("taxonomy"), dict) else {}
    reproduction = (
        finding.get("reproduction")
        if isinstance(finding.get("reproduction"), dict) else {}
    )
    baseline = (
        finding.get("baseline_comparison")
        if isinstance(finding.get("baseline_comparison"), dict) else {}
    )
    retest = finding.get("retest") if isinstance(finding.get("retest"), dict) else {}
    refs, hashes = _join_refs(finding.get("evidence_refs"))

    def names(group: str) -> str:
        items = taxonomy.get(group, [])
        if not isinstance(items, list):
            return _string(items)
        return "; ".join(
            str(item.get("name", "")) if isinstance(item, dict) else str(item)
            for item in items
        )

    row = {
        "scan_id": finding.get("scan_id", ""),
        "finding_id": finding.get("id", ""),
        "detection_id": finding.get("detection_id", ""),
        "validation_status": finding.get("validation_status", ""),
        "reportable": str(bool(finding.get("reportable"))).lower(),
        "severity": finding.get("severity", ""),
        "category": finding.get("category", ""),
        "type": finding.get("type", ""),
        "name": finding.get("name", ""),
        "description": finding.get("description", ""),
        "url": finding.get("url", ""),
        "affected_urls": _string(finding.get("affected_urls", [])),
        "parameter": finding.get("parameter", ""),
        "payloads": _string(finding.get("payloads", [])),
        "detected_at": finding.get("detected_at", ""),
        "updated_at": finding.get("updated_at", ""),
        "auth_context": finding.get("auth_context", ""),
        "confidence": finding.get("confidence", 0),
        "confidence_band": finding.get("confidence_band", ""),
        "cvss_base_score": cvss.get("base_score", ""),
        "cvss_qualitative": cvss.get("qualitative", ""),
        "cvss_vector": cvss.get("vector", ""),
        "cvss_provisional": str(bool(cvss.get("provisional"))).lower(),
        "cwe": names("cwe"),
        "owasp": names("owasp"),
        "wstg": names("wstg"),
        "cheat_sheets": names("cheat_sheets"),
        "owasp_api": _string(finding.get("owasp_api", [])),
        "api_operation_id": finding.get("operation_id", ""),
        "api_roles_compared": _string(finding.get("roles_compared", [])),
        "api_state_verified": str(bool(finding.get("state_verified"))).lower(),
        "infra_provider": finding.get("cloud_provider", ""),
        "infra_host": finding.get("host", ""),
        "infra_port": finding.get("port", ""),
        "infra_service": finding.get("service", ""),
        "infra_indicator_count": finding.get("indicator_count", ""),
        "infra_source": finding.get("source", ""),
        "root_cause": finding.get("root_cause", ""),
        "technical_proof": finding.get("technical_proof", ""),
        "technical_impact": finding.get("technical_impact", ""),
        "scanner_evidence": finding.get("evidence", ""),
        "baseline_comparison": _string(baseline),
        "contradictions": _string(finding.get("contradictions", [])),
        "missing_evidence": _string(finding.get("missing_evidence", [])),
        "reproduction_steps": _string(reproduction.get("steps", [])),
        "reproduction_curl": reproduction.get("curl", ""),
        "reproduction_burp": reproduction.get("burp", ""),
        "reproduction_expected": reproduction.get("expected", ""),
        "reproduction_actual": reproduction.get("actual", ""),
        "reproduction_cleanup": reproduction.get("cleanup", ""),
        "evidence_location": finding.get("evidence_location", ""),
        "evidence_refs": refs,
        "evidence_sha256": hashes,
        "duplicate_of": finding.get("duplicate_of") or "",
        "duplicate_count": finding.get("duplicate_count", 0),
        "related_findings": _string(finding.get("related_findings", [])),
        "original_detection_ids": _string(finding.get("original_detection_ids", [])),
        "remediation": finding.get("remediation", ""),
        "retest_required": str(bool(retest.get("required_for_closure"))).lower(),
        "recon_url_count": len(recon.get("urls") or []) if isinstance(recon, dict) else 0,
        "recon_endpoint_count": len(recon.get("endpoints") or []) if isinstance(recon, dict) else 0,
        "dns_subdomain_count": len(subs),
        "tool_run_count": len(results.get("tool_runs") or []),
        "error_count": len(results.get("errors") or []),
        "timeout_count": len(results.get("timeouts") or []),
        "skipped_count": len(results.get("skipped") or []),
        "finding_tool_runs": _string(finding.get("tool_runs") or []),
        "executive_summary": _string(results.get("executive_summary") or {}),
        "scope": _string(results.get("scope") or {}),
        "scan_configuration": _string(results.get("scan_configuration") or {}),
        "module_stages": _string((results.get("modules") or {}).get("stage_execution") or {}),
        "tool_versions": _string(results.get("tool_versions") or {}),
        "coverage_summary": _string(results.get("coverage") or {}),
        "validation_categories": _string(results.get("validation_categories") or {}),
        "severity_owasp_cwe_mapping": _string(results.get("taxonomy") or {}),
        "affected_assets": _string(results.get("affected_assets") or []),
        "evidence_verification": _string(results.get("evidence_verification") or {}),
        "limitations": _string(results.get("limitations") or []),
    }
    return {column: _cell(row.get(column, "")) for column in CSV_COLUMNS}


def write_csv_report(results: dict, output_path: Path) -> None:
    """Write one row per finding with consistent audit fields."""
    data = prepare_report_data(results, output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=list(CSV_COLUMNS), extrasaction="ignore",
            lineterminator="\n",
        )
        writer.writeheader()
        for finding in data.get("findings", []):
            writer.writerow(finding_csv_row(finding, data))
