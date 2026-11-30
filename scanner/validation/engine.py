"""Central post-collection enrichment stage."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from scanner.evidence.redaction import redact_mapping, redact_text
from scanner.evidence.store import utc_now
from scanner.validation.confidence import score_confidence
from scanner.validation.correlation import correlate
from scanner.validation.cvss import build_cvss
from scanner.validation.reproduction import build_reproduction
from scanner.validation.status import (
    FALSE_POSITIVE, INCONCLUSIVE, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
    normalize_status,
)
from scanner.validation.taxonomy import categorize, taxonomy_for
from scanner.validation.validators import REMEDIATION, ROOT_CAUSE, validate

_STATUS_PAIR = re.compile(r"\b(\d{3})\b[^\d]{1,20}\b(\d{3})\b")
_SIZE_PAIR = re.compile(r"(?:Baseline|baseline)[^0-9]{0,20}(\d+)[^\d]{1,30}(?:Test|test)[^0-9]{0,20}(\d+)")


def _baseline(finding: Dict[str, Any], snapshot: Optional[Any]) -> Dict[str, Any]:
    baseline: Dict[str, Any] = {
        "compared": False,
        "baseline_status": finding.get("baseline_status"),
        "test_status": finding.get("test_status") or (snapshot.status_code if snapshot else None),
        "baseline_size": finding.get("baseline_length") or finding.get("baseline_len"),
        "test_size": finding.get("test_length") or finding.get("test_len"),
        "source": "finding fields",
        "changed": False,
    }
    evidence = str(finding.get("evidence", ""))
    if baseline["baseline_status"] is None:
        match = _STATUS_PAIR.search(evidence)
        if match:
            baseline["baseline_status"], baseline["test_status"] = int(match.group(1)), int(match.group(2))
            baseline["source"] = "status pair in evidence"
    if baseline["baseline_size"] is None:
        match = _SIZE_PAIR.search(evidence)
        if match:
            baseline["baseline_size"], baseline["test_size"] = int(match.group(1)), int(match.group(2))
            baseline["source"] = "byte-length pair in evidence"
    if finding.get("original_value") is not None and finding.get("test_value") is not None:
        baseline["baseline_value"] = str(finding["original_value"])
        baseline["test_value"] = str(finding["test_value"])
        baseline["changed"] = baseline["baseline_value"] != baseline["test_value"]
        baseline["source"] = "original/test parameter values"

    compared = any([
        baseline["baseline_status"] is not None,
        baseline["baseline_size"] is not None,
        baseline.get("baseline_value") is not None,
    ])
    baseline["compared"] = compared
    if baseline["baseline_status"] is not None and baseline["test_status"] is not None:
        baseline["changed"] = baseline["changed"] or baseline["baseline_status"] != baseline["test_status"]
    if baseline["baseline_size"] is not None and baseline["test_size"] is not None:
        baseline["changed"] = baseline["changed"] or baseline["baseline_size"] != baseline["test_size"]
    return baseline


def _ref_from_relative(base: Path, relative: str, kind: str) -> Optional[Dict[str, str]]:
    path = base / relative
    if not path.is_file():
        return None
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "path": str(path),
        "relative_path": relative,
        "file_name": path.name,
        "directory": str(path.parent),
        "kind": kind,
        "description": "Captured exchange or tool output referenced by this finding",
        "sha256": digest,
        "bytes": path.stat().st_size,
    }


def _tool_artifacts(ctx: Any, tool: str) -> List[str]:
    name = str(tool or "").lower()
    if not name or name == "scanner":
        return []
    return [path for path in ctx.tool_artifacts if name in Path(path).name.lower()]


def _retest(status: str) -> Dict[str, Any]:
    return {
        "required_for_closure": status in {
            NEEDS_MANUAL_VERIFICATION, INCONCLUSIVE, FALSE_POSITIVE,
        },
        "recommended_after_remediation": status != NOT_TESTED,
        "guidance": (
            "Re-run the captured reproduction in an authorized test session and compare "
            "with the preserved baseline before changing the validation status."
        ),
    }


def enrich_findings(
    findings: List[Dict[str, Any]], ctx: Any, scan_id: str, config: Any,
) -> List[Dict[str, Any]]:
    """Attach IDs, evidence, validation, scoring, taxonomy and correlation."""
    enriched: List[Dict[str, Any]] = []
    base = ctx.evidence.base if ctx.evidence is not None else Path("evidence").resolve()

    for index, original in enumerate(findings, 1):
        finding: Dict[str, Any] = dict(original)
        finding_id = str(finding.get("id") or f"VAPT-{index:04d}")
        finding["id"] = finding_id
        finding["detection_id"] = str(
            finding.get("detection_id") or finding.get("check_id") or finding_id
        )
        finding["scan_id"] = scan_id
        finding["detected_at"] = finding.get("detected_at") or utc_now()
        finding["updated_at"] = utc_now()
        finding["category"] = categorize(finding)
        finding["auth_context"] = ctx.auth_context_label()
        finding["affected_urls"] = [finding["url"]] if finding.get("url") else []
        finding["payloads"] = [
            value for value in [
                finding.get("payload"), finding.get("test_value"), finding.get("original_value")
            ] if value not in (None, "")
        ]

        payload = str(finding.get("payload") or finding.get("test_value") or "")
        snapshot = ctx.fingerprints.best_match(str(finding.get("url", "")), payload)
        same_url = [
            s for s in ctx.fingerprints.snapshots
            if s.url.split("?")[0] == str(finding.get("url", "")).split("?")[0]
        ]
        tool_paths = _tool_artifacts(ctx, finding.get("tool"))
        tool_name = str(finding.get("tool") or "").lower()
        finding["tool_runs"] = [
            row for row in getattr(ctx, "tool_runs", [])
            if tool_name and str(row.get("tool", "")).lower() == tool_name
        ] if tool_name and tool_name != "scanner" else []
        baseline = _baseline(finding, snapshot)

        refs: List[Dict[str, str]] = []
        seen_refs = set()

        def add_ref(ref: Optional[Dict[str, str]]) -> None:
            relative = ref.get("relative_path") if ref else ""
            if relative and relative not in seen_refs:
                seen_refs.add(relative)
                refs.append(ref)

        # Checks such as DNS/NSE supply real artifact references directly.
        # Preserve them instead of discarding check-specific evidence.
        for supplied in (finding.get("evidence_refs") or []):
            add_ref(supplied)
        supplied_evidence = bool(refs)
        if ctx.evidence is not None:
            for exchange in ctx.exchanges:
                if snapshot is not None and exchange.snapshot.fingerprint == snapshot.fingerprint:
                    add_ref(_ref_from_relative(base, exchange.artifact, "http"))
            for relative in tool_paths:
                add_ref(_ref_from_relative(base, relative, "tool"))
        finding["evidence_refs"] = refs
        finding["baseline_comparison"] = baseline

        result = validate(
            finding, finding["category"], snapshot, ctx.fingerprints,
            baseline, bool(tool_paths) or supplied_evidence,
        )
        finding["validation_status"] = normalize_status(result["validation_status"])
        finding["technical_proof"] = redact_text(result["technical_proof"], limit=500)
        finding["technical_impact"] = result["technical_impact"]
        finding["root_cause"] = ROOT_CAUSE.get(
            finding["category"], ROOT_CAUSE["misconfiguration"]
        )
        finding["remediation"] = redact_text(
            str(finding.get("recommendation") or REMEDIATION.get(
                finding["category"], "Review the configuration and apply the vendor-recommended hardening."
            )),
            limit=500,
        )
        finding["contradictions"] = result["contradictions"]
        finding["missing_evidence"] = result["missing_evidence"]
        finding["taxonomy"] = taxonomy_for(finding["category"])
        finding["reproduction"] = build_reproduction(finding)
        finding["cvss"] = build_cvss(finding, finding["category"], finding["validation_status"])
        finding["retest"] = _retest(finding["validation_status"])

        score, reasons = score_confidence(
            finding, snapshot, len(same_url), tool_paths
        )
        finding["confidence"] = score
        finding["confidence_reasons"] = reasons
        finding["reportable"] = score >= int(getattr(config, "min_confidence", 0) or 0)
        finding["evidence_location"] = (
            str(ctx.evidence.directory / "findings" / f"{finding_id}.json")
            if ctx.evidence is not None else ""
        )
        enriched.append(finding)

    correlate(enriched)

    if ctx.evidence is not None:
        for finding in enriched:
            referenced = [
                ref["relative_path"] for ref in finding.get("evidence_refs", [])
                if ref.get("relative_path")
            ]
            refs = ctx.evidence.write_finding(
                finding["id"], redact_mapping(finding), referenced=referenced
            ) or []
            finding["evidence_refs"] = refs
            main = next((ref for ref in refs if ref.get("kind") == "finding"), None)
            if main:
                finding["evidence_location"] = main["relative_path"]
            finding["evidence_available"] = bool(refs) and all(
                Path(ref["path"]).is_file() for ref in refs
            )
    else:
        for finding in enriched:
            finding["evidence_available"] = False

    return enriched
