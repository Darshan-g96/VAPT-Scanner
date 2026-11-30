"""Finding fingerprinting and duplicate/correlation management."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any, Dict, List
from urllib.parse import urlsplit

from scanner.evidence.redaction import redact_text
from scanner.evidence.fingerprint import normalize_body

_NOISE = re.compile(r"[^a-z0-9]+")


def finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Stable fingerprint used only for correlation, never for proof."""
    url = str(finding.get("url", ""))
    try:
        parts = urlsplit(url)
        location = f"{parts.scheme}://{parts.netloc}{parts.path}"
    except Exception:
        location = redact_text(url, limit=200)
    payload = str(finding.get("payload") or finding.get("test_value") or "")
    evidence = normalize_body(str(finding.get("evidence", ""))[:300])
    core = "|".join([
        str(finding.get("category", "")),
        str(finding.get("type", "")).lower(),
        location.lower(),
        str(finding.get("parameter", "")).lower(),
        payload[:120],
        evidence[:120],
    ])
    return hashlib.sha256(core.encode("utf-8", errors="replace")).hexdigest()


def _unique(values: List[Any]) -> List[Any]:
    seen = set()
    result = []
    for value in values:
        key = str(value)
        if value is not None and key not in seen:
            seen.add(key)
            result.append(value)
    return result


def correlate(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Annotate duplicates while preserving every affected URL and source ID."""
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        finding["fingerprint"] = finding_fingerprint(finding)
        groups[finding["fingerprint"]].append(finding)

    for group in groups.values():
        group.sort(key=lambda f: (
            -int(f.get("confidence", 0)),
            str(f.get("detected_at", "")),
            str(f.get("id", "")),
        ))
        primary = group[0]
        primary["affected_urls"] = _unique([
            str(f.get("url")) for f in group if f.get("url")
        ])
        primary["original_detection_ids"] = _unique([
            f.get("detection_id") or f.get("check_id") or f.get("id") for f in group
        ])
        primary["source_findings"] = _unique([
            {
                "id": f.get("id"),
                "type": f.get("type"),
                "check_id": f.get("check_id"),
                "checklist_id": f.get("checklist_id"),
                "tool": f.get("tool"),
            }
            for f in group
        ])
        primary["checklist_ids"] = _unique([
            f.get("checklist_id") for f in group if f.get("checklist_id") is not None
        ])
        primary["evidence_refs"] = _unique(primary.get("evidence_refs", []) + [
            ref for f in group[1:] for ref in f.get("evidence_refs", [])
        ])
        primary["related_findings"] = [f["id"] for f in group[1:] if f.get("id")]
        primary["duplicate_count"] = len(group) - 1
        primary["duplicate_of"] = None

        for duplicate in group[1:]:
            duplicate["duplicate_of"] = primary.get("id")
            duplicate["related_findings"] = [primary.get("id")] + [
                f["id"] for f in group if f is not duplicate and f.get("id")
            ]
            duplicate["affected_urls"] = _unique([
                str(f.get("url")) for f in group if f.get("url")
            ])
            duplicate["original_detection_ids"] = _unique([
                f.get("detection_id") or f.get("check_id") or f.get("id") for f in group
            ])
    return findings
