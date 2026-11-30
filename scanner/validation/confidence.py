"""Deterministic 0-100 evidence confidence scoring (independent of severity)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

KNOWN_TOOLS = frozenset({
    "nuclei", "sqlmap", "dalfox", "commix", "tplmap", "ffuf", "whatweb",
    "wafw00f", "subfinder", "testssl", "gitleaks", "trivy", "pip-audit",
    "playwright", "katana", "nmap", "schemathesis", "zap",
})


def score_confidence(
    finding: Dict[str, Any],
    snapshot: Optional[Any],
    exchange_count: int,
    tool_artifacts: List[str],
) -> Tuple[int, List[str]]:
    """Return a deterministic confidence score and the reasons behind it."""
    score = 0
    reasons: List[str] = []

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        reasons.append(f"+{points} {reason}")

    refs = finding.get("evidence_refs") or []
    if refs:
        add(20, f"{len(refs)} real evidence artifact reference(s)")
    else:
        reasons.append("+0 no evidence artifact reference")

    if snapshot is not None:
        add(10, "captured request/response snapshot for the finding URL")
    else:
        reasons.append("+0 no captured request/response for the finding URL")

    if finding.get("technical_proof"):
        add(15, "technical proof recorded")
    else:
        reasons.append("+0 no technical proof recorded")

    if finding.get("payload") or finding.get("test_value") or finding.get("original_value"):
        add(10, "payload or test value preserved")
    else:
        reasons.append("+0 no payload/test value preserved")

    baseline = finding.get("baseline_comparison") or {}
    if isinstance(baseline, dict) and baseline.get("compared"):
        add(15, "baseline/test comparison recorded")
    else:
        reasons.append("+0 no baseline/test comparison")

    if finding.get("reproduction", {}).get("steps"):
        add(5, "safe reproduction steps recorded")
    else:
        reasons.append("+0 no reproduction steps")

    tool = str(finding.get("tool", "")).lower()
    if tool in KNOWN_TOOLS and tool_artifacts:
        add(10, f"raw output preserved for {tool}")
    elif tool in KNOWN_TOOLS:
        reasons.append("+0 tool output not preserved as an artifact")
    else:
        reasons.append("+0 no corroborating external tool output")

    if finding.get("detected_at"):
        add(5, "detection timestamp recorded")
    else:
        reasons.append("+0 no detection timestamp")

    if finding.get("auth_context") is not None:
        add(5, "sanitized authentication context recorded")
    else:
        reasons.append("+0 no authentication context")

    if finding.get("category") and finding.get("category") != "misconfiguration":
        add(5, "taxonomy category identified")
    else:
        reasons.append("+0 no specific taxonomy category")

    if exchange_count >= 2:
        add(5, f"{exchange_count} exchanges captured for the affected URL")
    else:
        reasons.append("+0 no repeat exchange for correlation")

    return min(100, max(0, score)), reasons
