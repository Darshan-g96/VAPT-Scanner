"""Correlate Nmap/NSE results into audit-ready findings.

SECURITY: An NSE script 'match' is NOT a confirmed vulnerability. Scripts
often report potential issues based on banners or version strings. Findings
from NSE output default to NEEDS_MANUAL_VERIFICATION and are only upgraded to
CONFIRMED when the script output contains explicit, unambiguous proof markers.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from scanner.nmap.parser import HostResult, PortResult, ScanResult, ScriptResult
from scanner.nmap.scripts import SCRIPT_CATALOG
from scanner.validation.status import (
    CONFIRMED, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
)

# Strong proof markers: the script explicitly states a confirmed condition.
# Weak markers only indicate a version/banner match and require manual review.
STRONG_PROOF = re.compile(
    r"\b(vulnerable|exploitable|confirmed|pwned|ms17-010|heartbleed|"
    r"cve-\d{4}-\d+\s*:?\s*(vulnerable|confirmed))\b",
    re.IGNORECASE,
)
WEAK_PROOF = re.compile(
    r"\b(possibly vulnerable|potential|version|appears|maybe|likely|"
    r"affected|outdated|unpatched)\b",
    re.IGNORECASE,
)

# CVE/CWE extraction only from explicit IDs in the script output.
CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,})\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)

# Categories that are informational observations, not vulnerability claims.
INFO_CATEGORIES = frozenset({"discovery", "dns", "snmp"})


def proof_level(script_output: str) -> str:
    """Return 'strong', 'weak', or 'none' for NSE script output.

    Weak markers take precedence: a script saying 'possibly vulnerable' is
    always a weak signal, even though it contains the word 'vulnerable'.
    """
    text = script_output or ""
    if WEAK_PROOF.search(text):
        return "weak"
    if STRONG_PROOF.search(text):
        return "strong"
    return "none"


def validation_status_for(script_output: str, *, category: str = "") -> str:
    """Choose a validation status without over-claiming."""
    if category in INFO_CATEGORIES:
        return NOT_TESTED
    level = proof_level(script_output)
    if level == "strong":
        return CONFIRMED
    if level == "weak":
        return NEEDS_MANUAL_VERIFICATION
    return NEEDS_MANUAL_VERIFICATION  # Script output alone is never CONFIRMED.


def severity_for(script: ScriptResult, category: str) -> str:
    """Conservative severity derived from the curated script category."""
    if category == "vuln":
        return "high"
    if category == "auth":
        return "medium"
    if category == "ssl":
        return "medium"
    if category == "dos":
        return "medium"
    if category in INFO_CATEGORIES:
        return "info"
    return "info"


def extract_references(text: str) -> Tuple[List[str], List[str]]:
    """Return (cves, cwes) found verbatim in script output."""
    cves = [f"CVE-{m.group(1)}-{m.group(2)}" for m in CVE_RE.finditer(text)]
    cwes = [f"CWE-{m.group(1)}" for m in CWE_RE.finditer(text)]
    return sorted(set(cves)), sorted(set(cwes))


def script_finding(host: HostResult, port: Optional[PortResult],
                   script: ScriptResult, *, artifact_path: str = "",
                   scan_id: str = "") -> Dict[str, Any]:
    """Build one finding with complete network context and honest validation."""
    spec = SCRIPT_CATALOG.get(script.id)
    category = spec.category if spec else ""
    cwe_ids = list(spec.cwe) if spec else []
    status = validation_status_for(script.output, category=category)
    cves, cwes = extract_references(script.output)
    for cwe in cwes:
        try:
            value = int(cwe.split("-", 1)[1])
            if value not in cwe_ids:
                cwe_ids.append(value)
        except (ValueError, IndexError):
            pass

    target = f"{host.address}:{port.port}" if port else host.address
    name = f"NSE {script.id}"
    if port:
        name += f" on {port.protocol}/{port.port}"

    description_parts = [f"Nmap NSE script '{script.id}' produced output on {target}."]
    if spec:
        description_parts.append(spec.behavior)
    description_parts.append(f"Script output: {script.output[:500]}")

    severity = severity_for(script, category)
    if severity == "info":
        validation = NOT_TESTED
    else:
        validation = status

    return {
        "type": "nse_script",
        "name": name,
        "severity": severity,
        "description": " ".join(description_parts)[:1500],
        "url": target,
        "host": host.address,
        "hostnames": list(host.hostnames),
        "port": port.port if port else None,
        "protocol": port.protocol if port else "",
        "service": port.service if port else "",
        "version": port.version if port else "",
        "script_id": script.id,
        "script_output": script.output[:2000],
        "validation_status": validation,
        "confidence": 85 if validation == CONFIRMED else 55,
        "category": category or "misconfiguration",
        "cwe": [f"CWE-{c}" for c in sorted(cwe_ids)],
        "cves": cves,
        "tool": "nmap",
        "scan_id": scan_id,
        "evidence_refs": [{
            "path": artifact_path,
            "relative_path": artifact_path,
            "file_name": artifact_path.rsplit("/", 1)[-1] if artifact_path else "",
            "kind": "nmap",
            "description": f"Nmap NSE evidence for {script.id}",
            "sha256": "",
        }] if artifact_path else [],
        "remediation": _remediation(category, script.id),
        "technical_proof": script.output[:1000],
        "evidence_available": bool(artifact_path),
        "source": "nmap_nse",
    }


def _remediation(category: str, script_id: str) -> str:
    if category == "ssl":
        return "Disable deprecated TLS versions and weak ciphers; deploy a valid, strong certificate."
    if category == "auth":
        return "Enforce strong authentication, rate-limit login attempts, and disable legacy protocols."
    if category == "vuln":
        return f"Patch the affected service immediately and verify that '{script_id}' no longer reports the issue."
    if category == "dos":
        return "Apply vendor mitigations and rate-limit or reject malformed requests."
    return "Review the NSE script output and remediate the reported configuration issue."


def correlate_scan(scan: ScanResult, *, artifact_path: str = "",
                   scan_id: str = "") -> List[Dict[str, Any]]:
    """Convert all NSE script outputs into validated findings."""
    findings: List[Dict[str, Any]] = []
    for host, port, script in scan.all_scripts():
        findings.append(script_finding(
            host, port, script, artifact_path=artifact_path, scan_id=scan_id
        ))
    return findings


def correlate_host_inventory(scan: ScanResult, *, scan_id: str = "") -> List[Dict[str, Any]]:
    """Build informational inventory findings for hosts, ports and OS guesses."""
    findings: List[Dict[str, Any]] = []
    for host in scan.hosts:
        if host.os_guesses:
            guess = max(host.os_guesses, key=lambda o: o.accuracy)
            findings.append({
                "type": "nse_os_guess",
                "name": f"OS fingerprint: {host.address}",
                "severity": "info",
                "description": (
                    f"Nmap OS fingerprint for {host.address}: {guess.name} "
                    f"(accuracy {guess.accuracy}%)."
                ),
                "url": host.address,
                "host": host.address,
                "validation_status": NOT_TESTED,
                "confidence": 60,
                "tool": "nmap",
                "scan_id": scan_id,
                "source": "nmap_nse_inventory",
            })
        for port in host.ports:
            if port.state != "open":
                continue
            findings.append({
                "type": "nse_service",
                "name": f"Open port {port.protocol}/{port.port} on {host.address}",
                "severity": "info",
                "description": (
                    f"Nmap discovered {port.protocol}/{port.port} open on {host.address} "
                    f"running {port.service or 'unknown'} {port.version}".strip()
                ),
                "url": f"{host.address}:{port.port}",
                "host": host.address,
                "port": port.port,
                "protocol": port.protocol,
                "service": port.service,
                "version": port.version,
                "validation_status": NOT_TESTED,
                "confidence": 90,
                "tool": "nmap",
                "scan_id": scan_id,
                "source": "nmap_nse_inventory",
            })
    return findings
