"""Email domain security: SPF, DMARC, and DKIM assessment.

DKIM is never reported as missing merely because common selectors were not
found. Without configured selectors, evidence is explicitly unavailable.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from scanner.dns.records import RecordSet, normalize_domain
from scanner.validation.status import (
    CONFIRMED, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
)

SPF_RE = re.compile(r"^v=spf1\b", re.IGNORECASE)
DMARC_TAG_RE = re.compile(r"(?:^|;)\s*([a-zA-Z])\s*=\s*([^;\s]+)")
SPF_ALL_RE = re.compile(r"(?:^|\s)([+\-~?])all\b", re.IGNORECASE)


def _txt_values(records: RecordSet, name: str) -> List[str]:
    base = normalize_domain(name)
    values = []
    for record in records.by_type("TXT"):
        if normalize_domain(record.name) == base:
            values.append(record.value.strip().strip('"'))
    return values


def spf_findings(records: RecordSet, domain: str) -> List[Dict[str, Any]]:
    base = normalize_domain(domain)
    values = _txt_values(records, base)
    spf = [v for v in values if SPF_RE.match(v)]
    findings: List[Dict[str, Any]] = []
    if not spf:
        findings.append({
            "type": "spf_missing", "name": f"SPF record not observed for {base}",
            "severity": "medium",
            "description": "No SPF TXT record was observed. This may indicate missing email authentication "
                           "or incomplete DNS enumeration.",
            "affected_dns_record": f"{base} TXT", "url": base,
            "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 55,
            "tool": "dns", "remediation": "Publish an SPF TXT record listing authorized mail senders.",
        })
        return findings

    record = spf[0]
    findings.append({
        "type": "spf_present", "name": f"SPF record observed for {base}",
        "severity": "info", "description": f"SPF record: {record[:300]}",
        "affected_dns_record": f"{base} TXT", "url": base,
        "validation_status": NOT_TESTED, "confidence": 90,
        "tool": "dns", "remediation": "Keep the SPF record accurate and within the 10-DNS-lookup limit.",
    })

    match = SPF_ALL_RE.search(record)
    if match:
        qualifier = match.group(1)
        if qualifier in ("+", "?"):
            findings.append({
                "type": "spf_permissive", "name": f"Overly permissive SPF policy for {base}",
                "severity": "high",
                "description": f"SPF ends with '{qualifier}all', which does not fail unauthorized senders.",
                "affected_dns_record": f"{base} TXT", "url": base,
                "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 80,
                "tool": "dns", "remediation": "Use '-all' (fail) or '~all' (softfail) after listing authorized senders.",
            })
        elif qualifier == "~":
            findings.append({
                "type": "spf_softfail", "name": f"SPF softfail policy for {base}",
                "severity": "low",
                "description": "SPF uses '~all' (softfail), which may not reject unauthorized senders.",
                "affected_dns_record": f"{base} TXT", "url": base,
                "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 70,
                "tool": "dns", "remediation": "Consider moving to '-all' after validating legitimate mail flows.",
            })
    return findings


def dmarc_findings(records: RecordSet, domain: str) -> List[Dict[str, Any]]:
    base = normalize_domain(domain)
    dmarc_name = f"_dmarc.{base}"
    values = _txt_values(records, dmarc_name)
    dmarc = [v for v in values if v.lower().startswith("v=dmarc1")]
    findings: List[Dict[str, Any]] = []
    if not dmarc:
        findings.append({
            "type": "dmarc_missing", "name": f"DMARC record not observed for {base}",
            "severity": "medium",
            "description": "No DMARC TXT record was observed at _dmarc. It may be absent or not captured by "
                           "the enumeration tools.",
            "affected_dns_record": f"{dmarc_name} TXT", "url": base,
            "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 55,
            "tool": "dns", "remediation": "Publish a DMARC record with a enforcement policy (p=quarantine or p=reject).",
        })
        return findings

    record = dmarc[0]
    tags = {m.group(1).lower(): m.group(2) for m in DMARC_TAG_RE.finditer(record)}
    findings.append({
        "type": "dmarc_present", "name": f"DMARC record observed for {base}",
        "severity": "info", "description": f"DMARC record: {record[:300]}",
        "affected_dns_record": f"{dmarc_name} TXT", "url": base,
        "validation_status": NOT_TESTED, "confidence": 90,
        "tool": "dns", "remediation": "Monitor DMARC reports and gradually enforce a reject policy.",
    })
    policy = tags.get("p", "").lower()
    if policy in ("none", ""):
        findings.append({
            "type": "dmarc_none", "name": f"DMARC monitoring-only policy for {base}",
            "severity": "medium",
            "description": f"DMARC policy p={policy or 'none'} does not instruct receivers to reject "
                           "unauthenticated mail.",
            "affected_dns_record": f"{dmarc_name} TXT", "url": base,
            "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 80,
            "tool": "dns", "remediation": "Move to p=quarantine then p=reject after validating legitimate mail.",
        })
    return findings


def dkim_findings(records: RecordSet, domain: str,
                  selectors: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    """Assess DKIM only when selectors are available from configuration."""
    base = normalize_domain(domain)
    configured = [normalize_domain(s) for s in (selectors or []) if normalize_domain(s)]
    if not configured:
        return [{
            "type": "dkim_unavailable",
            "name": f"DKIM not assessed for {base} (no selectors provided)",
            "severity": "info",
            "description": "DKIM records cannot be assessed without configured selector names. "
                           "Absence of common selectors does not prove DKIM is missing.",
            "affected_dns_record": f"{base} DKIM", "url": base,
            "validation_status": NOT_TESTED, "confidence": 0,
            "tool": "dns",
            "remediation": "Provide DKIM selectors in the engagement configuration to enable verification.",
        }]

    findings: List[Dict[str, Any]] = []
    for selector in configured:
        record_name = f"{selector}._domainkey.{base}"
        values = _txt_values(records, record_name)
        if not values:
            findings.append({
                "type": "dkim_selector_not_found",
                "name": f"DKIM record not observed for selector {selector} on {base}",
                "severity": "low",
                "description": f"No TXT record was observed at {record_name}. The selector may be incorrect "
                               "or not captured by the enumeration tools.",
                "affected_dns_record": f"{record_name} TXT", "url": base,
                "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 50,
                "tool": "dns", "remediation": "Confirm the configured DKIM selector with the mail administrator.",
            })
        else:
            findings.append({
                "type": "dkim_present", "name": f"DKIM record observed for selector {selector} on {base}",
                "severity": "info", "description": f"DKIM TXT record observed at {record_name}. "
                                                   "Cryptographic validation requires the public key and message signature.",
                "affected_dns_record": f"{record_name} TXT", "url": base,
                "validation_status": NOT_TESTED, "confidence": 85,
                "tool": "dns", "remediation": "Rotate DKIM keys periodically and monitor alignment.",
            })
    return findings
