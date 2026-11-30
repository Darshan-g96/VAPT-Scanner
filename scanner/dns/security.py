"""DNS security checks: DNSSEC, dangling records, misconfiguration.

Findings here are deliberately conservative. Observed absence of DNSSEC or a
CNAME to an external provider is a manual-verification item, not a confirmed
vulnerability, unless independently verified.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from scanner.dns.records import RecordSet, normalize_domain, registrable_domain
from scanner.validation.status import (
    CONFIRMED, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
)


def dnssec_findings(records: RecordSet, domain: str) -> List[Dict[str, Any]]:
    """Review observed DNSSEC-related records without claiming validation.

    Presence of DNSKEY, DS or RRSIG records is a record observation only. This
    scanner does not perform cryptographic chain validation, so no finding may
    state or imply that DNSSEC was validated or that the chain is trustworthy.
    """
    base = normalize_domain(domain)
    dnskey = [r for r in records.by_type("DNSKEY") if normalize_domain(r.name) == base]
    ds = [r for r in records.by_type("DS") if normalize_domain(r.name) == base]
    rrsig = [r for r in records.by_type("RRSIG")]

    findings: List[Dict[str, Any]] = []
    if dnskey:
        findings.append({
            "type": "dnssec_info", "name": f"DNSSEC DNSKEY records observed for {base}",
            "severity": "info",
            "description": (
                f"Found {len(dnskey)} DNSKEY record(s) for {base}. This is a "
                "record-presence observation only; no cryptographic DNSSEC "
                "chain validation was performed."
            ),
            "affected_dns_record": base, "url": base, "validation_status": NOT_TESTED,
            "confidence": 90, "tool": "dns", "cryptographic_validation": False,
            "remediation": "Review key rotation and delegation records manually, or use a DNSSEC-validating resolver.",
        })
        if not ds:
            findings.append({
                "type": "dnssec_chain", "name": f"DNSSEC DS record not observed for {base}",
                "severity": "medium",
                "description": (
                    "DNSKEY records were observed but no DS record was found in "
                    "the supplied parent-zone data. This is a record-review "
                    "indicator only; chain validity was not tested."
                ),
                "affected_dns_record": base, "url": base,
                "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 60,
                "tool": "dns", "cryptographic_validation": False,
                "remediation": "Confirm the parent-zone DS record and validate the chain with a trusted resolver.",
            })
        if not rrsig:
            findings.append({
                "type": "dnssec_signatures", "name": f"DNSSEC signatures not observed for {base}",
                "severity": "low",
                "description": (
                    "RRSIG records were not present in the supplied data; the "
                    "discovery tool may not have requested them. Signature "
                    "presence alone would not prove cryptographic validity."
                ),
                "affected_dns_record": base, "url": base,
                "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 50,
                "tool": "dns", "cryptographic_validation": False,
                "remediation": "Verify signatures with a DNSSEC-validating resolver.",
            })
    else:
        findings.append({
            "type": "dnssec_missing", "name": f"DNSSEC records not observed for {base}",
            "severity": "low",
            "description": (
                "No DNSKEY records were observed in the supplied data. DNSSEC "
                "may not be enabled or the discovery tool may not have "
                "requested DNSSEC records; this was not cryptographically validated."
            ),
            "affected_dns_record": base, "url": base,
            "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 45,
            "tool": "dns", "cryptographic_validation": False,
            "remediation": "Review the zone with a DNSSEC-validating resolver before drawing conclusions.",
        })
    return findings


# Providers commonly used for candidate takeover checks. A CNAME to one of
# these is only a lead, never proof of a takeable resource.
TAKEOVER_PROVIDERS = (
    "github.io", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "s3.amazonaws.com", "pantheonsite.io", "fastly.net", "ghost.io",
    "wordpress.com", "shopify.com", "zendesk.com", "cname",
)


def dangling_record_findings(records: RecordSet, base_domain: str) -> List[Dict[str, Any]]:
    """Identify dangling CNAME/takeover indicators conservatively."""
    base = normalize_domain(base_domain)
    findings: List[Dict[str, Any]] = []
    for record in records.by_type("CNAME"):
        name = normalize_domain(record.name)
        target = normalize_domain(record.value)
        if not (name == base or name.endswith("." + base)):
            continue
        if not any(provider in target for provider in TAKEOVER_PROVIDERS):
            continue
        findings.append({
            "type": "dns_dangling_cname",
            "name": f"Potential dangling CNAME: {name} -> {target}",
            "severity": "medium",
            "description": (
                f"The CNAME record for {name} points to {target}, a provider commonly associated with "
                "subdomain takeover. This is an indicator only: the referenced resource has not been "
                "verified as unclaimed or exploitable."
            ),
            "affected_dns_record": f"{name} CNAME {target}",
            "url": name,
            "cname_target": target,
            "validation_status": NEEDS_MANUAL_VERIFICATION,
            "confidence": 40,
            "tool": "dns",
            "remediation": "Manually verify that the referenced resource is claimed; remove the CNAME if unused.",
        })
    return findings


def authoritative_ns_findings(records: RecordSet, domain: str) -> List[Dict[str, Any]]:
    """Detect clearly misconfigured authoritative DNS where verifiable."""
    base = normalize_domain(domain)
    ns_records = [r for r in records.by_type("NS") if normalize_domain(r.name) == base]
    if not ns_records:
        return []
    findings: List[Dict[str, Any]] = []
    ns_values = [normalize_domain(r.value) for r in ns_records]
    if len(set(ns_values)) < 2:
        findings.append({
            "type": "dns_single_ns", "name": f"Single authoritative nameserver for {base}",
            "severity": "low",
            "description": "Only one authoritative nameserver was observed, reducing redundancy.",
            "affected_dns_record": base, "url": base,
            "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 70,
            "tool": "dns", "remediation": "Configure at least two authoritative nameservers on distinct infrastructure.",
        })
    cname_names = {normalize_domain(r.name) for r in records.by_type("CNAME")}
    for ns in ns_values:
        if ns in cname_names:
            findings.append({
                "type": "dns_ns_cname", "name": f"NS record points to a CNAME: {ns}",
                "severity": "medium",
                "description": "An NS record points to a hostname that also has a CNAME, which is invalid per RFC 1034.",
                "affected_dns_record": f"{base} NS {ns}", "url": base,
                "validation_status": NEEDS_MANUAL_VERIFICATION, "confidence": 85,
                "tool": "dns", "remediation": "Point NS records to A/AAAA glue records rather than CNAMEs.",
            })
    return findings


def inconsistency_findings(records: RecordSet, domain: str) -> List[Dict[str, Any]]:
    """Detect conflicting values for the same record type from multiple tools."""
    findings: List[Dict[str, Any]] = []
    base = normalize_domain(domain)
    for record_type in ("A", "AAAA", "MX", "NS"):
        grouped: Dict[str, set] = {}
        for record in records.by_type(record_type):
            grouped.setdefault(normalize_domain(record.name), set()).add(record.value)
        for name, values in grouped.items():
            if len(values) > 1 and (name == base or name.endswith("." + base)):
                findings.append({
                    "type": "dns_inconsistent_response",
                    "name": f"Multiple {record_type} values observed for {name}",
                    "severity": "info",
                    "description": f"Different {record_type} values were observed for {name}: {', '.join(sorted(values))}. "
                                   "This may be legitimate load balancing or a split-horizon configuration.",
                    "affected_dns_record": f"{name} {record_type}", "url": name,
                    "validation_status": NOT_TESTED, "confidence": 60,
                    "tool": "dns", "remediation": "Verify that all observed records are intentional.",
                })
    return findings
