"""DNS/domain discovery tool wrappers and output parsers.

Parsers are defensive: malformed lines are skipped and never become findings.
All tool executions are delegated to the shared ToolRegistry so stdout/stderr,
version, timing, exit status and real evidence artifacts are captured.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from scanner.dns.records import DnsRecord, RecordSet, normalize_domain, parse_generic_record_line


# ---------------------------------------------------------------------------
# Output parsers
# ---------------------------------------------------------------------------

def parse_dnsrecon_output(text: str, *, source: str = "dnsrecon") -> RecordSet:
    """Parse DNSRecon text or JSON output into normalized records."""
    records = RecordSet()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            record = _dnsrecon_json_record(obj, source=source)
            if record:
                records.add(record)
            continue
        # Text format: [+] example.com A 1.2.3.4 or plain record lines
        cleaned = line.lstrip("[+*-] ").strip()
        if cleaned.startswith("Domain:"):
            continue
        record = parse_generic_record_line(cleaned, source=source)
        if not record:
            # DNSRecon sometimes prints: name, type, value separated by spaces
            parts = cleaned.split()
            if len(parts) >= 3 and parts[1].upper() in {
                "A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "CNAME"
            }:
                value = " ".join(parts[2:]).strip('"')
                record = DnsRecord(
                    name=normalize_domain(parts[0]), record_type=parts[1].upper(),
                    value=value, source=source, raw=line,
                )
                records.add(record)
        else:
            records.add(record)
    return records


def _dnsrecon_json_record(obj: Dict[str, Any], *, source: str) -> Optional[DnsRecord]:
    record_type = str(obj.get("type") or obj.get("record_type") or "").upper()
    if not record_type:
        return None
    name = normalize_domain(
        obj.get("name") or obj.get("domain") or obj.get("target") or ""
    )
    value = (
        obj.get("address") or obj.get("value") or obj.get("exchange")
        or obj.get("ns") or obj.get("txt") or obj.get("target") or ""
    )
    if not name or not value:
        return None
    return DnsRecord(
        name=name, record_type=record_type, value=str(value),
        source=source, raw=json.dumps(obj, sort_keys=True),
        ttl=int(obj["ttl"]) if str(obj.get("ttl", "")).isdigit() else None,
    )


def parse_dnsenum_output(text: str, *, source: str = "dnsenum") -> RecordSet:
    """Parse legacy DNSenum text from offline evidence into normalized records.

    DNSenum is never executed by the scanner (its enumeration always performs
    AXFR); this parser exists only to analyze previously captured output.
    """
    records = RecordSet()
    for line in (text or "").splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("-----") or cleaned.lower().startswith(("host", "ip")):
            continue
        record = parse_generic_record_line(cleaned, source=source)
        if record:
            records.add(record)
    return records


def parse_subfinder_output(text: str, *, source: str = "subfinder") -> List[str]:
    """Parse Subfinder plain or JSON-lines output into subdomains."""
    hosts: List[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = obj.get("host") or obj.get("domain") or ""
        else:
            # Ignore status/warning lines that are not bare hostnames.
            if line.startswith(("[", "*")) or " " in line:
                continue
            host = line
        normalized = normalize_domain(host)
        if normalized:
            hosts.append(normalized)
    return sorted(set(hosts))


def parse_amass_output(text: str, *, source: str = "amass") -> List[str]:
    """Parse Amass plain or JSON-lines output into subdomains."""
    hosts: List[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = obj.get("name") or obj.get("domain") or ""
            if not host and isinstance(obj.get("enum"), dict):
                host = obj["enum"].get("name", "")
        else:
            if line.startswith(("[", "*")) or " " in line:
                continue
            host = line
        normalized = normalize_domain(host)
        if normalized:
            hosts.append(normalized)
    return sorted(set(hosts))


# ---------------------------------------------------------------------------
# Scope-aware discovery orchestration
# ---------------------------------------------------------------------------

@dataclass
class SubdomainFinding:
    """A discovered subdomain with provenance and scope decision."""

    name: str
    sources: List[str]
    in_scope: bool
    registrable_domain: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name, "sources": sorted(set(self.sources)),
            "in_scope": self.in_scope, "registrable_domain": self.registrable_domain,
        }


def deduplicate_subdomains(results: Iterable[Tuple[str, str]]) -> Dict[str, List[str]]:
    """Return {subdomain: [sources]} from (subdomain, source) pairs."""
    grouped: Dict[str, List[str]] = {}
    for name, source in results:
        normalized = normalize_domain(name)
        if not normalized:
            continue
        sources = grouped.setdefault(normalized, [])
        if source and source not in sources:
            sources.append(source)
    return grouped
