"""DNS record normalization and deduplication.

Every record keeps its discovery source and original raw text. Records are
never invented: parsers only emit what a tool or resolver actually returned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from tldextract import TLDExtract

# Use the library's bundled snapshot only. Remote PSL fetches would make an
# otherwise offline DNS review depend on network availability.
_extract = TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)

RECORD_TYPES = frozenset({"A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "CNAME", "PTR", "SRV", "DNSKEY", "DS", "RRSIG"})


def normalize_domain(value: str) -> str:
    """Normalize a domain or subdomain to a lowercase absolute FQDN."""
    text = str(value or "").strip().strip(".")
    if not text:
        return ""
    text = text.lower()
    # Strip a trailing dot and any URL scheme/path if present.
    if "://" in text:
        from urllib.parse import urlparse
        text = (urlparse(text).hostname or "").lower().strip(".")
    return text


def registrable_domain(value: str) -> str:
    """Return the registrable domain (eTLD+1) for scope grouping."""
    normalized = normalize_domain(value)
    if not normalized:
        return ""
    extracted = _extract(normalized)
    return ".".join(part for part in (extracted.domain, extracted.suffix) if part).lower()


@dataclass(frozen=True)
class DnsRecord:
    """A single normalized DNS record with provenance."""

    name: str
    record_type: str
    value: str
    source: str = ""
    raw: str = ""
    ttl: Optional[int] = None
    priority: Optional[int] = None

    @property
    def key(self) -> Tuple[str, str, str]:
        return (
            normalize_domain(self.name), self.record_type.upper(),
            self.value.strip().lower(),
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name, "type": self.record_type.upper(),
            "value": self.value, "source": self.source, "raw": self.raw,
            "ttl": self.ttl, "priority": self.priority,
        }


@dataclass
class RecordSet:
    """Deduplicated collection of DNS records grouped by type."""

    records: List[DnsRecord] = field(default_factory=list)
    _seen: set = field(default_factory=set, repr=False)

    def add(self, record: DnsRecord) -> bool:
        """Add a record if not already present. Returns True when added."""
        if record.key in self._seen:
            return False
        self._seen.add(record.key)
        self.records.append(record)
        return True

    def extend(self, records: Iterable[DnsRecord]) -> int:
        return sum(1 for record in records if self.add(record))

    def by_type(self, record_type: str) -> List[DnsRecord]:
        wanted = record_type.upper()
        return [r for r in self.records if r.record_type.upper() == wanted]

    def values(self, record_type: str) -> List[str]:
        return [r.value for r in self.by_type(record_type)]

    def subdomains(self, base_domain: str) -> List[str]:
        """Return discovered names that are within base_domain."""
        base = normalize_domain(base_domain)
        names = set()
        for record in self.records:
            name = normalize_domain(record.name)
            if name == base or name.endswith("." + base):
                names.add(name)
        return sorted(names)

    def to_dict(self) -> Dict[str, object]:
        grouped: Dict[str, List[Dict[str, object]]] = {}
        for record in self.records:
            grouped.setdefault(record.record_type.upper(), []).append(record.to_dict())
        return {
            "total": len(self.records),
            "records": grouped,
            "sources": sorted({r.source for r in self.records if r.source}),
        }


# Common parser helpers ----------------------------------------------------

_TXT_LINE = re.compile(r"^\s*([^\s]+)\s+(?:(\d+)\s+)?(?:IN\s+)?([A-Z]+)\s+(.+)$", re.IGNORECASE)


def parse_generic_record_line(line: str, *, source: str) -> Optional[DnsRecord]:
    """Parse a 'name [ttl] IN TYPE value' style line from tool output."""
    match = _TXT_LINE.match(line or "")
    if not match:
        return None
    name = normalize_domain(match.group(1))
    ttl = int(match.group(2)) if match.group(2) else None
    record_type = match.group(3).upper()
    if record_type not in RECORD_TYPES:
        return None
    value = match.group(4).strip().strip('"')
    # Some tools emit "TYPE IN TTL value"; normalize the extra tokens.
    value = re.sub(r"^IN\s+", "", value, flags=re.IGNORECASE)
    ttl_match = re.match(r"^(\d+)\s+", value)
    if ttl_match and ttl is None:
        ttl = int(ttl_match.group(1))
        value = value[ttl_match.end():]
    value = value.strip().strip('"')
    priority = None
    if record_type == "MX":
        mx = re.match(r"^(\d+)\s+(.+)$", value)
        if mx:
            priority, value = int(mx.group(1)), mx.group(2).strip()
    return DnsRecord(
        name=name, record_type=record_type, value=value,
        source=source, raw=line.strip(), ttl=ttl, priority=priority,
    )
