"""DNS and domain security assessment (v1.2.1).

Modules:
    records: Normalize/deduplicate DNS records and track discovery sources
    tools: DNSRecon, Subfinder, Amass wrappers (DNSenum parser is offline-only;
        dnsenum itself always performs AXFR and is never executed)
    axfr: Controlled, authorized zone-transfer verification (check 103 only)
    security: DNSSEC, dangling records, suspicious response checks
    email: SPF, DMARC, DKIM assessment
    checks: Checklist checks using new IDs 101+
"""

from scanner.dns.records import DnsRecord, RecordSet, normalize_domain
from scanner.dns.tools import (
    parse_dnsenum_output, parse_dnsrecon_output, parse_subfinder_output,
    parse_amass_output,
)

__all__ = [
    "DnsRecord", "RecordSet", "normalize_domain",
    "parse_dnsenum_output", "parse_dnsrecon_output",
    "parse_subfinder_output", "parse_amass_output",
]
