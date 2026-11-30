"""Controlled DNS zone-transfer (AXFR) verification.

CRITICAL: A connection, DNS response, nameserver discovery, timeout or refusal
is NEVER a successful zone transfer. CONFIRMED requires actual transferred
resource records from an authorized authoritative nameserver.
"""

from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from scanner.dns.records import DnsRecord, RecordSet, normalize_domain, parse_generic_record_line
from scanner.dns.scope import is_authorized_domain


AXFR_REFUSED = re.compile(
    r"\b(refused|failed|failure|not authoritative|no such zone|transfer failed|"
    r"xfr denied|not allowed|connection refused|timed out|timeout)\b",
    re.IGNORECASE,
)
AXFR_SUCCESS_MARKER = re.compile(r"\btransfer succeeded\b", re.IGNORECASE)
XFR_SIZE_MARKER = re.compile(r";;\s*XFR size:\s*(\d+)\s*records?", re.IGNORECASE)


@dataclass
class AxfrAttempt:
    """Result of one controlled AXFR attempt."""

    nameserver: str
    domain: str
    authorized: bool
    status: str  # SUCCESS | PARTIAL | REFUSED | FAILED | TIMEOUT | OUT_OF_SCOPE | ERROR
    output: str = ""
    records: List[DnsRecord] = field(default_factory=list)
    error: str = ""
    duration_ms: int = 0
    command: str = ""
    complete: bool = False

    @property
    def confirmed(self) -> bool:
        """Only a complete transfer with real records is CONFIRMED."""
        return self.status == "SUCCESS" and self.complete and bool(self.records)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nameserver": self.nameserver, "domain": self.domain,
            "authorized": self.authorized, "status": self.status,
            "confirmed": self.confirmed, "complete": self.complete,
            "output": self.output[:5000],
            "records": [r.to_dict() for r in self.records],
            "error": self.error, "duration_ms": self.duration_ms,
            "command": self.command,
        }


def extract_authoritative_ns(records: RecordSet, domain: str) -> List[str]:
    """Return authoritative NS hosts from discovered NS records."""
    base = normalize_domain(domain)
    nameservers: List[str] = []
    for record in records.by_type("NS"):
        name = normalize_domain(record.value)
        if name and (name == base or name.endswith("." + base) or record.name == base):
            if name not in nameservers:
                nameservers.append(name)
    # SOA mname is also authoritative.
    for record in records.by_type("SOA"):
        parts = record.value.split()
        if parts:
            mname = normalize_domain(parts[0])
            if mname and mname not in nameservers:
                nameservers.append(mname)
    return nameservers


def authorize_nameserver(nameserver: str, engagement: Any, scope: Any = None) -> bool:
    """Verify a nameserver is within the permitted engagement scope."""
    return is_authorized_domain(nameserver, engagement, scope)


def _canonical_soa(value: str) -> str:
    """Normalize an SOA RDATA value for boundary comparison."""
    return " ".join(str(value or "").split()).lower().rstrip(".")


def _soa_boundaries(text: str, base: str) -> List[str]:
    """Return in-zone SOA values in wire order for transfer-boundary checks."""
    values: List[str] = []
    for line in (text or "").splitlines():
        record = parse_generic_record_line(line, source="axfr")
        if not record or record.record_type.upper() != "SOA":
            continue
        name = normalize_domain(record.name)
        if name == base or name.endswith("." + base):
            values.append(_canonical_soa(record.value))
    return values


def parse_axfr_output(text: str, *, domain: str) -> Tuple[str, RecordSet]:
    """Classify raw AXFR text and extract transferred records.

    A partial dump is never a successful transfer. When SOA records are
    present, the opening and closing SOA must be identical; otherwise the
    response is treated as incomplete. A declared ``XFR size`` larger than the
    number of observed records is also incomplete evidence.
    """
    base = normalize_domain(domain)
    records = RecordSet()
    wire_count = 0
    for line in (text or "").splitlines():
        record = parse_generic_record_line(line, source="axfr")
        if not record:
            continue
        name = normalize_domain(record.name)
        if name == base or name.endswith("." + base):
            wire_count += 1
            records.add(record)

    if not text or not text.strip():
        return "FAILED", records
    if re.search(r"\btimed out\b|\btimeout\b", text, re.IGNORECASE):
        return "TIMEOUT", records
    if AXFR_REFUSED.search(text) and not AXFR_SUCCESS_MARKER.search(text):
        return "REFUSED", records

    size_match = XFR_SIZE_MARKER.search(text)
    if size_match and wire_count < int(size_match.group(1)):
        return "PARTIAL", records

    soa_values = _soa_boundaries(text, base)
    if soa_values:
        # RFC 1035 AXFR starts and ends with the same SOA record. A single SOA
        # or mismatched boundaries indicate a truncated/partial response.
        if len(soa_values) < 2 or soa_values[0] != soa_values[-1]:
            return "PARTIAL", records
    elif not AXFR_SUCCESS_MARKER.search(text):
        return "PARTIAL", records

    if len(records.records) < 2:
        return "PARTIAL", records
    return "SUCCESS", records


def attempt_axfr(
    domain: str,
    nameserver: str,
    *,
    engagement: Any,
    scope: Any = None,
    timeout: int = 10,
    resolver: Optional[Callable[[str, str, int], Tuple[int, str, str]]] = None,
) -> AxfrAttempt:
    """Attempt AXFR only against an authorized authoritative nameserver.

    ``resolver`` is injectable for offline tests. It receives (domain,
    nameserver, timeout) and returns (returncode, stdout, stderr).
    """
    normalized_domain = normalize_domain(domain)
    normalized_ns = normalize_domain(nameserver)
    authorized = authorize_nameserver(normalized_ns, engagement, scope)

    attempt = AxfrAttempt(
        nameserver=normalized_ns, domain=normalized_domain, authorized=authorized,
        status="OUT_OF_SCOPE" if not authorized else "FAILED",
        command=f"dig AXFR @{normalized_ns} {normalized_domain}" if authorized else "",
    )
    if not authorized:
        attempt.error = "Nameserver is outside the authorized engagement scope"
        return attempt

    command = ["dig", "AXFR", f"@{normalized_ns}", normalized_domain, "+time=2", "+tries=1"]
    started = time.monotonic()
    try:
        if resolver is not None:
            returncode, stdout, stderr = resolver(normalized_domain, normalized_ns, timeout)
        else:
            proc = subprocess.run(
                command, capture_output=True, text=True,
                timeout=timeout, start_new_session=True,
            )
            returncode, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        attempt.output = (stdout or "") + (stderr or "")
        status, records = parse_axfr_output(attempt.output, domain=normalized_domain)
        attempt.status = status
        attempt.records = records.records
        attempt.complete = status == "SUCCESS"
        if returncode not in (0, 9) and status != "SUCCESS":  # 9 = REFUSED in dig
            attempt.status = "FAILED"
    except subprocess.TimeoutExpired:
        attempt.status = "TIMEOUT"
        attempt.error = f"AXFR timed out after {timeout}s"
    except FileNotFoundError:
        attempt.status = "ERROR"
        attempt.error = "dig is not installed"
    except Exception as exc:
        attempt.status = "ERROR"
        attempt.error = f"AXFR error: {type(exc).__name__}: {exc}"
    finally:
        attempt.duration_ms = int((time.monotonic() - started) * 1000)
    return attempt


def verify_zone_transfer(
    domain: str,
    records: RecordSet,
    *,
    engagement: Any,
    scope: Any = None,
    timeout: int = 10,
    resolver: Optional[Callable[[str, str, int], Tuple[int, str, str]]] = None,
) -> List[AxfrAttempt]:
    """Verify AXFR against discovered, authorized authoritative nameservers."""
    attempts: List[AxfrAttempt] = []
    for ns in extract_authoritative_ns(records, domain):
        attempts.append(attempt_axfr(
            domain, ns, engagement=engagement, scope=scope,
            timeout=timeout, resolver=resolver,
        ))
    return attempts
