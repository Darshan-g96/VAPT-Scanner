"""Evidence collection, redaction and response fingerprinting."""

from scanner.evidence.redaction import redact_headers, redact_mapping, redact_text
from scanner.evidence.store import EvidenceStore, HttpExchange
from scanner.evidence.fingerprint import (
    FingerprintIndex, ResponseSnapshot, normalize_body, response_fingerprint,
)

__all__ = [
    "EvidenceStore", "HttpExchange", "ResponseSnapshot", "FingerprintIndex",
    "normalize_body", "response_fingerprint", "redact_text", "redact_mapping",
    "redact_headers",
]
