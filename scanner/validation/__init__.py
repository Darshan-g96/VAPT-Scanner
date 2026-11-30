"""Evidence-based validation, scoring, taxonomy and correlation."""

from scanner.validation.status import (
    CONFIRMED, FALSE_POSITIVE, INCONCLUSIVE, NEEDS_MANUAL_VERIFICATION,
    NOT_TESTED, VALID_STATUSES, normalize_status,
)
from scanner.validation.engine import enrich_findings

__all__ = [
    "CONFIRMED", "FALSE_POSITIVE", "INCONCLUSIVE", "NEEDS_MANUAL_VERIFICATION",
    "NOT_TESTED", "VALID_STATUSES", "normalize_status", "enrich_findings",
]
