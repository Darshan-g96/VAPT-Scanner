"""The single validation-status model used by every finding."""

from __future__ import annotations

CONFIRMED = "CONFIRMED"
FALSE_POSITIVE = "FALSE_POSITIVE"
NEEDS_MANUAL_VERIFICATION = "NEEDS_MANUAL_VERIFICATION"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_TESTED = "NOT_TESTED"

VALID_STATUSES = frozenset({
    CONFIRMED, FALSE_POSITIVE, NEEDS_MANUAL_VERIFICATION, INCONCLUSIVE, NOT_TESTED,
})

# Statuses that represent a vulnerability assertion. Informational findings are
# NOT_TESTED because they are observations, not validated vulnerability claims.
VULNERABILITY_STATES = frozenset({
    CONFIRMED, FALSE_POSITIVE, NEEDS_MANUAL_VERIFICATION, INCONCLUSIVE,
})


def normalize_status(value: object) -> str:
    """Return a valid status or fall back to NEEDS_MANUAL_VERIFICATION."""
    text = str(value or "").strip().upper().replace("-", "_").replace(" ", "_")
    return text if text in VALID_STATUSES else NEEDS_MANUAL_VERIFICATION
