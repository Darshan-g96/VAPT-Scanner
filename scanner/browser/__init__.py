"""Browser-assisted web automation (v1.3.0).

This package is additive: it complements, and never replaces, the existing
httpx crawler. All navigation, network capture and JavaScript execution is
routed through the scanner's centralized scope authorization. Playwright is an
optional dependency; when it is missing the checks are recorded as SKIPPED with
an install hint, never as a pass.
"""

from scanner.browser.models import BrowserEvent, DomProof, EndpointObservation

__all__ = ["BrowserEvent", "EndpointObservation", "DomProof"]
