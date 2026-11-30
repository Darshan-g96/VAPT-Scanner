"""Small data models for browser reconnaissance and runtime proof."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass
class BrowserEvent:
    """A redacted observation captured from a browser session."""

    kind: str
    url: str
    method: str = ""
    status: int = 0
    resource_type: str = ""
    timestamp: str = ""
    initiator: str = ""
    detail: str = ""
    in_scope: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointObservation:
    """An endpoint surfaced by browser traffic or a JS-aware crawler."""

    url: str
    method: str = "GET"
    kind: str = "link"
    source: str = "browser"
    parameters: List[str] = field(default_factory=list)
    in_scope: bool = True

    def key(self) -> tuple:
        return (self.url.split("#", 1)[0], self.method.upper(), self.kind)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DomProof:
    """Evidence that a payload actually executed inside the browser."""

    confirmed: bool = False
    url: str = ""
    marker_name: str = ""
    marker_value: str = ""
    payload: str = ""
    executed: bool = False
    dom_excerpt: str = ""
    console: List[str] = field(default_factory=list)
    browser_version: str = ""
    origin: str = "unconfirmed"
    source: str = ""
    sink: str = ""
    sink_hits: List[str] = field(default_factory=list)
    source_to_sink: bool = False
    server_reflected: bool = False
    scripts_examined: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
