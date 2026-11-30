"""Response fingerprinting and contradictory-evidence detection.

All analysis here is deterministic and dependency-free. Similarity is computed
on a normalized body because raw byte equality is too brittle for dynamic
pages; a normalized match is only ever used to flag *contradictory* evidence,
never on its own to declare a finding false positive.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Dict, List, Optional
from urllib.parse import urlparse

from scanner.evidence.redaction import redact_headers, redact_text

_DYNAMIC = (
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"\b[0-9a-fA-F]{8,}\b"),
    re.compile(r"\b\d{4,}\b"),
    re.compile(r"\b(?:csrf|nonce|token)[=:]\s*[\"']?[A-Za-z0-9._%+-]{6,}", re.I),
    re.compile(r"\b20\d\d[-/]\d\d[-/]\d\d(?:[T ]\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)?)?\b"),
)
_WS = re.compile(r"\s+")

WAF_HEADERS = frozenset({
    "cf-ray", "cf-mitigated", "x-amzn-requestid", "x-amz-request-id",
    "x-akamai-request-id", "x-imperva-request-id", "x-sucuri-id",
    "x-waf-event-info", "x-mod-security", "x-datadome",
})
CDN_HEADERS = frozenset({"cf-ray", "server-timing", "x-cache", "x-cache-hits", "via"})
WAF_BODY = re.compile(
    r"(?i)(blocked by (?:waf|cloudflare|imperva|akamai|mod_security)|"
    r"request (?:rejected|blocked|denied) (?:by|due)|access denied by|"
    r"security (?:check|policy) (?:failed|violation)|captcha|"
    r"your request has been blocked|forbidden by rule)"
)
SOFT_404_BODY = re.compile(
    r"(?i)(<title>\s*(?:404|page not found|not found)|"
    r"^\s*404\s+not\s+found|" 
    r"the page you (?:were looking for|requested) (?:could not|was not) be found|"
    r"no such page|does not exist)"
)
AUTH_LOCATION = re.compile(r"(?i)(/(?:login|signin|sign-in|auth|session|sso)(?:[/?#]|$))")


def normalize_body(body: str | None, *, limit: int = 20000) -> str:
    """Normalize volatile content before similarity comparison."""
    if not body:
        return ""
    text = str(body)[:limit]
    for pattern in _DYNAMIC:
        text = pattern.sub("X", text)
    return _WS.sub(" ", text).strip().lower()


def response_fingerprint(status: int, body: str | None, header_names: List[str]) -> str:
    """Stable fingerprint of a response (status + normalized body + header names)."""
    payload = f"{status}|{normalize_body(body)}|{'|'.join(sorted(set(h.lower() for h in header_names)))}"
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


@dataclass
class ResponseSnapshot:
    url: str
    method: str
    status_code: int
    request_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    size: int = 0
    timestamp: str = ""
    auth_context: str = "none"
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.size = self.size or len(self.body.encode("utf-8", errors="replace"))
        self.fingerprint = self.fingerprint or response_fingerprint(
            int(self.status_code), self.body, list(self.response_headers)
        )

    @classmethod
    async def from_httpx_async(cls, response, *, elapsed_ms: float = 0.0,
                               auth_context: str = "none",
                               timestamp: str = "") -> "ResponseSnapshot":
        """Build a snapshot from an httpx response hook (body not read yet)."""
        try:
            await response.aread()
        except Exception:
            pass
        return cls.from_httpx(
            response, elapsed_ms=elapsed_ms, auth_context=auth_context, timestamp=timestamp
        )

    @classmethod
    def from_httpx(cls, response, *, elapsed_ms: float = 0.0,
                   auth_context: str = "none", timestamp: str = "") -> "ResponseSnapshot":
        """Build a redacted snapshot from an already-read httpx.Response."""
        try:
            request = response.request
            method = str(getattr(request, "method", "GET")).upper()
            req_headers = redact_headers(dict(getattr(request, "headers", {}) or {}))
        except Exception:
            method, req_headers = "GET", {}
        try:
            resp_headers = redact_headers(dict(response.headers or {}))
        except Exception:
            resp_headers = {}
        try:
            body = response.text
        except Exception:
            body = ""
        return cls(
            url=str(getattr(response, "url", "")),
            method=method,
            status_code=int(getattr(response, "status_code", 0) or 0),
            request_headers=req_headers,
            response_headers=resp_headers,
            body=redact_text(body, limit=20000),
            elapsed_ms=float(elapsed_ms or 0.0),
            size=len(body.encode("utf-8", errors="replace")),
            timestamp=timestamp,
            auth_context=auth_context,
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "url": self.url,
            "method": self.method,
            "status_code": self.status_code,
            "request_headers": self.request_headers,
            "response_headers": self.response_headers,
            "response_body": self.body,
            "response_size": self.size,
            "response_time_ms": round(self.elapsed_ms, 2),
            "timestamp": self.timestamp,
            "auth_context": self.auth_context,
            "fingerprint": self.fingerprint,
        }

    @property
    def path(self) -> str:
        return urlparse(self.url).path or "/"


class FingerprintIndex:
    """Corpus of captured responses used to detect contradictory evidence."""

    def __init__(self) -> None:
        self.snapshots: List[ResponseSnapshot] = []
        self.baselines: Dict[str, List[ResponseSnapshot]] = {}

    def add(self, snapshot: ResponseSnapshot) -> None:
        self.snapshots.append(snapshot)

    def add_baseline(self, kind: str, snapshot: ResponseSnapshot) -> None:
        self.baselines.setdefault(kind, []).append(snapshot)

    @staticmethod
    def similarity(a: str, b: str) -> float:
        if not a and not b:
            return 1.0
        if not a or not b:
            return 0.0
        return SequenceMatcher(None, a[:12000], b[:12000], autojunk=True).ratio()

    def matches_baseline(self, snapshot: ResponseSnapshot, kind: str,
                         threshold: float = 0.92) -> bool:
        for baseline in self.baselines.get(kind, []):
            if baseline.status_code == snapshot.status_code and (
                self.similarity(normalize_body(baseline.body), normalize_body(snapshot.body))
                >= threshold
            ):
                return True
        return False

    def is_waf_block(self, snapshot: ResponseSnapshot) -> Optional[str]:
        lower = {k.lower() for k in snapshot.response_headers}
        for header in sorted(lower & WAF_HEADERS):
            return f"WAF/CDN interception indicator in response header '{header}'"
        if snapshot.status_code in (403, 406, 429, 503) and WAF_BODY.search(snapshot.body):
            return "WAF block page detected from status and body signature"
        return None

    def is_cdn_response(self, snapshot: ResponseSnapshot) -> bool:
        return bool({k.lower() for k in snapshot.response_headers} & CDN_HEADERS)

    def is_auth_redirect(self, snapshot: ResponseSnapshot) -> Optional[str]:
        if snapshot.status_code not in (301, 302, 303, 307, 308):
            return None
        location = str(snapshot.response_headers.get("location", ""))
        if AUTH_LOCATION.search(location):
            return f"Authentication redirect to {redact_text(location, limit=200)}"
        return None

    def is_soft_404(self, snapshot: ResponseSnapshot) -> Optional[str]:
        # A HEAD response has no body, so body-similarity rules cannot prove
        # that a path is a fallback. Absence of content is not contradictory
        # evidence; it simply means content was not verified.
        if str(snapshot.method or "").upper() == "HEAD":
            return None
        if self.matches_baseline(snapshot, "404"):
            return "Response matches the observed custom-404 baseline"
        if snapshot.status_code == 200 and SOFT_404_BODY.search(snapshot.body[:4000]):
            return "HTTP 200 response contains a not-found page body"
        if snapshot.status_code != 200:
            return None
        # A single generic fallback body served for multiple unrelated paths.
        paths = {s.path for s in self.snapshots
                 if s.fingerprint == snapshot.fingerprint and s.path != snapshot.path}
        if len(paths) >= 2:
            return "Identical HTTP 200 body returned for unrelated paths (generic fallback)"
        return None

    def identical_across_unrelated_paths(self, snapshot: ResponseSnapshot) -> List[str]:
        paths = {s.path for s in self.snapshots
                 if s.fingerprint == snapshot.fingerprint}
        return sorted(paths)

    def best_match(self, url: str, payload: str = "") -> Optional[ResponseSnapshot]:
        """Best captured exchange for a finding URL (prefer payload-bearing)."""
        candidates = [s for s in self.snapshots if s.url.split("?")[0] == url.split("?")[0]]
        if not candidates:
            candidates = [s for s in self.snapshots if urlparse(s.url).netloc == urlparse(url).netloc]
        if not candidates:
            return None
        if payload:
            payload_candidates = [s for s in candidates if payload in s.url or payload in s.body]
            if payload_candidates:
                candidates = payload_candidates
        return candidates[-1]
