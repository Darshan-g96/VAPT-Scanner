"""Deterministic secret redaction for evidence artifacts and reports.

Redaction is intentionally conservative: an unknown value is never guessed to
be a secret, but every well-known credential-bearing header, cookie and token
format is removed before anything is written to disk.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping

SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-csrf-token", "csrf-token",
    "x-session-token", "x-amz-security-token", "proxy-authenticate",
    "www-authenticate",
})

SENSITIVE_KEYS = re.compile(
    r"(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|session[_-]?id|private[_-]?key|client[_-]?secret|cvv|"
    r"credit[_-]?card|ssn)", re.I,
)

PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{8,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?"
               r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.S),
)

URL_SECRET = re.compile(
    r"(?i)([?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|session)=)[^&#\s]+"
)
GENERIC_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|session[_-]?id|private[_-]?key|client[_-]?secret|cvv|credit[_-]?card|ssn)"
    r"(['\"]?\s*[:=]\s*['\"]?)([^\s'\"#,;]{6,})"
)
SENSITIVE_FLAGS = frozenset({
    "-H", "--header", "--auth", "--token", "--cookie", "--password",
    "-u", "--user", "--api-key", "--bearer",
})

REDACTED = "[REDACTED]"


def redact_text(text: str | None, *, limit: int = 0) -> str:
    """Redact known secret formats from free text, optionally truncating."""
    if text is None:
        return ""
    value = str(text)
    for pattern in PATTERNS:
        value = pattern.sub(
            lambda m: (m.group(1) + " " + REDACTED) if m.lastindex else REDACTED,
            value,
        )
    value = URL_SECRET.sub(lambda m: m.group(1) + REDACTED, value)
    value = GENERIC_SECRET_ASSIGNMENT.sub(
        lambda m: m.group(1) + m.group(2) + REDACTED, value
    )
    if limit and len(value) > limit:
        value = value[:limit] + "...[TRUNCATED]"
    return value


def redact_command(args: Any) -> List[str]:
    """Redact credential-bearing values in a recorded tool command line."""
    result: List[str] = []
    redact_next = False
    for raw in args or []:
        token = str(raw)
        if redact_next:
            result.append(REDACTED)
            redact_next = False
            continue
        flag = token.split("=", 1)[0]
        if flag in SENSITIVE_FLAGS:
            result.append(flag + ("=" + REDACTED if "=" in token else ""))
            redact_next = "=" not in token
            continue
        result.append(redact_text(token))
    return result


def redact_headers(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> Dict[str, str]:
    """Return header mapping with credential-bearing values removed."""
    result: Dict[str, str] = {}
    items = headers.items() if hasattr(headers, "items") else headers
    for name, value in items:
        key = str(name)
        result[key] = REDACTED if key.lower() in SENSITIVE_HEADERS else redact_text(str(value))
    return result


def redact_cookies(cookies: Mapping[str, str]) -> Dict[str, str]:
    return {
        str(k): REDACTED if SENSITIVE_KEYS.search(str(k)) else redact_text(str(v))
        for k, v in cookies.items()
    }


def redact_mapping(data: Any, _depth: int = 0) -> Any:
    """Recursively redact dict/list structures before serialization."""
    if _depth > 12:
        return "...[DEPTH_LIMIT]"
    if isinstance(data, Mapping):
        out: Dict[str, Any] = {}
        for key, value in data.items():
            k = str(key)
            if k.lower() in SENSITIVE_HEADERS:
                out[k] = REDACTED
            elif SENSITIVE_KEYS.search(k) and isinstance(value, (str, int, float)):
                out[k] = REDACTED
            else:
                out[k] = redact_mapping(value, _depth + 1)
        return out
    if isinstance(data, (list, tuple, set)):
        return [redact_mapping(v, _depth + 1) for v in data]
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, (int, float, bool)) or data is None:
        return data
    return redact_text(str(data))
