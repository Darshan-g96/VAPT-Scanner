"""Curated NSE script catalog with explicit safety classification.

SECURITY: Only scripts explicitly listed in this catalog may be executed.
Discovered scripts are never auto-executed. Each entry documents the script's
behavior so reviewers can make an informed authorization decision.

Safety classes:
    P (passive): No packets beyond what Nmap already sends. Informational.
    S (safe): Non-intrusive probes that do not exploit or crash services.
    A (active): Sends crafted requests; may cause logs or minor state changes.
    I (intrusive): May disrupt services, exhaust resources or trigger alarms.
    D (dangerous): Exploitation-capable; can execute code or dump credentials.

Execution gates mirror the existing scanner safety model:
    P/S: always available when network scanning is authorized
    A:   requires --intrusive
    I:   requires --intrusive
    D:   requires --intrusive AND --allow-execution
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Tuple


@dataclass(frozen=True)
class ScriptSpec:
    """An individually reviewed NSE script with a documented behavior class."""

    name: str
    safety: str
    behavior: str
    category: str = ""
    cwe: Tuple[int, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        if self.safety not in ("P", "S", "A", "I", "D"):
            raise ValueError(f"Invalid safety class for {self.name}: {self.safety}")


def _spec(name, safety, behavior, category="", cwe=(), notes=""):
    return ScriptSpec(name, safety, behavior, category, tuple(cwe), notes)


# ---------------------------------------------------------------------------
# Pass / Safe: informational, no exploitation, no service disruption
# ---------------------------------------------------------------------------
SAFE_SCRIPTS: Tuple[ScriptSpec, ...] = (
    _spec("banner", "P", "Reads service banners returned by the target.", "discovery"),
    _spec("http-title", "P", "Retrieves the HTML <title> of web services.", "discovery"),
    _spec("http-headers", "P", "Reads HTTP response headers.", "discovery"),
    _spec("http-favicon", "P", "Fingerprints frameworks via favicon hashes.", "discovery"),
    _spec("http-server-header", "P", "Reads the Server response header.", "discovery"),
    _spec("ssl-cert", "P", "Reads the TLS certificate without connecting exploits.", "ssl", (295,)),
    _spec("ssl-cipher-enums", "P", "Enumerates supported TLS cipher suites.", "ssl", (327,)),
    _spec("ssl-date", "P", "Reads the TLS server timestamp.", "ssl"),
    _spec("dns-service-discovery", "P", "Queries DNS-SD records in the authorized zone.", "dns"),
    _spec("ssh-hostkey", "P", "Retrieves SSH public host keys.", "discovery"),
    _spec("smtp-commands", "P", "Lists SMTP commands advertised by the server.", "discovery"),
    _spec("ftp-banner", "P", "Reads the FTP banner.", "discovery"),
    _spec("snmp-sysdescr", "P", "Reads SNMP sysDescr via public community string.", "snmp"),
    _spec("nbstat", "P", "Reads NetBIOS names and MAC addresses.", "discovery"),
    _spec("targets-asn", "P", "Resolves ASN information for discovered hosts.", "discovery"),
)

# ---------------------------------------------------------------------------
# Active: sends crafted requests, may write logs, no exploitation
# ---------------------------------------------------------------------------
INTRUSIVE_SCRIPTS: Tuple[ScriptSpec, ...] = (
    _spec("http-methods", "A", "Enumerates HTTP methods via OPTIONS requests.", "http", (16,)),
    _spec("http-enum", "A", "Probes common URL paths for exposed resources.", "http", (200,)),
    _spec("http-robots.txt", "A", "Requests robots.txt and lists disallowed paths.", "http"),
    _spec("http-trace", "A", "Sends an HTTP TRACE request to test for reflection.", "http", (16,)),
    _spec("http-vuln-cve2017-5638", "A", "Checks for Apache Struts CVE-2017-5638 via a crafted header.", "vuln", (917,), "Detection only; no command execution payload."),
    _spec("ssl-known-key", "A", "Compares TLS public keys against a known-compromised key set.", "ssl", (295,)),
    _spec("ssl-dh-params", "A", "Evaluates Diffie-Hellman parameter strength.", "ssl", (327,)),
    _spec("ssl-poodle", "A", "Checks for SSLv3 POODLE via a crafted handshake.", "ssl", (327,)),
    _spec("ssl-heartbleed", "A", "Sends a Heartbeat request to detect CVE-2014-0160 without exfiltration.", "vuln", (200,), "Bounds the response length; no memory dumping."),
    _spec("mysql-info", "A", "Reads MySQL handshake metadata.", "discovery"),
    _spec("smtp-enum-users", "A", "Tests whether SMTP users exist via VRFY/EXPN.", "auth", (2042,)),
)

# ---------------------------------------------------------------------------
# Intrusive: may disrupt services, exhaust resources, or trigger alarms
# ---------------------------------------------------------------------------
DISRUPTIVE_SCRIPTS: Tuple[ScriptSpec, ...] = (
    _spec("http-slowloris-check", "I", "Opens partial HTTP requests to test Slowloris resistance.", "dos", (400,), "Rate-limited; may cause connection exhaustion."),
    _spec("http-dos-detector", "I", "Sends repeated requests to detect DoS mitigation behavior.", "dos", (400,)),
    _spec("smb-brute", "I", "Attempts username/password guessing against SMB.", "auth", (307,), "May lock accounts; requires explicit authorization."),
    _spec("ftp-brute", "I", "Attempts username/password guessing against FTP.", "auth", (307,)),
    _spec("ssh-brute", "I", "Attempts SSH credential guessing.", "auth", (307,)),
    _spec("http-brute", "I", "Attempts HTTP form/Basic authentication guessing.", "auth", (307,)),
)

# ---------------------------------------------------------------------------
# Dangerous: exploitation-capable, credential dumping or code execution
# ---------------------------------------------------------------------------
DANGEROUS_SCRIPTS: Tuple[ScriptSpec, ...] = (
    _spec("smb-vuln-ms08-067", "D", "Exploit-capable check for MS08-067.", "vuln", (94,), "May crash the service; execution gated."),
    _spec("smb-vuln-ms17-010", "D", "Exploit-capable check for EternalBlue MS17-010.", "vuln", (94,), "May crash the service; execution gated."),
    _spec("http-vuln-cve2017-1001000", "D", "Checks a WordPress vulnerability with exploit potential.", "vuln", (94,)),
    _spec("oracle-brute-stealth", "D", "Stealth credential guessing against Oracle.", "auth", (307,)),
    _spec("ms-sql-brute", "D", "Credential guessing against Microsoft SQL Server.", "auth", (307,)),
    _spec("redis-server-exploit", "D", "Attempts Redis unauthorized access and code execution paths.", "vuln", (94,)),
)

ALL_SCRIPTS: Tuple[ScriptSpec, ...] = (
    SAFE_SCRIPTS + INTRUSIVE_SCRIPTS + DISRUPTIVE_SCRIPTS + DANGEROUS_SCRIPTS
)

SCRIPT_CATALOG: Dict[str, ScriptSpec] = {spec.name: spec for spec in ALL_SCRIPTS}


def classify_script(name: str) -> Optional[str]:
    """Return the safety class of a curated script, or None if unlisted."""
    spec = SCRIPT_CATALOG.get(str(name).strip())
    return spec.safety if spec else None


def is_script_allowed(name: str, *, intrusive: bool = False,
                      allow_execution: bool = False) -> bool:
    """Check whether a script may run under the given authorization flags."""
    safety = classify_script(name)
    if safety is None:
        return False  # Unlisted scripts are never executed.
    if safety in ("P", "S"):
        return True
    if safety in ("A", "I"):
        return intrusive
    if safety == "D":
        return intrusive and allow_execution
    return False


def validate_script_list(names: List[str], *, intrusive: bool = False,
                         allow_execution: bool = False) -> Tuple[List[str], List[str]]:
    """Return (accepted, rejected) after applying safety gates.

    Any unrecognized or gated script is rejected rather than silently dropped
    so callers can report the decision to the operator.
    """
    accepted, rejected = [], []
    for name in names or []:
        if is_script_allowed(name, intrusive=intrusive, allow_execution=allow_execution):
            accepted.append(name)
        else:
            rejected.append(name)
    return accepted, rejected


def scripts_for_safety(*safety_classes: str) -> FrozenSet[str]:
    """Return curated script names matching the given safety classes."""
    wanted = frozenset(safety_classes)
    return frozenset(s.name for s in ALL_SCRIPTS if s.safety in wanted)


DEFAULT_SAFE_SCRIPTS: FrozenSet[str] = frozenset(
    s.name for s in SAFE_SCRIPTS if s.category in ("discovery", "ssl")
)
