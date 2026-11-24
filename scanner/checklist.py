"""
Checklist model for the 93-point VAPT engagement checklist.

The full mapping is defined here up front (see design). ``checklist.txt`` is
used as the human-readable source of item titles; this module supplies status,
safety, engine and module metadata for every item.
"""

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]

# status: AUTO | ASSIST | SOURCE | MANUAL
# safety: P (passive) | S (safe) | A (active) | I (intrusive) | D (dangerous)
# module: check module responsible for the item


@dataclass(frozen=True)
class ChecklistItem:
    id: int
    title: str
    status: str
    safety: str
    engine: str
    module: str
    notes: str = ""
    requires: Tuple[str, ...] = ()


def _i(id_, title, status, safety, engine, module, notes="", requires=()):
    return ChecklistItem(id_, title, status, safety, engine, module, notes, tuple(requires))


ITEMS: Dict[int, ChecklistItem] = {
    # --- recon -------------------------------------------------------------
    1: _i(1, "Confirm application URLs, subdomains, APIs, admin panels", "ASSIST", "S", "crawler+subfinder+ffuf", "recon", requires=("engagement",)),
    2: _i(2, "Identify environment (UAT / Staging / Production)", "ASSIST", "P", "engagement+hints", "recon", requires=("engagement",)),
    3: _i(3, "Validate authentication roles and test credentials", "ASSIST", "S", "engagement", "recon", requires=("roles",)),
    4: _i(4, "Confirm testing window and IP whitelisting", "MANUAL", "P", "engagement", "recon", "Validated at intake; no active test."),
    5: _i(5, "Define exclusions (e.g., DoS, social engineering)", "ASSIST", "P", "engagement", "recon", requires=("engagement",)),
    6: _i(6, "Identify technology stack (frameworks, server, DB)", "AUTO", "P", "tech_detect+whatweb+nmap", "recon"),
    7: _i(7, "Confirm business-critical workflows", "ASSIST", "P", "engagement", "recon", requires=("workflows",)),
    8: _i(8, "DNS enumeration and subdomain discovery", "AUTO", "P", "subfinder+amass+dnsx", "recon", "SKIPPED if DNS tools absent."),
    9: _i(9, "Technology fingerprinting (server, framework, WAF)", "AUTO", "P", "whatweb+wafw00f", "recon"),
    10: _i(10, "HTTP methods enumeration", "AUTO", "S", "httpx", "recon"),
    11: _i(11, "Robots.txt and sitemap.xml review", "AUTO", "P", "httpx", "recon"),
    12: _i(12, "JavaScript file analysis (endpoints, secrets)", "AUTO", "P", "linkfinder+gitleaks+regex", "recon"),
    13: _i(13, "Error handling and verbose banner checks", "AUTO", "S", "httpx+nuclei", "recon"),
    14: _i(14, "Third-party integrations discovery", "AUTO", "P", "regex", "recon"),

    # --- auth / session ----------------------------------------------------
    15: _i(15, "Login brute-force resistance", "ASSIST", "I", "hydra+httpx", "auth_session", requires=("roles", "intrusive")),
    16: _i(16, "Username/email enumeration", "ASSIST", "A", "httpx", "auth_session", requires=("roles", "wordlists")),
    17: _i(17, "Password policy enforcement", "ASSIST", "I", "httpx", "auth_session", requires=("roles", "intrusive")),
    18: _i(18, "OTP / MFA enforcement and bypass checks", "ASSIST", "S", "endpoint detection", "auth_session", "Bypass is manual.", requires=("roles",)),
    19: _i(19, "Session fixation", "ASSIST", "A", "httpx", "auth_session", requires=("roles",)),
    20: _i(20, "Session hijacking (cookie theft scenarios)", "MANUAL", "P", "manual", "auth_session", "Only cookie flags are automated (21)."),
    21: _i(21, "Cookie flags (Secure, HttpOnly, SameSite)", "AUTO", "P", "headers.py", "auth_session"),
    22: _i(22, "Logout invalidation", "ASSIST", "A", "httpx", "auth_session", requires=("roles",)),
    23: _i(23, "Concurrent session handling", "ASSIST", "A", "httpx", "auth_session", requires=("roles",)),
    24: _i(24, "Password reset flow validation", "ASSIST", "I", "httpx", "auth_session", requires=("roles", "intrusive")),

    # --- authorization -----------------------------------------------------
    25: _i(25, "Horizontal privilege escalation (IDOR)", "ASSIST", "A", "idor.py", "authorization", requires=("roles",)),
    26: _i(26, "Vertical privilege escalation", "ASSIST", "A", "httpx", "authorization", requires=("roles", "admin_paths")),
    27: _i(27, "Forced browsing", "AUTO", "A", "ffuf+nuclei", "authorization", "Python fallback when ffuf absent."),
    28: _i(28, "Role-based access enforcement", "ASSIST", "A", "httpx", "authorization", requires=("roles", "admin_paths")),
    29: _i(29, "Parameter tampering for restricted resources", "ASSIST", "A", "arjun+httpx", "authorization", requires=("roles",)),
    30: _i(30, "Direct object reference manipulation", "ASSIST", "A", "idor.py", "authorization", requires=("roles",)),
    31: _i(31, "Business function abuse via role switching", "ASSIST", "I", "httpx", "authorization", requires=("roles", "workflows", "intrusive")),
    76: _i(76, "Default credentials", "ASSIST", "I", "hydra+nuclei", "authorization", requires=("intrusive",)),

    # --- injection ---------------------------------------------------------
    32: _i(32, "SQL Injection (GET, POST, JSON, headers)", "AUTO", "I", "sqlmap+nuclei+form_fuzz", "injection", requires=("intrusive",)),
    33: _i(33, "Blind SQL Injection (time/error based)", "AUTO", "I", "sqlmap+interactsh", "injection", requires=("intrusive",)),
    34: _i(34, "Cross-Site Scripting (Reflected, Stored, DOM)", "AUTO", "A", "dalfox+nuclei+form_fuzz", "injection"),
    35: _i(35, "Command Injection", "AUTO", "I", "commix+nuclei", "injection", requires=("intrusive",)),
    36: _i(36, "OS Injection", "AUTO", "I", "commix+nuclei", "injection", requires=("intrusive",)),
    37: _i(37, "XPath Injection", "AUTO", "A", "nuclei+httpx", "injection"),
    38: _i(38, "LDAP Injection", "AUTO", "A", "nuclei+httpx", "injection"),
    39: _i(39, "Template Injection (SSTI)", "AUTO", "I", "tplmap+nuclei", "injection", requires=("intrusive",)),
    40: _i(40, "HTTP Header Injection", "AUTO", "A", "httpx+nuclei", "injection"),
    41: _i(41, "CRLF Injection", "AUTO", "A", "httpx+nuclei", "injection"),

    # --- upload / path -----------------------------------------------------
    42: _i(42, "Unrestricted file upload", "ASSIST", "I", "httpx", "upload_path", requires=("intrusive", "upload_endpoints")),
    43: _i(43, "MIME type bypass", "ASSIST", "I", "httpx", "upload_path", requires=("intrusive", "upload_endpoints")),
    44: _i(44, "Double extension bypass", "ASSIST", "I", "httpx", "upload_path", requires=("intrusive", "upload_endpoints")),
    45: _i(45, "File size restriction bypass", "ASSIST", "I", "httpx", "upload_path", requires=("intrusive", "upload_endpoints")),
    46: _i(46, "Malicious file execution", "ASSIST", "D", "httpx", "upload_path", requires=("intrusive", "allow_execution", "upload_endpoints")),
    47: _i(47, "File overwrite", "MANUAL", "D", "manual", "upload_path", "Never automated."),
    48: _i(48, "Path traversal (../)", "AUTO", "A", "nuclei+httpx", "upload_path"),
    49: _i(49, "Local File Inclusion (LFI)", "AUTO", "A", "nuclei+interactsh", "upload_path"),
    50: _i(50, "Remote File Inclusion (RFI)", "AUTO", "A", "nuclei+interactsh", "upload_path"),

    # --- business logic ----------------------------------------------------
    51: _i(51, "Workflow bypass", "ASSIST", "I", "workflow runner", "business_logic", requires=("workflows", "intrusive")),
    52: _i(52, "Step skipping", "ASSIST", "I", "workflow runner", "business_logic", requires=("workflows", "intrusive")),
    53: _i(53, "Price/tax/discount manipulation", "ASSIST", "I", "parameter mutation", "business_logic", requires=("workflows", "intrusive")),
    54: _i(54, "Coupon reuse and stacking", "ASSIST", "I", "workflow replay", "business_logic", requires=("workflows", "intrusive")),
    55: _i(55, "Race condition attacks", "ASSIST", "I", "concurrent requests", "business_logic", requires=("workflows", "intrusive")),
    56: _i(56, "Order manipulation", "ASSIST", "I", "parameter mutation", "business_logic", requires=("workflows", "intrusive")),
    57: _i(57, "Replay attacks", "ASSIST", "A", "request replay", "business_logic", requires=("workflows",)),
    58: _i(58, "Status manipulation", "ASSIST", "I", "parameter mutation", "business_logic", requires=("workflows", "intrusive")),
    59: _i(59, "Logic abuse without technical exploit", "MANUAL", "P", "manual", "business_logic"),

    # --- client side -------------------------------------------------------
    60: _i(60, "DOM-based XSS", "ASSIST", "A", "headless nuclei+dalfox", "client_side", requires=("headless",)),
    61: _i(61, "JavaScript security flaws", "MANUAL", "P", "manual", "client_side"),
    62: _i(62, "Insecure local/session storage usage", "AUTO", "A", "JS regex", "client_side"),
    63: _i(63, "Sensitive data exposure in JS", "AUTO", "P", "gitleaks+regex", "client_side"),

    # --- transport ---------------------------------------------------------
    64: _i(64, "Clickjacking (X-Frame-Options)", "AUTO", "P", "headers.py", "transport"),
    65: _i(65, "CORS misconfiguration", "AUTO", "S", "headers.py+httpx", "transport"),
    66: _i(66, "Open redirects", "AUTO", "A", "httpx+nuclei", "transport"),
    67: _i(67, "TLS version and cipher strength", "AUTO", "P", "testssl.sh+sslscan+ssl", "transport"),
    68: _i(68, "Weak ciphers (CBC, RC4, 3DES)", "AUTO", "P", "testssl.sh", "transport"),
    69: _i(69, "Certificate validation", "AUTO", "P", "testssl.sh+ssl", "transport"),

    # --- misconfiguration --------------------------------------------------
    70: _i(70, "Insecure hashing (MD5, SHA1)", "SOURCE", "P", "source scan", "misconfig", requires=("source_dir",)),
    71: _i(71, "Predictable tokens", "AUTO", "A", "entropy analysis", "misconfig"),
    72: _i(72, "Hardcoded secrets", "SOURCE", "P", "gitleaks+trufflehog", "misconfig", requires=("source_dir",)),
    73: _i(73, "Insecure key management", "SOURCE", "P", "exposed files+manual", "misconfig", requires=("source_dir",)),
    74: _i(74, "Security headers missing", "AUTO", "P", "headers.py", "misconfig"),
    75: _i(75, "Directory listing", "AUTO", "S", "ffuf+nuclei+httpx", "misconfig"),
    77: _i(77, "Debug mode enabled", "AUTO", "S", "httpx+nuclei", "misconfig"),
    78: _i(78, "Stack trace exposure", "AUTO", "S", "httpx+nuclei", "misconfig"),
    79: _i(79, "Backup/config file exposure", "AUTO", "S", "headers.py+ffuf", "misconfig"),
    80: _i(80, "Open admin interfaces", "AUTO", "S", "ffuf+nuclei", "misconfig"),
    81: _i(81, "Insecure deserialization", "AUTO", "A", "nuclei+interactsh", "misconfig", "Covered by Nuclei vulnerability templates."),
    82: _i(82, "Dependency vulnerabilities", "SOURCE", "P", "trivy+pip-audit+npm audit", "misconfig", requires=("source_dir",)),
    83: _i(83, "Sensitive data in logs", "SOURCE", "P", "source scan+exposed logs", "misconfig", requires=("source_dir",)),
    84: _i(84, "Improper error messages", "AUTO", "S", "httpx", "misconfig"),
    85: _i(85, "Stack trace leakage", "AUTO", "S", "httpx+nuclei", "misconfig"),

    # --- logging / monitoring ----------------------------------------------
    86: _i(86, "Missing audit logs", "MANUAL", "P", "manual", "logging_monitoring"),
    87: _i(87, "Log injection", "ASSIST", "A", "CRLF probes", "logging_monitoring", requires=("workflows",)),
    88: _i(88, "Insufficient monitoring for attacks", "MANUAL", "P", "manual", "logging_monitoring"),

    # --- resilience --------------------------------------------------------
    89: _i(89, "Rate limiting enforcement", "AUTO", "A", "httpx", "resilience"),
    90: _i(90, "Resource exhaustion indicators", "AUTO", "S", "httpx", "resilience"),
    91: _i(91, "Regex DoS (ReDoS)", "ASSIST", "I", "timing probes", "resilience", requires=("intrusive",)),
    92: _i(92, "Pagination abuse", "AUTO", "A", "httpx", "resilience"),
    93: _i(93, "API flooding (non-intrusive)", "AUTO", "S", "httpx", "resilience"),
}


def load_checklist(path: Optional[Path] = None) -> Dict[int, ChecklistItem]:
    """Overlay titles from checklist.txt onto the embedded metadata."""
    candidates = [path] if path else [
        ROOT / "checklist.txt",
        Path(sys.prefix) / "share" / "vapt-scanner" / "checklist.txt",
    ]
    titles: Dict[int, str] = {}
    for candidate in candidates:
        try:
            lines = candidate.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            if "\t" not in line:
                continue
            number, title = line.split("\t", 1)
            if number.strip().isdigit():
                titles[int(number.strip())] = title.strip()
        if titles:
            break

    result: Dict[int, ChecklistItem] = {}
    for id_, item in ITEMS.items():
        title = titles.get(id_, item.title)
        result[id_] = ChecklistItem(
            id_, title, item.status, item.safety, item.engine, item.module,
            item.notes, item.requires,
        )
    return result


COVERED = "COVERED"
PARTIAL = "PARTIAL"
NEEDS_CONFIG = "NEEDS_CONFIG"
NEEDS_SOURCE = "NEEDS_SOURCE"
SKIPPED = "SKIPPED"
MANUAL = "MANUAL"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
PENDING = "PENDING"


class Coverage:
    """Tracks the execution state of every checklist item."""

    DEFAULT = {
        "AUTO": PENDING,
        "ASSIST": NEEDS_CONFIG,
        "SOURCE": NEEDS_SOURCE,
        "MANUAL": MANUAL,
    }

    def __init__(self, items: Optional[Dict[int, ChecklistItem]] = None):
        self.items = items or load_checklist()
        self.statuses: Dict[int, str] = {
            id_: self.DEFAULT[item.status] for id_, item in self.items.items()
        }
        self.reasons: Dict[int, str] = {}
        self.counts: Dict[int, int] = {}

    def note(self, id_: int, status: str, reason: str = "", findings: int = 0) -> None:
        if id_ not in self.statuses:
            return
        current = self.statuses[id_]
        # Never downgrade a real result to a softer status.
        rank = {PENDING: 0, NEEDS_CONFIG: 0, NEEDS_SOURCE: 0, SKIPPED: 1,
                PARTIAL: 2, COVERED: 3, OUT_OF_SCOPE: 4, MANUAL: 4}
        if rank.get(status, 1) >= rank.get(current, 1):
            self.statuses[id_] = status
        if reason:
            self.reasons[id_] = reason
        if findings:
            self.counts[id_] = self.counts.get(id_, 0) + findings
            if status == PENDING:
                self.statuses[id_] = COVERED

    def apply_findings(self, findings: List[dict]) -> None:
        for finding in findings:
            id_ = finding.get("checklist_id")
            if not isinstance(id_, int):
                continue
            status = PARTIAL if finding.get("partial") else COVERED
            self.note(id_, status, findings=1)

    def summary(self) -> dict:
        totals: Dict[str, int] = {}
        for status in self.statuses.values():
            totals[status] = totals.get(status, 0) + 1
        rows = []
        for id_ in sorted(self.items):
            item = self.items[id_]
            rows.append({
                "id": id_,
                "title": item.title,
                "status": self.statuses[id_],
                "reason": self.reasons.get(id_, ""),
                "findings": self.counts.get(id_, 0),
                "module": item.module,
                "safety": item.safety,
                "status_class": item.status,
            })
        covered = totals.get(COVERED, 0)
        return {
            "total": len(self.items),
            "covered": covered,
            "partial": totals.get(PARTIAL, 0),
            "percent": round(100 * (covered + 0.5 * totals.get(PARTIAL, 0)) / len(self.items), 1),
            "totals": totals,
            "rows": rows,
        }
