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

    # --- network / Nmap NSE (v1.2.0) ---------------------------------------
    94: _i(94, "TCP port discovery (authorized network scope)", "ASSIST", "S", "nmap", "network", requires=("network_authorization", "tool:nmap")),
    95: _i(95, "UDP port discovery (authorized network scope)", "ASSIST", "A", "nmap", "network", requires=("network_authorization", "intrusive", "tool:nmap")),
    96: _i(96, "Service and version detection via Nmap", "ASSIST", "S", "nmap -sV", "network", requires=("network_authorization", "tool:nmap")),
    97: _i(97, "OS fingerprinting via Nmap", "ASSIST", "S", "nmap -O", "network", requires=("network_authorization", "tool:nmap")),
    98: _i(98, "Safe NSE script execution", "ASSIST", "S", "nmap --script (curated safe)", "network", requires=("network_authorization", "tool:nmap")),
    99: _i(99, "Intrusive NSE script execution", "ASSIST", "I", "nmap --script (curated intrusive)", "network", requires=("network_authorization", "intrusive", "tool:nmap")),
    100: _i(100, "Dangerous NSE script execution (gated)", "ASSIST", "D", "nmap --script (curated dangerous)", "network", "Requires --intrusive and --allow-execution.", requires=("network_authorization", "intrusive", "allow_execution", "tool:nmap")),

    # --- DNS / domain security (v1.2.1) ------------------------------------
    101: _i(101, "DNS record enumeration (DNSRecon)", "ASSIST", "P", "dnsrecon (no AXFR flags)", "dns", requires=("engagement", "dns_authorization")),
    102: _i(102, "Subdomain discovery (Subfinder/Amass)", "ASSIST", "P", "subfinder+amass", "dns", requires=("engagement", "dns_authorization")),
    103: _i(103, "Controlled DNS zone transfer verification (AXFR)", "ASSIST", "A", "dig AXFR (authorized NS only)", "dns", "Requires explicit --dns-axfr and authorized authoritative nameservers.", requires=("engagement", "dns_authorization", "dns_axfr")),
    104: _i(104, "DNSSEC record review and authoritative DNS", "ASSIST", "P", "dns records", "dns", "Record review only; no cryptographic DNSSEC validation is performed.", requires=("engagement", "dns_authorization")),
    105: _i(105, "Email domain security (SPF/DMARC/DKIM)", "ASSIST", "P", "dns TXT records", "dns", requires=("engagement", "dns_authorization")),

    # --- browser-assisted automation (v1.3.0) -------------------------------
    106: _i(106, "Browser-assisted crawling (Playwright/Chromium)", "ASSIST", "P", "playwright chromium", "browser", "Requires --browser in addition to engagement authorization.", requires=("engagement", "browser_authorization", "browser")),
    107: _i(107, "JS/SPA endpoint discovery (REST/GraphQL/WebSocket/XHR/Fetch)", "ASSIST", "P", "browser network capture", "browser", "Requires --browser in addition to engagement authorization.", requires=("engagement", "browser_authorization", "browser")),
    108: _i(108, "Katana JS-aware crawling (complementary)", "ASSIST", "A", "katana -jc", "browser", "Requires --katana; does not replace the built-in HTTP crawler.", requires=("engagement", "browser_authorization", "katana", "tool:katana")),
    109: _i(109, "Runtime DOM XSS verification in browser", "ASSIST", "A", "playwright JS execution", "browser", "Requires explicit browser_js_execution_authorization and --browser-js.", requires=("engagement", "browser_authorization", "browser_js", "browser_js_execution")),

    # --- advanced API security (v1.4.0) -------------------------------------
    110: _i(110, "API surface discovery from REST/GraphQL observations", "ASSIST", "P", "crawl/browser observations", "api", "Requires --api and engagement api_scan_authorization.", requires=("api", "api_authorization")),
    111: _i(111, "OpenAPI/Swagger contract ingestion and schema review", "ASSIST", "P", "OpenAPI JSON/YAML", "api", "Requires --api-spec; URL specs must be in explicit scope.", requires=("api", "api_authorization", "api_spec")),
    112: _i(112, "API authentication coverage by configured role", "ASSIST", "S", "httpx role requests", "api", "Requires configured engagement roles and api_scan_authorization.", requires=("api", "api_authorization", "roles")),
    113: _i(113, "Two-user BOLA / object-level authorization", "ASSIST", "S", "two-role HTTP comparison", "api", "Requires two test accounts, an active testing window, explicit scope and a disposable test resource.", requires=("api", "api_multi_user", "disposable_resource")),
    114: _i(114, "BFLA / function-level authorization", "ASSIST", "S", "two-role function check", "api", "Requires admin_paths, two accounts and a disposable test resource.", requires=("api", "api_multi_user", "disposable_resource", "admin_paths")),
    115: _i(115, "Mass assignment / property authorization", "ASSIST", "I", "bounded JSON property probe", "api", "Requires --intrusive and a disposable test resource.", requires=("api", "api_multi_user", "disposable_resource", "intrusive")),
    116: _i(116, "Safe API injection probes (JSON/query/header)", "ASSIST", "S", "bounded benign markers", "api", "No OS commands, brute force or destructive payloads.", requires=("api", "api_authorization")),
    117: _i(117, "Bounded API rate-limit observation", "ASSIST", "S", "client-paced bounded burst", "api", "Client-paced bursts are never treated as confirmed rate-limit findings.", requires=("api", "api_authorization")),
    118: _i(118, "GraphQL introspection exposure", "ASSIST", "P", "introspection query", "api", "Requires --graphql-endpoint; schema content is required for confirmation.", requires=("graphql", "api_authorization")),
    119: _i(119, "Bounded GraphQL depth/batch/complexity probes", "ASSIST", "S", "fixed low-cost queries", "api", "No resource-exhaustion queries; requires a disposable test resource.", requires=("graphql", "api_authorization", "disposable_resource")),
    120: _i(120, "GraphQL field/object authorization", "ASSIST", "S", "two-role GraphQL comparison", "api", "Requires two accounts, active window, explicit scope and a disposable resource.", requires=("graphql", "api_multi_user", "disposable_resource")),
    121: _i(121, "API business-logic state verification", "ASSIST", "I", "configured workflow replay", "api", "Requires --intrusive, configured workflows and a disposable test resource.", requires=("api", "api_multi_user", "disposable_resource", "workflows", "intrusive")),
    122: _i(122, "Schemathesis schema-based API testing (optional)", "ASSIST", "A", "schemathesis", "api", "Requires --schemathesis, --api-spec and the optional tool.", requires=("api", "api_authorization", "schemathesis", "tool:schemathesis")),
    123: _i(123, "OWASP ZAP API testing (optional)", "ASSIST", "A", "zap api scan", "api", "Requires --zap and the optional tool; output stays manual until verified.", requires=("api", "api_authorization", "zap", "tool:zap")),

    # --- infrastructure / cloud security (v1.5.0) ----------------------------
    124: _i(124, "Infrastructure service inventory (single authorized Nmap pass)", "ASSIST", "S", "nmap (cached once)", "infrastructure", "Requires infrastructure and network authorization, active window and explicit scope.", requires=("infrastructure", "infrastructure_authorization", "infrastructure_ready", "network_authorization", "tool:nmap")),
    125: _i(125, "Exposed administrative and management services", "ASSIST", "S", "cached service inventory", "infrastructure", "Port and banner observations alone are never confirmation.", requires=("infrastructure", "infrastructure_authorization", "infrastructure_ready", "network_authorization", "tool:nmap")),
    126: _i(126, "Database service exposure review", "ASSIST", "S", "cached service inventory", "infrastructure", "No authentication attempts or database queries are performed.", requires=("infrastructure", "infrastructure_authorization", "infrastructure_ready", "network_authorization", "tool:nmap")),
    127: _i(127, "Legacy and unencrypted management protocol review", "ASSIST", "S", "cached service inventory", "infrastructure", "Service names and versions are treated as manual observations.", requires=("infrastructure", "infrastructure_authorization", "infrastructure_ready", "network_authorization", "tool:nmap")),
    128: _i(128, "TLS protocol and cipher posture review", "ASSIST", "P", "captured TLS observation", "infrastructure", "Reuses the shared transport TLS observation; no duplicate handshake.", requires=("infrastructure", "infrastructure_authorization", "tls_evidence")),
    129: _i(129, "TLS certificate expiry and hostname review", "ASSIST", "P", "captured certificate fields", "infrastructure", "Certificate fields are evidence, not proof of exploitability.", requires=("infrastructure", "infrastructure_authorization", "tls_evidence")),
    130: _i(130, "TLS certificate chain and trust metadata review", "ASSIST", "P", "captured certificate fields", "infrastructure", "Manual until the chain is independently validated.", requires=("infrastructure", "infrastructure_authorization", "tls_evidence")),
    131: _i(131, "AWS public storage exposure review", "ASSIST", "P", "declared AWS snapshot", "infrastructure", "No AWS API is called; only an explicitly supplied snapshot is reviewed.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    132: _i(132, "AWS IAM over-privilege review", "ASSIST", "P", "declared AWS snapshot", "infrastructure", "No IAM enumeration; explicit snapshot review only.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    133: _i(133, "AWS instance metadata service exposure review", "ASSIST", "P", "declared AWS snapshot", "infrastructure", "IMDSv1 indicators are manual until validated in the account.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    134: _i(134, "Azure public blob storage exposure review", "ASSIST", "P", "declared Azure snapshot", "infrastructure", "No Azure API is called; only an explicitly supplied snapshot is reviewed.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    135: _i(135, "Azure role assignment over-privilege review", "ASSIST", "P", "declared Azure snapshot", "infrastructure", "Broad role indicators are manual until validated in the subscription.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    136: _i(136, "Azure diagnostic logging gap review", "ASSIST", "P", "declared Azure snapshot", "infrastructure", "Logging state is reviewed only from declared configuration.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    137: _i(137, "GCP public bucket IAM review", "ASSIST", "P", "declared GCP snapshot", "infrastructure", "No GCP API is called; only an explicitly supplied snapshot is reviewed.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    138: _i(138, "GCP IAM over-privilege review", "ASSIST", "P", "declared GCP snapshot", "infrastructure", "Primitive role indicators are manual until validated in the project.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    139: _i(139, "GCP logging and monitoring gap review", "ASSIST", "P", "declared GCP snapshot", "infrastructure", "Logging state is reviewed only from declared configuration.", requires=("infrastructure", "infrastructure_authorization", "cloud_authorization", "cloud_scope", "infrastructure_ready", "cloud_config")),
    140: _i(140, "Container and Kubernetes manifest exposure review", "ASSIST", "P", "declared manifests", "infrastructure", "No cluster API is called; privileged workload indicators stay manual.", requires=("infrastructure", "infrastructure_authorization", "container_manifests")),
    141: _i(141, "Trivy container/IaC configuration review (optional)", "ASSIST", "A", "trivy config", "infrastructure", "Optional tool output is preserved as evidence and never auto-confirmed.", requires=("infrastructure", "infrastructure_authorization", "container_manifests", "tool:trivy")),
    142: _i(142, "Secrets and configuration exposure review", "ASSIST", "P", "authorized source/config scan", "infrastructure", "Detected secret values are never recorded; findings stay manual for owner verification.", requires=("infrastructure", "infrastructure_authorization", "source_dir")),
    143: _i(143, "Nuclei infrastructure template review (optional)", "ASSIST", "A", "curated nuclei templates", "infrastructure", "Only exposure/misconfiguration tags on in-scope targets; output stays manual.", requires=("infrastructure", "infrastructure_authorization", "infrastructure_ready", "infrastructure_nuclei", "tool:nuclei")),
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
FAILED = "FAILED"
NOT_APPLICABLE = "NOT_APPLICABLE"


def classify_applicability(reason: str) -> str:
    """Map an applicability reason to SKIPPED or NOT_APPLICABLE."""
    text = str(reason or "").lower()
    markers = (
        "no supported", "no discovered", "no endpoints", "no relevant",
        "no target", "not applicable", "nothing to review", "no form",
    )
    if any(marker in text for marker in markers):
        return NOT_APPLICABLE
    return SKIPPED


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
        rank = {PENDING: 0, NEEDS_CONFIG: 0, NEEDS_SOURCE: 0, NOT_APPLICABLE: 1,
                SKIPPED: 1, PARTIAL: 2, COVERED: 3, FAILED: 3,
                OUT_OF_SCOPE: 4, MANUAL: 4}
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
        # The headline percentage keeps the documented denominator of all 143
        # items. Applicable-only numbers are exposed alongside it so a partial
        # run is never mistaken for full coverage.
        excluded = sum(totals.get(status, 0) for status in (
            MANUAL, OUT_OF_SCOPE, NOT_APPLICABLE,
        ))
        applicable = max(0, len(self.items) - excluded)
        return {
            "total": len(self.items),
            "covered": covered,
            "partial": totals.get(PARTIAL, 0),
            "percent": round(100 * (covered + 0.5 * totals.get(PARTIAL, 0)) / len(self.items), 1),
            "denominator": len(self.items),
            "applicable": applicable,
            "not_applicable": totals.get(NOT_APPLICABLE, 0),
            "failed": totals.get(FAILED, 0),
            "skipped": totals.get(SKIPPED, 0),
            "applicable_percent": round(
                100 * (covered + 0.5 * totals.get(PARTIAL, 0)) / applicable, 1
            ) if applicable else 0.0,
            "totals": totals,
            "rows": rows,
        }
