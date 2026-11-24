# VAPT Scanner

> **Lightweight automated vulnerability scanner for web applications**  
> Hybrid approach: custom crawler + Nuclei templates + custom security checks

## ⚠️ Legal Warning

**ONLY SCAN TARGETS YOU OWN OR HAVE EXPLICIT WRITTEN PERMISSION TO TEST.**  
Unauthorized vulnerability scanning is illegal in most jurisdictions. This tool is for authorized security testing only.

---

## Features

| Category | Checks |
|----------|--------|
| **OWASP Top 10** | SQLi, XSS, SSRF, IDOR, Broken Auth, XXE, Security Misconfiguration, etc. (via Nuclei) |
| **Security Headers** | HSTS, CSP, X-Frame-Options, COOP/COEP/CORP, Referrer-Policy, Permissions-Policy |
| **Information Disclosure** | Server version, X-Powered-By, stack traces, .git/, .env, backup files |
| **Cookie Security** | Secure, HttpOnly, SameSite flags |
| **CORS** | Wildcard origin with credentials, overly permissive policies |
| **IDOR** | Parameter fuzzing on numeric/UUID identifiers |
| **Form inputs** | Crawled forms are fuzzed per input for reflected XSS and SQL error disclosure (safe inputs only; GET by default) |
| **JWT** | `none` algorithm, weak secrets, missing claims, sensitive data in payload |
| **Tech Detection** | 50+ frameworks, CMS, servers, JS libraries |
| **93-Point Checklist** | Full VAPT checklist coverage engine with per-item status, safety gates and manual handoff |
| **External Tools** | Optional wrappers for sqlmap, commix, ffuf, subfinder, whatweb, wafw00f, nmap, testssl.sh, gitleaks, trivy and more — Python fallbacks when absent |
| **Engagement Config** | Roles, credentials, workflows, admin paths, upload endpoints and exclusions from YAML |
| **Reporting** | Interactive HTML (offline) + JSON (machine-readable), both with checklist coverage tables |

---

## Quick Start

### Option 1: Docker (Recommended)
```bash
# Build
docker build -t vapt-scanner .

# Run full scan
docker run --rm vapt-scanner \
  --target https://example.com \
  --profile full \
  --output /reports/report.html

# Mount output directory
docker run --rm -v $(pwd)/reports:/reports vapt-scanner \
  --target https://example.com --profile full --output /reports/report.html
```

### Option 2: Local Python
```bash
# Install dependencies
pip install -r requirements.txt

# Run scan
python scan.py --target https://example.com --profile full --output report.html
```

### Option 3: Installable Python package
Kali/Debian mark the system Python as externally managed, so use a virtual
environment. The trailing `.` means “install the project in the current
directory” — do not omit it:

```bash
cd vapt-scanner
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .          # or: python -m pip install -e .

vapt-scanner --target https://example.com --profile full --output report.html
python -m scan --help            # equivalent entry point via scan.py
```

If you only want to run from the checkout without installing, activate the venv
and use `python -m pip install -r requirements.txt` followed by
`python scan.py --target ...`.

The wheel installs the CLI entry point, the `scanner` package, and the custom
Nuclei templates under `share/vapt-scanner/templates`.

### Nuclei binary and templates
- An existing `nuclei` on `PATH` (or `VAPT_NUCLEI_PATH`) is reused; otherwise the
  pinned release is downloaded into `vendor/nuclei/` (or `~/.cache/vapt-scanner/`).
- Community templates are discovered via `VAPT_TEMPLATES_DIR`, the project
  `templates/` directory, the installed data directory, `~/.config/nuclei/templates`
  or `~/nuclei-templates`.
- Profile categories map to `http/<category>` directories (`tokens` →
  `token-spray`); the bundled `templates/custom/` checks are always added to
  Nuclei scans.
- The CLI supports both `-json` and `-j` style Nuclei output across versions.

### Scope authorization
`--scope-file` parses the YAML file, verifies the target is inside `in_scope` and
outside `out_of_scope`, and refuses to exceed `constraints.max_requests_per_second`.
A placeholder signature is reported as a warning (GPG verification is not
performed automatically), so confirm authorization out of band.

### 93-Point Checklist Engine

Every finding is attributed to one of the 93 checklist items from
`checklist.txt`. Reports include a coverage table with these statuses:

| Status | Meaning |
|--------|---------|
| `COVERED` | Check ran successfully (with or without findings) |
| `PARTIAL` | Partial automation; manual verification still needed |
| `NEEDS_CONFIG` | Requires roles/workflows in `--engagement` |
| `NEEDS_SOURCE` | Requires `--source-dir` or `engagement.source_dir` |
| `SKIPPED` | Tool missing, intrusive opt-in absent, or check timed out |
| `MANUAL` | No safe automation; included in the manual-handoff section |
| `OUT_OF_SCOPE` | Excluded by engagement configuration |

Safety levels: `P` passive, `S` safe, `A` active, `I` intrusive, `D` dangerous.
Intrusive (`I`) checks require `--intrusive`; dangerous (`D`) checks additionally
require `--allow-execution`. Nothing intrusive runs in the default `full`
profile.

### Engagement file

```yaml
engagement:
  name: staging-assessment
  environment: staging
  testing_window: "2026-11-25..2026-11-27"
  exclusions: [dos, social_engineering, file_overwrite]
  roles:
    admin:
      login:
        url: /login
        method: POST
        fields: {username: admin, password: "..."}
      session_header: "Cookie: session=..."
    user:
      token: "Bearer ..."
  workflows:
    checkout:
      - {url: /cart/add, method: POST, params: {product_id: "1", price: "100"}}
      - {url: /checkout, method: POST, params: {total: "100", status: "pending"}}
  admin_paths: [/admin, /administrator]
  upload_endpoints: [/upload]
  source_dir: /path/to/app
  headless: false
```

A testing window outside today's date causes the scan to refuse to run.
Exclusions disable matching checks by tag (`intrusive`, `dangerous`, `active`,
`safe`, `passive`) or by check ID.

---

## Scan Profiles

| Profile | Description | Use Case |
|---------|-------------|----------|
| `quick` | Headers + Critical/High Nuclei only | Fast triage, CI/CD gate |
| `full` | All Nuclei templates + all custom checks + checklist coverage | Comprehensive assessment |
| `api` | No crawl, headers + IDOR + JWT + API templates | API security review |
| `headers` | Security headers only | Configuration audit |
| `recon` | Passive recon + fingerprinting checks only | Footprinting without active probes |
| `safe` | All non-intrusive checklist checks | Broad coverage without state changes |
| `auth` | Auth/session + authorization checks (needs `--engagement`) | Role and session testing |
| `intrusive` | All checks (requires `--intrusive`) | Authorized deep testing |
| `checklist` | All 93 checklist items + coverage reporting | Full VAPT engagement |

```bash
# Quick scan (30-60 seconds)
python scan.py -t https://example.com -p quick

# Full scan (2-5 minutes)
python scan.py -t https://example.com -p full -o report.html

# API scan with auth
python scan.py -t https://api.example.com -p api \
  --auth-header "Authorization: Bearer <token>"
```

---

## Command Reference

```
python scan.py --target URL [OPTIONS]

Required:
  -t, --target TEXT        Target URL (e.g., https://example.com)

Scan Options:
  -p, --profile TEXT       Scan profile: quick, full, api, headers, recon,
                           safe, auth, intrusive, checklist (default: full)
  -r, --rate-limit INT     Max requests/second (default: 10)
  --max-depth INT          Max crawl depth (default: 3)
  --max-urls INT           Max URLs to crawl (default: 200)
  --nuclei-timeout SEC     Stop Nuclei after SEC seconds (default: 300)
  --check-timeout SEC      Stop any single checklist check after SEC (default: 30)
  --fuzz-post              Also fuzz POST form inputs (may change state)

Authentication & Engagement:
  --auth-header TEXT       Authorization header value
  --cookie TEXT            Cookie string
  --engagement PATH        YAML with roles, workflows, exclusions, test window,
                           admin paths and upload endpoints
  --source-dir PATH        Source tree / SBOM for SOURCE checklist items
  --headless               Enable headless-browser checks (DOM XSS)

Output:
  -o, --output PATH        Output file (.html or .json)
  --no-verify-ssl          Disable SSL certificate verification

Progress display:
  Every phase shows an indeterminate heartbeat with elapsed time. Nuclei also
  streams findings and its own -stats lines (every 10s) into that line, e.g.
  `Nuclei | 7 findings | 42s | Requests: 1200`. Use `--nuclei-timeout` to cap
  long template runs and `--check-timeout` to bound slow external tools.

Safety:
  --dry-run                Show scan plan without executing
  --scope-file PATH        Path to signed scope authorization file
  --intrusive              Enable intrusive checks (brute force, injection,
                           uploads, business-logic mutation)
  --allow-execution        Enable malicious-file execution probes
                           (requires --intrusive)
```

---

## Output Examples

### HTML Report (Interactive)
- **Collapsible findings** grouped by severity
- **Search & filter** by keyword/severity
- **Copy-as-cURL** for reproduction
- **Self-contained** — works offline
- **Recon data** included (URLs, forms, endpoints)

### JSON Report (Machine-Readable)
```json
{
  "target": "https://example.com",
  "profile": "full",
  "duration": 45.2,
  "recon": {
    "urls": ["https://example.com/", "https://example.com/login"],
    "forms": [{"action": "/login", "method": "POST", "inputs": [...]}],
    "tech_stack": ["Nginx", "React", "Node.js"],
    "endpoints": [...]
  },
  "findings": [
    {
      "type": "missing_header",
      "name": "Missing Content Security Policy (CSP)",
      "severity": "high",
      "description": "Mitigates XSS and data injection attacks",
      "url": "https://example.com/",
      "checklist_id": 74,
      "recommendation": "Implement restrictive CSP...",
      "evidence": "Header 'content-security-policy' not present"
    }
  ],
  "coverage": {
    "total": 93,
    "covered": 85,
    "partial": 0,
    "percent": 91.4,
    "totals": {"COVERED": 85, "MANUAL": 7, "SKIPPED": 1},
    "rows": [{"id": 74, "title": "...", "status": "COVERED", "findings": 1}]
  }
}
```

---

## CI/CD Integration

Two GitHub Actions workflows are included:

| Workflow | Trigger | What it does |
|----------|---------|--------------|
| `.github/workflows/ci.yml` | push / PR / manual | Offline tests, CLI verification, wheel build. **Never scans a target.** |
| `.github/workflows/authorized-scan.yml` | manual only | Requires an explicit target **and** a `YES - I am authorized` confirmation. No default target, no automatic scans. Placeholder targets are refused. Intrusive checks are never enabled. |

To run a scan in CI, dispatch `Authorized VAPT Scan` manually and provide the
target, profile, and (optionally) a committed signed scope file. The JSON report
is uploaded as a workflow artifact.

### Fail on High/Critical Findings
```bash
# Exit code 0 = no high/critical, 1 = findings found
python scan.py -t https://example.com -p quick -o report.json
python -c "
import json, sys
data = json.load(open('report.json'))
high_crit = [f for f in data['findings'] if f['severity'] in ('high', 'critical')]
sys.exit(1 if high_crit else 0)
"
```

---

## Extending with Custom Nuclei Templates

Add `.yaml` files to `templates/custom/`:

```yaml
# templates/custom/my-check.yaml
id: my-custom-check
info:
  name: My Custom Check
  severity: high
  tags: custom,business-logic
http:
  - method: GET
    path: "{{BaseURL}}/api/admin"
    matchers:
      - type: status
        status: [200]
```

They're automatically included in `full` and `api` profiles.

---

## Architecture

```
scan.py (CLI)
  └── scanner/
      ├── config.py           # Profiles & configuration
      ├── checklist.py        # 93-item model + coverage tracking
      ├── engagement.py       # Roles, workflows, exclusions, testing window
      ├── context.py          # Shared scan state + scope guard
      ├── tools/registry.py   # External tool detection, timeouts, install hints
      ├── checks/              # 93-item checklist engine
      │   ├── recon.py, auth_session.py, authorization.py
      │   ├── injection.py, upload_path.py, business_logic.py
      │   ├── client_side.py, transport.py, misconfig.py
      │   ├── logging_monitoring.py, resilience.py
      │   └── legacy.py       # Attribute legacy/Nuclei findings to checklist IDs
      ├── recon/              # Reconnaissance
      │   ├── crawler.py      # BFS crawler (depth-limited, same-origin)
      │   ├── tech_detect.py  # 50+ technology signatures
      │   └── endpoints.py    # Parameter extraction, IDOR candidates
      ├── engine/             # Scanning engine
      │   ├── rate_limiter.py # Token bucket rate limiting
      │   ├── nuclei_wrapper.py # Nuclei binary management + execution
      │   └── custom_checks/  # Original Python checks
      │       ├── headers.py   # Security headers, cookies, exposed files
      │       ├── idor.py      # IDOR parameter fuzzing
      │       ├── form_fuzz.py # Reflected XSS / SQLi probes on crawled form inputs
      │       └── jwt.py       # JWT vulnerability analysis
      └── report/             # Reporting
          ├── json_report.py  # JSON output
          └── html_report.py  # Interactive HTML + coverage table + manual handoff
```

---

## Safety Features

- **Rate limiting** (token bucket, configurable)
- **Same-origin enforcement** (no OOB by default); per-request scope guard in `ScanContext`
- **Safety gates**: intrusive checks need `--intrusive`; execution probes need `--allow-execution`; source checks need `--source-dir`
- **Per-check timeouts** (`--check-timeout`, default 30s) prevent slow tools from hanging the scan
- **Engagement exclusions** disable matching checks by tag or ID
- **Testing window enforcement** refuses scans outside the authorized dates
- **Form fuzzing is opt-in per method**: `full` fuzzes GET form inputs only; POST forms require `--fuzz-post`. Password, file, hidden and token/csrf inputs are skipped.
- **Scope file support** (require signed authorization)
- **Dry-run mode** (preview without execution)
- **Missing tools report SKIPPED with install hints** — never a false pass
- **Clear banner warnings** on every run

---

## Requirements

- Python 3.11+
- Docker (for containerized usage)
- Nuclei templates (auto-downloaded on first run)

---

## Documentation

- [README.md](README.md) — this guide
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and check-writing rules
- [SECURITY.md](SECURITY.md) — reporting vulnerabilities in this project and the safety model
- [scope-template.yaml](scope-template.yaml) — authorization file template

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: fork, add checks or templates,
include offline tests, and never commit generated reports, credentials, or real
scope files.

---

## Disclaimer

This tool is provided for **authorized security testing only**.  
The authors assume no liability for misuse or damage caused by this tool.  
Always obtain written permission before scanning any target.