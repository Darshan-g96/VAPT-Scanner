# VAPT Scanner

> **Lightweight automated vulnerability scanner for web applications**  
> Hybrid approach: custom crawler + Nuclei templates + custom security checks  
> 15-stage master scan with HTML/JSON/CSV reports and SHA-256 evidence verification

## ⚠️ Legal Warning — Read First

**ONLY SCAN TARGETS YOU OWN OR HAVE EXPLICIT WRITTEN PERMISSION TO TEST.**  
Unauthorized vulnerability scanning is illegal in most jurisdictions. This tool is for authorized security testing only. If you do not have written permission from the target's owner, stop here.

---

## 🎯 One-Liner for Beginners

If you already have Python 3.11+ on Linux:

```bash
python scan.py --wizard
```

That's it. The wizard asks what you want to scan, which areas you're authorized for, creates a safe engagement file, asks for credentials with hidden prompts, prints a masked command, and waits for your confirmation before running anything.

If you need to install everything from scratch, read the section below for your operating system.

---

## 📦 Installation — Choose Your Platform

### Option A: Linux (Recommended — Kali, Ubuntu, Debian)

**Step 1 — Install Python 3.11+**

Open a terminal and run:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip
```

Check your version:

```bash
python3 --version
```

You should see Python 3.11 or higher.

**Step 2 — Get the scanner code**

```bash
git clone https://github.com/your-org/vapt-scanner.git
cd vapt-scanner
```

*(If you don't have git, download the ZIP from GitHub and extract it.)*

**Step 3 — Create a project virtual environment**

```bash
python3 -m venv .venv-vapt
source .venv-vapt/bin/activate
```

You'll see `(.venv-vapt)` at the start of your terminal prompt. That means it's active.

**Step 4 — Install Python dependencies**

```bash
pip install -r requirements.txt
pip install .
```

**Step 5 — Install external tools (one command, checks first)**

```bash
bash scripts/setup_dependencies.sh
```

What this does:

- Checks if tools like `nmap`, `dig`, `amass`, `chromium`, `nodejs`, `testssl.sh`, `trivy`, `gitleaks` are already installed
- Installs only the ones that are missing (using `sudo` if needed)
- Installs Python packages (`dnsrecon`, `playwright`, `schemathesis`) into `.venv-vapt` so Kali's protected system Python is never modified
- Checks free disk space first — aborts early if you have less than 500 MB free, with a cleanup hint (`sudo apt-get clean`)
- Never reinstalls tools already present
- Prints a scanner inventory at the end (shows `Detected installed: X/13; missing: Y`)

After it finishes, activate the venv in any new terminal:

```bash
source .venv-vapt/bin/activate
```

**Step 6 — Run your first scan**

```bash
python scan.py --wizard
```

---

### Option B: Windows

**Step 1 — Install Python**

1. Go to https://www.python.org/downloads/windows/
2. Download the latest **Python 3.11 or higher** installer
3. Run it and **check the box "Add Python to PATH"** during installation (this is important)
4. Click **Install Now**

**Step 2 — Open PowerShell or Command Prompt**

Press `Win + R`, type `cmd` or `powershell`, and press Enter.

**Step 3 — Verify Python installed**

```powershell
python --version
```

You should see Python 3.11 or higher. If `python` isn't found, try `py` or `python3`.

**Step 4 — Get the scanner code**

Download the ZIP from GitHub, extract it, then open a terminal in that folder:

```powershell
cd C:\path\to\vapt-scanner
```

**Step 5 — Create a virtual environment**

```powershell
python -m venv .venv-vapt
.venv-vapt\Scripts\activate
```

You should see `(.venv-vapt)` in your prompt.

**Step 6 — Install Python dependencies**

```powershell
pip install -r requirements.txt
pip install .
```

**Step 7 — Install external tools**

The Linux setup script (`scripts/setup_dependencies.sh`) uses `apt-get` and will not work on Windows. Install what you can manually:

| Tool | Windows install |
|------|-----------------|
| `nmap` | Download from https://nmap.org/download.html |
| `dig` | Part of BIND; optional |
| `chromium` | Download from https://www.chromium.org/getting-involved/download-chromium |
| `nodejs` | Download from https://nodejs.org/ |

Missing tools are **not** fatal — the scanner will run web checks and mark missing-tool modules as `SKIPPED`.

**Step 8 — Run your first scan**

```powershell
python scan.py --wizard
```

---

### Option C: Docker (Works on Linux, Windows, macOS)

**Step 1 — Install Docker**

- Linux: `sudo apt-get install -y docker.io`
- Windows/macOS: Install Docker Desktop from https://www.docker.com/products/docker-desktop/

**Step 2 — Build the image**

```bash
docker build -t vapt-scanner .
```

**Step 3 — Run a scan**

Create a reports folder first:

```bash
mkdir -p reports
```

Then run:

```bash
docker run --rm -v "$(pwd)/reports:/reports" vapt-scanner \
  --target https://example.com \
  --profile full \
  --output /reports/report.html \
  --json /reports/report.json \
  --csv /reports/report.csv
```

**Step 4 — Run the wizard interactively**

```bash
docker run --rm -it -v "$(pwd)/reports:/reports" vapt-scanner --wizard
```

The Docker image uses a non-root user (`scanner`) and only runs authorized checks.

---

## ✅ Verify Your Installation

Run this to make sure everything works:

```bash
python scan.py --wizard
```

You should see the welcome banner, then questions about your target, authorization, and scan choices. Type `n` or cancel at any point — nothing runs until you confirm.

Or run dry-run to see the plan without scanning:

```bash
python scan.py -t https://example.com -A --dry-run
```

---

## 🧙 Running the Wizard (Beginner Path)

The wizard is the easiest way to start. It asks in plain language:

1. **Target URL** — e.g. `https://example.com`
2. **Written authorization** — do you have permission? (required)
3. **What to scan** — website, DNS, network/Nmap, browser, API, infrastructure/cloud, or everything safe (`-A`)
4. **Which active areas you're authorized for** — selecting an area without authorizing it leaves that stage `SKIPPED`
5. **Report prefix** — files will be `prefix.html`, `prefix.json`, `prefix.csv`
6. **Engagement setup** — create a safe local engagement file (scope, testing window, authorization keys — never credentials)
7. **Credentials** — anonymous, session cookie, bearer token/API key, basic auth, or engagement roles (secrets stay hidden)
8. **Dry run first** — recommended: preview the plan without executing
9. **Confirm** — only runs after you say yes

Example output:

```text
Selected work: Website security checks, DNS and domain checks, Network discovery and Nmap
Authorized active areas: DNS and domain checks
Engagement file: report-engagement.yaml

Recommended command
===================
python scan.py -t https://example.com -A --dns-domain example.com --network-target example.com --engagement report-engagement.yaml -o report.html --json report.json --csv report.csv --dry-run
```

The secret (cookie/token) is never in that command — you set it separately with a hidden prompt:

```bash
printf 'Session cookie: '; stty -echo; read -r VAPT_SESSION_COOKIE; stty echo; printf '\n'; export VAPT_SESSION_COOKIE
python scan.py -t https://example.com -A ... --cookie-env VAPT_SESSION_COOKIE ...
```

---

## 🔐 Authorization Model (Important)

`-A` / `--all` enables **every module**, but it never grants authorization or enables dangerous flags:

| What `-A` does | What `-A` never does |
|---|---|
| Enables website checks | Grants DNS authorization |
| Enables network module | Grants network/Nmap authorization |
| Enables browser module | Grants browser authorization |
| Enables API module | Grants API authorization |
| Enables infrastructure module | Grants infrastructure/cloud authorization |
| | Enables `--intrusive` |
| | Enables `--allow-execution` |
| | Enables `--browser-js` |
| | Enables `--browser-auth` |
| | Enables `--dns-axfr` |
| | Enables API disposable-resource state changes |

To run DNS, network, browser, API, or infrastructure stages, you need an engagement YAML file (`--engagement`) with the matching `*_authorization` key set to `true`. The wizard creates this file for you.

Example engagement file:

```yaml
engagement:
  name: my-staging-test
  environment: staging
  testing_window: "2026-12-01..2026-12-31"
  scope:
    in_scope: ["https://example.com"]
    out_of_scope: []
  dns_scan_authorization: true
  network_scan_authorization: false
  browser_scan_authorization: false
  api_scan_authorization: false
  infrastructure_scan_authorization: false
  cloud_scan_authorization: false
```

If today's date is outside the testing window, the scan refuses to run.

---

## 📊 Running Scans

### Quick scan (website, ~30-60 seconds)

```bash
python scan.py -t https://example.com -p quick -o report.html
```

### Full scan (website, ~2-5 minutes)

```bash
python scan.py -t https://example.com -p full -o report.html --json report.json --csv report.csv
```

### Master scan (all implemented modules)

```bash
python scan.py -t https://example.com -A --engagement engagement.yaml \
  -o final_report.html --json final_report.json --csv final_report.csv
```

### Dry run (preview only, nothing executes)

```bash
python scan.py -t https://example.com -A --engagement engagement.yaml --dry-run
```

---

## 📄 Report Formats

| Flag | What it writes |
|------|----------------|
| `-o report.html` | Interactive HTML report (search, filter, copy-as-cURL, offline) |
| `--json report.json` | Machine-readable JSON for CI/CD and tooling |
| `--csv report.csv` | Spreadsheet-friendly CSV |

All three use the same finding IDs, validation statuses, confidence scores, CVSS values, and evidence references.

---

## 🛡️ Safety Features

- **Rate limiting** (token bucket, configurable with `--rate-limit`)
- **Same-origin enforcement** — no out-of-band requests by default
- **Safety gates**: intrusive checks need `--intrusive`; execution probes need `--allow-execution`
- **Per-check timeouts** (`--check-timeout`, default 30s)
- **Engagement exclusions** disable checks by tag or ID
- **Testing window enforcement** — refuses scans outside authorized dates
- **Form fuzzing is opt-in**: POST forms require `--fuzz-post`
- **Missing tools report `SKIPPED` with install hints** — never a false pass
- **Failure isolation** across 15 stages — one failed stage doesn't stop the rest
- **Secrets never appear** in argv, shell history, process listings, reports, or evidence
- **Clear banner warnings** on every run

---

## 🏗️ CI/CD Integration

Two GitHub Actions workflows are included:

| Workflow | Trigger | What it does |
|----------|---------|--------------|
| `.github/workflows/ci.yml` | push / PR / manual | Offline tests, CLI verification, wheel build. Never scans a target. |
| `.github/workflows/authorized-scan.yml` | manual only | Requires an explicit target and a `YES - I am authorized` confirmation. No default target, no automatic scans. |

---

## 📚 Documentation

- `README.md` — this guide
- `docs/QUICK_START.md` — beginner decision tree and safe credential inputs
- `docs/MASTER_SCAN_GUIDE.md` — `-A` / `--all` usage, stages, gates and outputs
- `docs/FINAL_SECURITY_REVIEW.md` — final gate and redaction review
- `docs/RELEASE_VERIFICATION_V160.md` — exact test, scan, wheel and hash evidence
- `docs/MASTER_SCAN_GUIDE.md` — detailed master scan guide

---

## 🛠️ Troubleshooting

| Problem | Fix |
|---------|-----|
| `externally-managed-environment` pip error | Use `.venv-vapt`: `python3 -m venv .venv-vapt && source .venv-vapt/bin/activate` |
| `No space left on device` | Run `sudo apt-get clean`, then `df -h /`. Review `sudo apt-get autoremove` before accepting. |
| `zap-api-scan.py not found` | Optional. ZAP is skipped; it does not block scans. |
| `playwright install chromium` failed | The setup script installs a venv-local Playwright driver. Re-run `bash scripts/setup_dependencies.sh`. |
| Engagement file not found | The wizard creates one for you. Or supply `--engagement path/to/file.yaml`. |
| Target outside scope | Add the target to `scope.in_scope` in your engagement file. |

---

## 📄 License

MIT License — see [LICENSE](LICENSE).

---

## ⚠️ Disclaimer

This tool is provided for **authorized security testing only**.  
The authors assume no liability for misuse or damage caused by this tool.  
Always obtain written permission before scanning any target.