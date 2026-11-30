# VAPT Scanner v1.6.0 Master Scan Guide

`-A` / `--all` is a single command for running every **implemented and
applicable** assessment module on top of the v1.5.0 feature set. It is an
**enabler**, not an authorizer: it turns module flags on for the scan plan, but
it never supplies authorization, credentials, disposable resources, or dangerous
opt-ins.

> Only scan targets you own or have explicit written permission to test.

## 1. Master command

```bash
python scan.py -t https://TARGET -A --engagement engagement.yaml -o final_report.html --json final_report.json --csv final_report.csv
```

The same command is available from the installed console script:

```bash
vapt-scanner -t https://TARGET -A --engagement engagement.yaml -o final_report.html --json final_report.json --csv final_report.csv
```

`-A` is equivalent to `--all`. Both parse identically.

## 1a. Beginner CLI guide

The ordinary `-h` and `--help` output is intentionally short. Use `--help-all`
for the full option reference. Built-in examples are single-line commands so
they can be copied directly; do not add a backslash unless you are intentionally
wrapping a command across lines.

```bash
python scan.py --wizard           # choose modules, confirm authorization, build a safe engagement
python scan.py --list-profiles    # explain profiles
python scan.py --list-modules     # explain modules
python scan.py --examples         # copy-paste commands
python scan.py --explain -t https://TARGET -A
```

The wizard asks what you want to scan, which active areas you are authorized
for, and whether to create a safe engagement file. It then uses masked prompts
and environment-variable flags:

| Wizard input | Generated flag | Secret location |
|--------------|----------------|-----------------|
| Session cookie | `--cookie-env NAME` | `NAME` environment variable |
| Bearer token / API key | `--auth-header-env NAME` | `NAME` environment variable |
| Basic auth | `--basic-auth-env NAME` | `NAME` environment variable, encoded as `Basic` |
| Engagement roles | `--engagement PATH` | Engagement YAML |

Secrets are never placed in argv, shell history, process listings, reports, or
evidence. `--credential-file` accepts only `${ENV_VAR}` placeholders; literal
secrets in the file are rejected. Credentials do not enable `--browser-auth`,
engagement roles, or state-changing API checks.

Goal presets (`--goal website|api|network|infrastructure|everything-safe`) map
to existing profiles and module flags. They add no permissions; `everything-safe`
is equivalent to `-A`, and `-A` always wins over `--goal`.

See [`QUICK_START.md`](QUICK_START.md) for the full beginner decision tree.

## 2. What `-A` enables

`enable_all_modules()` enables these module flags for planning:

| Module | Enabled state | Still requires |
|--------|---------------|----------------|
| Web checklist engine | Always available | In-scope target |
| DNS/domain | `dns.enabled = True` | `--engagement` with `dns_scan_authorization`; explicit domain/target |
| Network/Nmap | `network.enabled = True` | `--engagement` with `network_scan_authorization`; explicit target |
| Browser | `browser.enabled = True` | `--engagement` with `browser_scan_authorization`; `playwright` or Katana for active crawling |
| Advanced API | `api.enabled = True` | `--engagement` with `api_scan_authorization` |
| Infrastructure/cloud | `infrastructure.enabled = True` | `--engagement` with `infrastructure_scan_authorization`, active window and explicit scope |
| External integrations | Enabled only with their inputs | Tool availability plus applicable authorization |

Derived DNS and network targets are taken conservatively from the authorized
target host. They do not broaden scope.

### What `-A` never enables

`-A` does **not** set any of the following:

- `--intrusive`
- `--allow-execution`
- `--browser-js`
- `--browser-auth`
- `--dns-axfr`
- `--api-disposable-resource`
- `--schemathesis` or `--zap` unless an `--api-spec` was supplied
- `--infrastructure-nuclei` unless a cloud snapshot or container manifest was supplied
- Cloud provider credentials or provider API access
- Any engagement authorization flag

If a check needs one of these controls, its coverage status is `SKIPPED` (or
`NOT_APPLICABLE` when there is no applicable target at all), never `COVERED`.

## 3. Profile precedence

Existing profiles are unchanged and remain available as CLI choices:

`quick`, `full`, `api`, `headers`, `recon`, `safe`, `auth`, `intrusive`,
`checklist`, `network`, `dns`, `browser`, `api_advanced`, `infrastructure`.

Precedence is explicit:

1. `-A` / `--all` selects the internal `all` profile and overrides `--profile`
   for module selection. The internal profile is **not** exposed as a CLI
   `--profile` choice.
2. Individual flags continue to supply inputs and safety opt-ins. For example,
   `-A --dns-axfr` still requires `dns_scan_authorization` and explicit
   authoritative nameservers before AXFR can run.
3. Authorization, scope, exclusions, testing window, rate limits, timeouts,
   concurrency limits and disposable-resource gates are always evaluated by the
   existing `Check.applicability()` and engagement code.

When `-A` is used with a non-`full` `--profile`, the CLI prints a warning that
the profile was overridden.

## 4. Execution order

The master plan has 15 stages. This order is centralized in
`scanner/orchestration.py::STAGES`.

| # | Stage | Purpose | Main gate |
|---:|-------|---------|-----------|
| 01 | Configuration validation | Validate profile, scope, engagement, inputs | Configuration errors are fatal before tests |
| 02 | DNS reconnaissance | DNSRecon/Subfinder/Amass passive record work | `dns_scan_authorization` |
| 03 | Network discovery | Authorized host/port discovery | `network_scan_authorization` |
| 04 | Nmap assessment | Cached, bounded Nmap service/OS/NSE work | `network_scan_authorization`, tool, safety flags |
| 05 | Web crawling | Same-origin, depth-limited crawler | In-scope target |
| 06 | Browser automation | Playwright/Katana JS-aware crawling | `browser_scan_authorization`, browser tool |
| 07 | API discovery | Surface and OpenAPI/GraphQL ingestion | `api_scan_authorization`, specs/endpoints |
| 08 | Web security checks | All web checklist modules | Applicability gates per check |
| 09 | API security checks | Advanced API checks | `api_scan_authorization`, two roles, disposable resource |
| 10 | DNS security checks | DNS checklist items | `dns_scan_authorization` |
| 11 | Network service checks | Network checklist items | `network_scan_authorization` |
| 12 | Infrastructure assessment | Service/TLS/container/cloud snapshot review | `infrastructure_scan_authorization`, local inputs |
| 13 | External integrations | Recorded tool executions and dedupe | Tool availability and authorization |
| 14 | Evidence validation | Re-hash preserved artifacts, verify manifest | Preserved evidence files |
| 15 | Report generation | Consolidated HTML/JSON/CSV output | Output paths writable |

Every stage reports `RUNNING`, `COMPLETED`, `SKIPPED`, or `FAILED` with an
elapsed duration. A failed stage is isolated: later stages still run, partial
results are preserved, and the process exits `3` rather than claiming success.

## 5. Progress, cancellation and failure isolation

The CLI heartbeat shows the current stage/check, count, status and elapsed time.
Ctrl-C raises `KeyboardInterrupt`, prints `Scan interrupted by user`, and exits
`1`. Per-check heartbeat tasks are cancelled and awaited so no orphan task
remains. External tools are started in their own process groups
(`start_new_session=True`) and terminated with `os.killpg()` on timeout; tests
cover this behavior.

Each check execution is recorded in `modules.check_executions` with its check
ID, checklist ID, title, module, safety level, status and reason. An exception
in one check becomes `FAILED` for that check only; it does not stop subsequent
checks.

## 6. Coverage model

`coverage.denominator` is always **143** (checklist IDs 1–143). The headline
`coverage.percent` uses that fixed denominator. `coverage.applicable` and
`coverage.applicable_percent` are reported separately so a restricted run is
not presented as full coverage.

Statuses:

| Status | Meaning |
|--------|---------|
| `COVERED` | Check ran successfully, with or without findings |
| `PARTIAL` | Partial automation; manual verification still needed |
| `NEEDS_CONFIG` | Requires roles, workflows, or other engagement configuration |
| `NEEDS_SOURCE` | Requires `--source-dir` or `engagement.source_dir` |
| `SKIPPED` | Missing tool/input, authorization gate, timeout, or opt-in absent |
| `FAILED` | Check or stage raised an error; never counted as a pass |
| `NOT_APPLICABLE` | No relevant target/endpoint existed for the check |
| `MANUAL` | No safe automation; included in manual handoff |
| `OUT_OF_SCOPE` | Excluded by engagement configuration |

The registry contains 137 check implementations. Checklist item 39 intentionally
has two implementations (safe SSTI detection and a dangerous execution proof).
The stage selector chooses exactly one applicable implementation per checklist
ID, so the master scan never duplicates a check.

## 7. Dry run

```bash
python scan.py -t https://TARGET -A --engagement engagement.yaml --dry-run -o final_report.html --json final_report.json --csv final_report.csv
```

Dry run executes no tests and writes no reports. It prints:

- Full configuration and rate/time limits
- Scope and engagement testing window/exclusions
- All seven authorization keys and the flags `-A` never implies
- The complete 15-stage `RUN`/`SKIP` plan with reasons
- Checklist denominator (143), selected checks and applicable-now count
- Grouped skip reasons
- Installed/missing dependency counts, applicable modules and install commands
- Expected report and evidence manifest paths

## 8. Dependencies

Dependency detection is passive (`shutil.which` and module discovery). Nothing is
installed, downloaded, or executed by the inventory stage. Missing optional
tools are `SKIPPED` with install hints and do not terminate a scan. Tool
presence never implies authorization or coverage.

For a source checkout, one command checks what is already present and installs
only the missing optional tools:

```bash
bash scripts/setup_dependencies.sh
```

To report the current state without installing anything:

```bash
bash scripts/setup_dependencies.sh --check
```

Python packages are installed into `.venv-vapt` rather than Kali's protected
system Python. The script checks free disk space first; if `/` has under 500 MB
available it exits with `sudo apt-get clean` guidance. It prints the scanner's
own dependency inventory at the end. ZAP's `zap-api-scan.py` is handled as a
warning because the Kali `zaproxy` package does not ship that script; API
scanning remains optional and manual until it is provided on `PATH`.

| Tool | Applicable modules | Install hint | Authorization key |
|------|--------------------|--------------|-------------------|
| `nmap` | network, infrastructure | `apt install nmap` | `network_scan_authorization` |
| `dnsrecon` | dns | `pip install dnsrecon` | `dns_scan_authorization` |
| `subfinder` | dns, recon | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` | `dns_scan_authorization` |
| `amass` | dns, recon | `apt install amass` | `dns_scan_authorization` |
| `testssl.sh` | transport, tls | `git clone https://github.com/drwetter/testssl.sh`; the `testssl` executable is also detected | none (TLS evidence reuse) |
| `nuclei` | web, infrastructure | `apt install nuclei` / see README | none (scope still enforced) |
| `katana` | browser | `go install github.com/projectdiscovery/katana/cmd/katana@latest` | `browser_scan_authorization` |
| `playwright` | browser | `pip install "vapt-scanner[browser]" && playwright install chromium` | `browser_scan_authorization` |
| `chromium` | browser | `playwright install chromium` or install Chrome/Chromium | `browser_scan_authorization` |
| `schemathesis` | api | `pip install "vapt-scanner[api]"` | `api_scan_authorization` |
| `zap` | api | Install OWASP ZAP and provide `zap-api-scan.py` | `api_scan_authorization` |
| `trivy` | infrastructure | `apt install trivy` | `infrastructure_scan_authorization` |
| `gitleaks` | infrastructure, recon | `go install github.com/gitleaks/gitleaks/v8@latest` | `infrastructure_scan_authorization` |

## 9. Outputs

One run can write all three consolidated formats:

- `-o final_report.html` — offline, self-contained interactive HTML
- `--json final_report.json` — machine-readable audit JSON
- `--csv final_report.csv` — spreadsheet-friendly findings CSV
- `--evidence-dir PATH` — preserved HTTP/tool/finding artifacts and `manifest.json`

All formats preserve the v1.5 finding fields and add: executive summary, scope,
configuration, times, modules/stages, dependency versions, coverage, validation
categories, severity/OWASP/CWE mapping, affected assets, evidence verification,
limitations, and SHA-256 verification data. `report.schema` remains
`vapt-audit/1.0` for compatibility.

Secrets are redacted from every report format before serialization. Cookies,
authorization headers, tokens, API keys, JWTs and detected secret values are
never written to reports or evidence.

## 10. Required opt-ins for higher-risk checks

Supplying these flags is a deliberate operator decision; `-A` alone never
supplies them:

```bash
# Intrusive checks (still engagement- and scope-gated)
-A --intrusive

# Execution proof (requires --intrusive)
-A --intrusive --allow-execution

# Controlled AXFR (requires dns_scan_authorization and authorized NS)
-A --dns-axfr

# Runtime DOM XSS execution proof (requires both opt-ins)
-A --browser-js --engagement engagement.yaml   # browser_js_execution_authorization in YAML

# Authenticated browser crawl
-A --browser-auth --engagement engagement.yaml

# Two-user, state-changing API checks (disposable resource only)
-A --api-disposable-resource https://TARGET/api/test-items/1 --api-resource-marker NON_SECRET_MARKER --engagement engagement.yaml
```

BOLA `CONFIRMED` requires evidence of another principal's protected marker, not
merely a different status code. BFLA, mass assignment and business-logic
`CONFIRMED` require verified state/content change on a disposable resource.
GraphQL introspection `CONFIRMED` requires actual schema content. Rate-limit
observations are client-paced and never become `CONFIRMED`.

## 11. Known limits

- AXFR, DOM XSS execution, browser authentication, two-user API testing,
  business-logic mutation and cloud checks keep their existing authorization
  gates.
- DNSenum is deliberately excluded from active execution; only its offline
  output parser remains.
- Cloud checks read explicitly supplied local snapshots only; no provider API
  is called and no unrelated account/resource enumeration is performed.
- TLS findings reuse `--tls-evidence` or a captured transport observation; no
  duplicate handshake is introduced by infrastructure checks.
- Infrastructure Nuclei tags are restricted to `exposure` and
  `misconfiguration`; `brute`, `fuzz`, `dos` and `exploit` are not allowed.
- `ASSIST`, `SOURCE` and `MANUAL` items require configuration, source access or
  human verification. See [`FINAL_SECURITY_REVIEW.md`](FINAL_SECURITY_REVIEW.md)
  and [`RELEASE_VERIFICATION_V160.md`](RELEASE_VERIFICATION_V160.md).
