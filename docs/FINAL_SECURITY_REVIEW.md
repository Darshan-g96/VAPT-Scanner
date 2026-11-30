# Final Security Review — VAPT Scanner v1.6.0

**Review date:** 2026-11-25  
**Usability update verified:** 2026-11-27  
**Scope:** v1.6.0 master-scan integration (`-A` / `--all`), additive report
fields, dependency inventory, orchestration, coverage statuses and packaging.
**Method:** static source review of gates and subprocess boundaries, offline
test execution with network sockets blocked, controlled local-only scan, fresh
wheel install, report/evidence hash verification, and secret-leak checks.

## 1. Overall assessment

No security blocker was found in the v1.6.0 integration. `-A` / `--all` is a
module enabler and plan selector; it does not grant authorization or relax any
safety check. All dangerous, intrusive, execution, state-changing and
cloud-provider operations remain behind their pre-existing explicit controls.

The master scan preserves scope, exclusions, testing window, rate limits,
timeouts, concurrency limits, disposable-resource gates and per-check safety
levels. Missing optional tools are reported, not treated as passes. Failures
are isolated and the final `success` flag is false if any stage failed.

## 2. Authorization and safety gate review

| Control | Implementation evidence | v1.6.0 result |
|---------|-------------------------|---------------|
| Master mode is not an authorizer | `scan.py::run_cli()` calls `enable_all_modules()` after config construction; `enable_all_modules()` in `scanner/orchestration.py` sets only module enables and `all_mode` | Pass |
| Intrusive checks | `Check.applicability()` requires `config.intrusive` for safety `I`/`D` | Pass |
| Execution/OS-shell proof | `Check.applicability()` requires `config.intrusive` and `config.allow_execution` for safety `D`; `scan.py` rejects `--allow-execution` without `--intrusive` | Pass |
| AXFR | `Check.applicability()` requires `dns_authorization` plus `--dns-axfr`; `build_execution_plan()` requires `dns_scan_authorization` for all DNS stages | Pass |
| DOM XSS execution | Requires `browser_authorization`, `--browser-js`, `browser_js_execution_authorization`, and an active engagement | Pass |
| Authenticated browser crawl | `--browser-auth` is a separate flag; `-A` leaves `browser.authenticated = False` | Pass |
| Two-user API checks | Require `api_scan_authorization`, active test window, explicit scope, two roles, disposable resource and marker | Pass |
| Business-logic state changes | Require engagement workflows and intrusive opt-in; reportability needs verified state/content change | Pass |
| Cloud checks | Require `cloud_scan_authorization`, `cloud_scope` allow-list and `--cloud-config`; inputs must be local files | Pass |
| Scope / testing window / exclusions | Existing `Engagement`, `ScopeRules` and `Check.applicability()` gates are unchanged and evaluated before execution | Pass |
| Rate limits / timeouts / concurrency | Existing rate limiter, per-check timeout and tool-specific limits are reused; no bypass path added | Pass |

The dry run explicitly prints every authorization key and the flags that `-A`
never implies: `--intrusive`, `--allow-execution`, `--browser-js`,
`--browser-auth`, `--dns-axfr`, and `--api-disposable-resource`.

## 3. Module-specific restrictions

### DNSenum remains inactive

`scanner/tools/registry.py` documents and enforces the exclusion of DNSenum:
every supported 1.3.x version performs AXFR without flags that can be safely
neutralized. Only `scanner/dns/tools.py::parse_dnsenum_output()` remains for
offline analysis of pre-existing output. The master stage plan uses DNSRecon,
Subfinder and Amass, and AXFR remains a separate explicit check.

### Cloud checks are local-snapshot only

`scanner/infrastructure/review.py` rejects URLs in `_local_path()`, bounds file
size, parses only JSON/YAML mappings, and redacts values before returning them.
No `boto3`, `botocore`, Azure SDK, Google Cloud SDK, or provider API endpoint is
imported or called by `scanner/infrastructure/`. No unrelated enumeration is
performed. The engagement must name specific authorized cloud account,
subscription or project identifiers.

### TLS checks do not open a second handshake

`scanner/checks/transport.py` caches the observed TLS result in
`ctx._tls_cache`. `scanner/checks/infrastructure.py::_tls_observation()` reuses
that cache or reads `--tls-evidence` snapshots; when neither exists it records a
note instead of opening a new connection. Its applicability gate requires the
cache or an explicit evidence path.

### Infrastructure Nuclei templates are curated

`InfrastructureConfig.__post_init__()` validates `nuclei_tags` against the exact
allow-list `{"exposure", "misconfiguration"}`. No `brute`, `fuzz`, `dos`, or
`exploit` tag is accepted for infrastructure checks. Web-stage Nuclei profiles
are unchanged from prior releases.

## 4. Evidence, redaction and reporting

### Beginner CLI guide and safe credential intake

`-h` now prints a short beginner guide; `--help-all` remains the complete option
reference. `--wizard`, `--list-profiles`, `--list-modules`, `--examples`,
`--explain`, and `--goal` are presentation/preset helpers that reuse existing
profiles and gates. They do not grant authorization or enable dangerous flags.

Credential handling is intentionally safe by default:

- The wizard uses `getpass` for masked input and returns only an argv list plus
  an environment-variable mapping. No secret is placed in argv.
- `--cookie-env`, `--auth-header-env`, and `--basic-auth-env` read values from
  the process environment; `scan.py` resolves them immediately before building
  `ScanConfig` and never logs or prints the value.
- Basic credentials are decoded from `username:password` and encoded as an
  `Authorization: Basic ...` value in memory.
- `--credential-file` accepts only `${ENV_VAR}` placeholders; literal secrets
  in the file are rejected.
- The wizard command preview masks environment-variable values as `<hidden>`.
- Dry run and `--explain` report only whether credentials are configured.
- Credentials do not imply `--browser-auth`, engagement roles, or API
  state-changing opt-ins.

`prepare_report_data()` now runs `_redact_report_data()` over a deep copy before
any format is serialized. Credential-bearing keys and known token formats are
replaced with `[REDACTED]`; authorization booleans are preserved as metadata.
The redaction covers all additive v1.6.0 fields, findings, scope/configuration
preview data and nested lists/dictionaries.

The controlled local scan was checked for test-only tokens and owner/viewer
credentials across HTML, JSON and CSV: none appeared. Unit tests inject a
`MasterSecretValue123` value into config and finding data and assert it is absent
from all three formats.

Evidence integrity was strengthened: `verify_evidence_manifest()` re-computes
SHA-256 for each preserved artifact, reports mismatches, and fails the evidence
stage instead of silently claiming integrity. The controlled source scan
verified 165 artifacts with zero hash mismatches; the installed-wheel scan
verified 159 artifacts with zero hash mismatches.

## 5. Reliability and failure behavior

- Each of the 15 stages reports status, reason, finding count and duration.
- Exceptions in a stage are isolated; subsequent stages still run.
- Exceptions in a check become `FAILED` for that checklist item and are recorded
  in `modules.check_executions`.
- `results["success"]` is false when any stage failed, and the CLI exits `3`.
  It never prints an unqualified success message for a partial run.
- Ctrl-C is handled with exit code `1`; heartbeat worker tasks are cancelled and
  awaited.
- External tools use separate process groups and are killed with `os.killpg()`
  on timeout, including child processes.
- Missing optional dependencies do not terminate the scan.

## 6. Verification results

| Check | Result |
|-------|--------|
| Normal suite | 273 tests, `OK`, 14.768s unittest after wizard/engagement changes |
| Network-blocked suite | 272 tests, `OK`, 14.022s unittest / 15.366s harness; `socket.connect` raised and `socket.connect_ex` returned `1` (previous verification, engine unchanged) |
| Syntax compile | `scan.py`, `scanner/cli_guide.py`, orchestration, dependencies, context, checklist, checks, report modules — pass; `bash -n scripts/setup_dependencies.sh` passes |
| CLI help | `-h`/`--help` short; `--help-all` full; copy-safe single-line examples; `-A`, `--all`, `--json`, wizard and credential flags present; `all` absent from `--profile` choices |
| Beginner guide tests | Wizard masks secrets, refuses unauthorized runs, rejects literal credential-file secrets, and never enables dangerous flags |
| Wizard module selection | Wizard asks which modules to run, confirms each active authorization, generates an engagement file with only selected authorization keys, and leaves unapproved active stages `SKIPPED`; all 15 stages `RUN` when every module is selected and authorized |
| Dry run | 15 stages, checklist denominator 143, dependency install hints, expected outputs; credential values hidden; no tests executed and no reports written |
| Controlled source scan | Success, 15 stages, 41 findings, coverage denominator 143, 165/165 evidence hashes valid |
| Fresh wheel install | v1.6.0 installed in new venv; short/full help, console script and masked credential dry run verified |
| Controlled wheel scan | Success, 41 findings, 159/159 evidence hashes valid (engine unchanged by CLI-guide rebuild) |
| Report formats | HTML/JSON/CSV all written; additive fields present; no injected secret appeared |
| Wheel SHA-256 | `663ea1bc311547b4ccc88c5cd344a2308d3ea0141f888521be504bed04914ae5` |
| TLS tool alias | `testssl` is detected as well as `testssl.sh`; alias detection is local, passive and does not grant authorization |
| Engagement input validation | Missing or malformed YAML exits `2` with a clear `Engagement error`; no traceback in dry-run or scan mode |
| Dependency setup | `scripts/setup_dependencies.sh --check` verified; checks existing tools first, installs only missing ones, uses `.venv-vapt`, verifies Playwright driver, prints scanner inventory |

## 7. Residual limitations (not security blockers)

- A scope file signature is reported as a warning but is not cryptographically
  verified. Authorization must be confirmed out of band.
- Nuclei may download its pinned binary if no existing binary is configured or
  installed. In offline or restricted environments, set `VAPT_NUCLEI_PATH` or
  disable Nuclei before running.
- `ASSIST`, `SOURCE` and `MANUAL` checklist items intentionally remain
  non-`COVERED`; they require configuration, source access, or human review.
- The headline coverage percentage uses the full 143-item denominator;
  applicability-adjusted numbers are reported separately.
- DOM XSS, BOLA, BFLA, mass-assignment and business-logic findings remain
  conservative: status changes alone never produce `CONFIRMED`.
- Browser and specialized tool coverage depends on locally installed optional
  tools and authorized engagement inputs.

## 8. Conclusion

v1.6.0 is suitable for release as an additive master-scan integration. The
master command increases convenience and coverage visibility without widening
authorization, executing dangerous checks by default, contacting cloud providers,
or weakening report/evidence integrity. No unresolved security blocker was
identified.
