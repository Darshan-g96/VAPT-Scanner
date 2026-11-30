# Release Verification — v1.6.0

**Date:** 2026-11-25  
**CLI-guide verification added:** 2026-11-27  
**Repository state:** uncommitted working tree on base commit
`78bf146 Initial release: 93-point VAPT scanner with safety-gated checklist engine`.
No commit, tag or push was performed.

## 1. Environment

- Python 3.13
- Working directory: `/home/dg/Desktop/vapt-scanner`
- All tests are local/offline with mocks and fixtures. No external target was
  scanned.
- Controlled scans used a local static fixture server bound to
  `127.0.0.1:8765` and a synthetic engagement YAML file.

## 2. Normal test suite

Command:

```bash
python - <<'PY'
import time, unittest
start = time.perf_counter()
suite = unittest.defaultTestLoader.discover('tests')
result = unittest.TextTestRunner(verbosity=1).run(suite)
elapsed = time.perf_counter() - start
print(f'NORMAL_OK {result.wasSuccessful()}')
print(f'NORMAL_TESTS_RUN {result.testsRun}')
print(f'NORMAL_ELAPSED_SECONDS {elapsed:.3f}')
raise SystemExit(0 if result.wasSuccessful() else 1)
PY
```

Result:

```text
Ran 272 tests in 11.893s
OK
NORMAL_OK True
NORMAL_TESTS_RUN 272
NORMAL_ELAPSED_SECONDS 12.639
```

The increase from 251 to 272 tests is the additive beginner CLI guide suite
(`tests/test_cli_guide.py`).

## 3. Network-blocked test suite

`socket.connect` was patched to raise a blocking exception and
`socket.connect_ex` was patched to return `1` before discovery.

Result:

```text
Ran 272 tests in 14.022s
OK
NETWORK_BLOCKED_TIME=15.366
```

This confirms existing and new tests do not require outbound network access.

## 4. Syntax and CLI verification

```bash
python -m py_compile scan.py scanner/orchestration.py scanner/dependencies.py \
  scanner/context.py scanner/checklist.py scanner/checks/__init__.py \
  scanner/report/common.py scanner/report/html_report.py scanner/report/csv_report.py \
  scanner/cli_guide.py
python scan.py -h
python scan.py --help
python scan.py --help-all
```

Verified:

- `scan.py -h` and `scan.py --help` are short and start with
  `VAPT Scanner — choose a starting point`; they show `--wizard`, `--examples`
  and `--help-all`, but not `--dns-dkim-selector` or `--api-max-operations`.
- `scan.py --help-all` shows `--all, -A`, `--json PATH`, every original option,
  and the new guide/credential flags. Its examples are single-line commands
  with no backslash continuations.
- `--profile` choices remain:
  `quick`, `full`, `api`, `headers`, `recon`, `safe`, `auth`, `intrusive`,
  `checklist`, `network`, `dns`, `browser`, `api_advanced`, `infrastructure`.
- `all` is not exposed as a `--profile` choice.
- A unit test parses `-A` and `--all` identically.

Beginner guide verification:

- `--list-profiles`, `--list-modules`, and `--examples` work without `--target`.
- `--explain -t URL -A` reports the master plan without claiming any dangerous
  flag is enabled.
- `--wizard` stops when authorization is declined.
- Wizard credentials are returned as an environment-variable mapping; the
  generated argv and command preview never contain the secret. The preview
  shows a hidden `read` line for setting the environment variable, followed by
  a directly copyable `python scan.py ... --cookie-env NAME` command.
- A report prefix such as `.html` is rejected and replaced with `report`.
- Entering `--engagement` at the wizard path prompt is tolerated: the flag is
  stripped and the wizard explains that only the file path is needed. A real
  missing file is rejected before a scan starts with `Engagement error: ... Omit
  --engagement or create the file.` and exit code `2`; malformed YAML is reported
  the same way. No traceback is printed in either dry-run or normal mode.
- `--cookie-env`, `--auth-header-env`, and `--basic-auth-env` resolve values
  without printing them; `--credential-file` rejects literal secrets and accepts
  only `${ENV_VAR}` placeholders.
- `--goal` presets map to existing profiles. `everything-safe` selects the same
  plan as `-A`; no preset enables intrusive, execution, JS, AXFR, browser-auth,
  or state-changing API flags.
- Dry run printed `Credential inputs: configured (values hidden)` and
  `Cookie: configured` without printing the test cookie value.
- The `testssl` executable name is accepted as an alias for `testssl.sh`; on the
  verification host the dependency inventory changed from `8/13; missing: 5` to
  `9/13; missing: 4`, and no `MISSING testssl.sh` row was printed.
- `scripts/setup_dependencies.sh --check` reports existing tools without
  installing anything and ends with the scanner inventory; `bash -n` passes.
- On Kali, setup installs Python packages into `.venv-vapt`, forces a venv-local
  Playwright driver when the system package is broken, and reaches
  `Detected installed: 12/13; missing: 1`; only `zap-api-scan.py` remains absent.

Dry run command:

```bash
python scan.py -t http://127.0.0.1:8765 -A \
  --engagement /tmp/opencode/v160-smoke/engagement.yaml --dry-run \
  -o /tmp/opencode/v160-smoke/should-not-exist.html
```

Verified output included:

- 15 numbered stage plan entries
- `Checklist denominator: 143 items (IDs 1-143)`
- Grouped skip reasons and authorization keys
- `Detected installed: 8/13; missing: 5`
- Install hints for missing tools
- Expected output paths
- No tests executed and no report written

## 5. Controlled local master scan (source checkout)

Fixture engagement:

```yaml
engagement:
  name: local-master-smoke
  testing_window: "2026-11-01..2026-11-30"
  exclusions: []
```

Command:

```bash
python scan.py -t http://127.0.0.1:8765 -A \
  --engagement /tmp/opencode/v160-smoke/engagement.yaml \
  --rate-limit 50 --max-depth 2 --max-urls 20 \
  --nuclei-timeout 30 --check-timeout 45 \
  --evidence-dir /tmp/opencode/v160-smoke/evidence-final-v2 \
  -o /tmp/opencode/v160-smoke/final_report.html \
  --json /tmp/opencode/v160-smoke/final_report.json \
  --csv /tmp/opencode/v160-smoke/final_report.csv
```

Result:

```text
Reports saved:
  /tmp/opencode/v160-smoke/final_report.html
  /tmp/opencode/v160-smoke/final_report.json
  /tmp/opencode/v160-smoke/final_report.csv
Duration: 70.3s
SUCCESS True
STAGE_SUCCESS True
COVERAGE_DENOMINATOR 143
COVERAGE_PERCENT 32.5
COVERAGE_TOTALS {'COVERED': 46, 'MANUAL': 7, 'NEEDS_CONFIG': 50,
                 'PARTIAL': 1, 'SKIPPED': 39}
FINDINGS 41
CHECKS_EXECUTED 86
DEPENDENCIES_INSTALLED_MISSING 8 5
EVIDENCE_ARTIFACTS 165
HASH_VERIFY_FAILURES 0
HTML_MARKERS True
CSV_ROWS 41
CSV_COLUMNS 78
NO_TEST_SECRETS True
```

Stage statuses were `COMPLETED` for config, web crawl, web checks,
integrations, evidence and report; `SKIPPED` with explicit reasons for DNS,
network, Nmap, browser, API and infrastructure stages because the synthetic
engagement did not grant those authorizations. No stage failed.

## 5a. Guided wizard verification

An interactive dry run with module `7` (everything safe) and all active
authorizations confirmed generated `report-engagement.yaml` and produced:

```text
python scan.py -t https://example.com -A --dns-domain example.com --network-target example.com --browser --api --infrastructure --infra-target example.com --engagement report-engagement.yaml -o report.html --json report.json --csv report.csv --dry-run
```

Generated engagement keys were `True` only for the five authorized active
areas; `browser_js_execution_authorization` remained `False`. Dry-run execution
plan showed `RUN` for all 15 stages. A separate wizard test authorized only DNS
while selecting website, DNS and network; the generated engagement recorded
`network_scan_authorization: False` and the wizard printed that the network
stage would be `SKIPPED`.

`python -m unittest discover -s tests` after the wizard changes:

```text
Ran 273 tests in 14.768s
OK
```

## 6. Wheel build and SHA-256

Command:

```bash
python -m pip wheel . --no-deps --no-build-isolation -w dist
```

Artifact:

```text
dist/vapt_scanner-1.6.0-py3-none-any.whl
size: 275712 bytes
```

SHA-256:

```text
663ea1bc311547b4ccc88c5cd344a2308d3ea0141f888521be504bed04914ae5
```

Wheel inspection verified 97 files, including the new `scanner/cli_guide.py`,
orchestration, dependency inventory, report normalization/CSV/HTML modules,
validation, evidence, API, browser, infrastructure, DNS and Nmap packages, plus
the installed data files under `.data/data/share/vapt-scanner/`.

## 7. Fresh install verification

```bash
python -m venv --system-site-packages /tmp/opencode/v160-final-venv
/tmp/opencode/v160-final-venv/bin/python -m pip install --no-deps --force-reinstall \
  /home/dg/Desktop/vapt-scanner/dist/vapt_scanner-1.6.0-py3-none-any.whl
cd /tmp
/tmp/opencode/v160-final-venv/bin/vapt-scanner -h
/tmp/opencode/v160-final-venv/bin/vapt-scanner --help-all
/tmp/opencode/v160-final-venv/bin/python -c \
  "import scanner, scan; print('INSTALLED_VERSION', scanner.__version__, scan.__file__)"
```

Result:

```text
Successfully installed vapt-scanner-1.6.0
INSTALLED_VERSION 1.6.0 /tmp/opencode/v160-final-venv/lib/python3.13/site-packages/scan.py
```

The installed console script showed the short `-h` guide, `--help-all` with
`-A`, `--all`, `--json`, `--wizard`, `--goal`, `--cookie-env` and
`--credential-file`. Its dry run from outside the checkout printed the full
plan and dependency hints. A test cookie was configured through
`--cookie-env`; the output showed only `Credential inputs: configured (values
hidden)` and `Cookie: configured`.

## 8. Controlled master scan from installed wheel

The full scan below was executed against the previous wheel build. The later
rebuild adds only CLI-guide/credential-input code; the scanner engine and report
pipeline are unchanged. The rebuilt wheel was re-verified by the fresh install,
short/full help, and masked credential dry run in section 7.

```bash
cd /tmp
/tmp/opencode/v160-fresh-venv/bin/vapt-scanner -t http://127.0.0.1:8765 -A \
  --engagement /tmp/opencode/v160-smoke/engagement.yaml \
  --rate-limit 50 --max-depth 1 --max-urls 10 \
  --nuclei-timeout 30 --check-timeout 45 \
  --evidence-dir /tmp/opencode/v160-smoke/evidence-wheel-final \
  -o /tmp/opencode/v160-smoke/wheel_report.html \
  --json /tmp/opencode/v160-smoke/wheel_report.json \
  --csv /tmp/opencode/v160-smoke/wheel_report.csv
```

Result:

```text
WHEEL_REPORT_SUCCESS True True
WHEEL_REPORT_FINDINGS 41
COVERAGE_DENOMINATOR 143
COVERAGE_PERCENT 32.5
WHEEL_EVIDENCE 159
HASH_VERIFY_FAILURES 0
Duration in report: 58.2s
```

No failure marker, traceback, or partial-result warning appeared in the log.
All three reports were written by the installed console script.

## 9. Report content verification

Verified present in JSON, HTML and CSV normalization:

- `executive_summary`
- `scan_configuration`
- `modules` (stages, execution plan, check executions)
- `tool_versions` and dependency rows
- `validation_categories`
- `taxonomy` (severity, OWASP, OWASP API and CWE)
- `affected_assets`
- `evidence_verification`
- `limitations`
- `coverage.denominator = 143`
- SHA-256 evidence manifest and integrity fields

`report.schema` remains `vapt-audit/1.0`.

Secret checks injected `MasterSecretValue123` into configuration and finding
fields in unit tests and confirmed it was absent from HTML, JSON and CSV. The
controlled scans used `test-only-owner`/`test-only-viewer` style credentials;
neither value appeared in any report.

## 10. Git state confirmation

```bash
git log --oneline -1
git tag --list
git status --porcelain | wc -l
```

Result:

```text
78bf146 Initial release: 93-point VAPT scanner with safety-gated checklist engine
(no tags)
57 changed/untracked paths
```

No commit was created, no tag was created, and nothing was pushed.

## 11. Known non-blocking limitations

See [`FINAL_SECURITY_REVIEW.md`](FINAL_SECURITY_REVIEW.md) section 7. The most
important operator-facing limitations are that `-A` does not grant
authorization, optional tools must be installed for their modules to execute,
and `ASSIST`/`SOURCE`/`MANUAL` checklist items remain non-`COVERED`.
