# v1.5.0 Independent Verification Report

Date: 2026-11-25  
Base: uncommitted worktree at `78bf146`; no commit, tag or push was made.

## Scope

v1.5.0 is additive on top of v1.4.0. Checklist IDs **1–123** and all prior
features remain unchanged. The v1.4.0 blocker fixes and wheel are preserved in
`docs/RELEASE_VERIFICATION_V140.md`. The stale
`dist/vapt_scanner-1.3.0-py3-none-any.whl` still predates the v1.3.0 browser
fixes and must not be published; v1.5.0 is the current source of truth.

## Changes delivered

- Version `1.5.0` in `scanner/__init__.py`, `pyproject.toml`, CLI banner,
  HTML report footer, CI expectations and reliability tests.
- New checklist IDs **124–143** in `scanner/checklist.py` and `checklist.txt`;
  final checklist length **143** (137 registered checks).
- New profile `infrastructure`; `InfrastructureConfig` and
  `ScanConfig.infrastructure`. No prior profile changed.
- CLI flags: `--infrastructure`, `--infra-target`, `--infra-ports`,
  `--infra-timeout`, `--infra-rate`, `--cloud-config`, `--tls-evidence`,
  `--container-manifest`, `--infrastructure-nuclei`, `--infra-tool-timeout`.
- New modules: `scanner/infrastructure/{__init__,review}.py` and
  `scanner/checks/infrastructure.py`.
- Shared Nmap runner is called at most once per scan and its inventory is
  cached in `ctx.recon` for IDs 124–127. TLS IDs 128–130 reuse only
  `--tls-evidence` or an existing `ctx._tls_cache` observation; no duplicate
  handshake is performed.
- Cloud IDs 131–139 review only explicitly supplied local snapshots, with
  `cloud_scan_authorization`, an active testing window and an explicit
  `cloud_accounts` allow-list. No AWS/Azure/GCP SDK, API call or unrelated
  enumeration is present. Nested unauthorized account records are skipped and
  counted, not absorbed into a parent record.
- Nuclei ID 143 uses only curated `exposure` / `misconfiguration` tags;
  `fuzz`, `brute`, `dos` and `exploit` tags are rejected at configuration time
  and the bundled web-specific custom templates are disabled for this check.
- Validation taxonomy, remediation/root cause/impact, reproduction rules and
  provisional CVSS v4.0 profiles added for `infrastructure_tls`,
  `cloud_posture`, `container_posture`, `infrastructure_tool` and
  `infrastructure_secret`. None of these categories can produce CONFIRMED.
- Evidence helpers enforce bounded file size/count, recursive redaction and
  secret-indicator reporting that records only rule, relative path and line
  number. JSON/CSV/HTML reports expose infrastructure/cloud observation fields.
- `scanner/nuclei_wrapper.py` gained a backward-compatible
  `use_custom_templates` parameter so the infrastructure check can avoid
  running unrelated web templates.

## Checklist additions

| ID | Check |
| --- | --- |
| 124 | Infrastructure service inventory (single authorized Nmap pass) |
| 125 | Exposed administrative and management services |
| 126 | Database service exposure review |
| 127 | Legacy and unencrypted management protocol review |
| 128 | TLS protocol and cipher posture review |
| 129 | TLS certificate expiry and hostname review |
| 130 | TLS certificate chain and trust metadata review |
| 131 | AWS public storage exposure review |
| 132 | AWS IAM over-privilege review |
| 133 | AWS instance metadata service exposure review |
| 134 | Azure public blob storage exposure review |
| 135 | Azure role assignment over-privilege review |
| 136 | Azure diagnostic logging gap review |
| 137 | GCP public bucket IAM review |
| 138 | GCP IAM over-privilege review |
| 139 | GCP logging and monitoring gap review |
| 140 | Container and Kubernetes manifest exposure review |
| 141 | Trivy container/IaC configuration review (optional) |
| 142 | Secrets and configuration exposure review |
| 143 | Nuclei infrastructure template review (optional) |

## Verification results

| Command | Result |
| --- | --- |
| `python -m unittest discover -s tests` | `Ran 233 tests in 3.425s` — `OK` |
| Offline verification with `socket.socket.connect` patched to raise and `connect_ex` patched to return `1` | `Ran 233 tests in 3.306s` — `OK`; `OFFLINE_NETWORK_BLOCKED_OK True 233` |
| Checklist/check registry introspection | `143` IDs, `137` checks, IDs `124–143` all present exactly once |
| `python -m pip wheel . --no-deps -w dist` | Built `vapt_scanner-1.5.0-py3-none-any.whl`, size 249,476 bytes (~244 KB) |
| Wheel inspection | 94 entries; `scanner/infrastructure/*`, `scanner/checks/infrastructure.py`, `scan.py` and `share/vapt-scanner/checklist.txt` present; checklist has 143 lines |
| Active cloud SDK / provider API imports | None (`boto3`, `botocore`, `azure`, `google.cloud`, `googleapiclient` absent from `scanner/`) |
| Shell/process execution in infrastructure modules | None (`subprocess`, `os.system`, `os.popen`, `Popen`, `shell=True` absent) |
| Fresh venv install | `/tmp/opencode/v150-venv`, installed wheel with dependencies |
| Fresh venv smoke test | `version 1.5.0`, `checklist 143`, `checks 137`, console script `--help` OK |
| Fresh venv infrastructure dry run | `-p infrastructure --infrastructure --engagement ... --dry-run` → `Checklist items: 143`, `Checklist checks selected: 20 (18 applicable)` |
| Fresh venv API regression dry run | `-p api_advanced --api --dry-run` → `Checklist items: 143`, `14` API checks (0 applicable without engagement authorization) |

Wheel SHA-256:
`921b76346ab25d0edfe7237d932542cff1ec06e7d526b8f8b33fc289d4c475b2`

## Dependencies

Runtime dependencies are unchanged from v1.4.0: `httpx`, `beautifulsoup4`,
`tldextract`, `rich`, `pydantic`, `pyyaml`. Optional extras:

- `browser` → `playwright>=1.40.0` (unchanged)
- `api` → `schemathesis>=3.38.0` (unchanged)
- Nmap, Trivy, Gitleaks, Nuclei and ZAP remain external optional binaries;
  no new Python optional dependency extra was added for v1.5.0.

All 233 regression tests are offline. Optional tools are exercised with mocked
`ToolResult` objects and on-disk evidence fixtures; no real tool binary or
cloud endpoint is contacted by the suite.

## Known limitations and unresolved issues

- Real Trivy/Gitleaks/Nuclei binaries were not executed in the offline
  environment; their wrappers were verified with mocks and real evidence files.
- Cloud posture conclusions depend on the completeness and accuracy of the
  caller-supplied snapshot. The scanner does not independently verify provider
  state and never changes configuration.
- TLS findings describe the supplied/prior observation only. Certificate chain
  trust is not independently validated.
- Secret indicator findings are intentionally location-only and do not record
  raw values; triage must be performed against the original source tree.
- Infrastructure findings remain provisional (`NEEDS_MANUAL_VERIFICATION` or
  `INCONCLUSIVE`) and their CVSS scores are provisional by design.
- The stale v1.3.0 wheel remains in `dist/` only as historical output and
  should not be published.
- No commit, tag or push was made. Git state remains uncommitted from
  `78bf146`.
