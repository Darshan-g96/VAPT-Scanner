# v1.4.0 Independent Verification Report

Date: 2026-11-25  
Base: uncommitted worktree at `78bf146`; no commit, tag or push was made.

## Scope

v1.4.0 is additive on top of v1.3.0. Before starting API work, the remaining
independently identified v1.3.0 blockers were fixed:

- `scanner/browser/scope.py`: explicitly allowlisted sibling hosts are honored;
  exclusions retain precedence.
- `scanner/browser/katana.py`: bare host exclusions become `-cos` arguments and
  are re-applied as a post-filter; excluded hosts produce no testable endpoints.
- `scanner/browser/playwright_runner.py`: DOM XSS classification now checks the
  raw navigation response, including same-origin external script sources.
- `tests/test_browser_automation.py`: added offline authenticated-header,
  sibling-allowlist, excluded-host zero-request and raw-response classification
  tests.

The stale `dist/vapt_scanner-1.3.0-py3-none-any.whl` remains from before those
fixes and must not be used as the final v1.3 artifact.

## Changes delivered

- Version `1.4.0` in `scanner/__init__.py`, `pyproject.toml`, CLI banner and
  HTML report footer.
- New checklist IDs **110–123** in `scanner/checklist.py` and `checklist.txt`;
  IDs 1–109 are unchanged. Final checklist length: **123**.
- New profile `api_advanced`; the legacy `--profile api` is unchanged.
- New `ApiSecurityConfig` and `ScanConfig.api`; CLI flags:
  `--api`, `--api-spec`, `--api-prefix`, `--graphql-endpoint`,
  `--api-disposable-resource`, `--api-resource-marker`,
  `--api-restricted-property`, `--api-max-operations`, `--api-timeout`,
  `--api-tool-timeout`, `--api-rate-limit-samples`, `--schemathesis`, `--zap`.
- New modules: `scanner/api/{__init__,discovery,owasp,probes}.py` and
  `scanner/checks/api.py`.
- New optional extra: `api = ["schemathesis>=3.38.0"]`; OWASP ZAP remains an
  external optional binary (`zap-api-scan.py`).
- Tool registry gained `schemathesis` and `zap` specs. DNSenum remains absent
  from active `SPECS`; only its offline parser is retained.
- Validation additions cover API authorization, authentication, property
  authorization, resource consumption, business flow, injection, inventory,
  misconfiguration and tool findings. Confirmation requires content/state
  proof; status codes and client-paced bursts never confirm.
- JSON/CSV/HTML reports expose `owasp_api`, `owasp_api_refs`, API operation,
  compared roles and verified-state fields. HTML coverage heading is dynamic.

## Checklist additions

| ID | Check |
| --- | --- |
| 110 | API surface discovery from REST/GraphQL observations |
| 111 | OpenAPI/Swagger contract ingestion and schema review |
| 112 | API authentication coverage by configured role |
| 113 | Two-user BOLA / object-level authorization |
| 114 | BFLA / function-level authorization |
| 115 | Mass assignment / property authorization |
| 116 | Safe API injection probes (JSON/query/header) |
| 117 | Bounded API rate-limit observation |
| 118 | GraphQL introspection exposure |
| 119 | Bounded GraphQL depth/batch/complexity probes |
| 120 | GraphQL field/object authorization |
| 121 | API business-logic state verification |
| 122 | Schemathesis schema-based API testing (optional) |
| 123 | OWASP ZAP API testing (optional) |

## Verification results

| Command | Result |
| --- | --- |
| `python -m unittest discover -s tests` | `Ran 212 tests in 4.735s` — `OK` |
| Offline verification with `socket.socket.connect` patched to raise and `connect_ex` patched to return `1` | `Ran 212 tests in 3.885s` — `OK`; `OFFLINE_NETWORK_BLOCKED_OK True 212` |
| `python -m pip wheel . --no-deps -w dist` | Built `vapt_scanner-1.4.0-py3-none-any.whl`, size 225 KB |
| Wheel inspection | 91 entries; `scanner/api/*`, `scanner/checks/api.py`, `scan.py` and `share/vapt-scanner/checklist.txt` present |
| Active DNSenum spec in wheel | Absent (`ToolSpec("dnsenum"` not found) |
| Fresh venv install | `/tmp/opencode/v140-venv`, installed wheel with dependencies |
| Fresh venv smoke test | `version 1.4.0`, `checklist 123`, `checks 117`, `console-script ok` |
| Fresh venv dry run | `python scan.py -t http://127.0.0.1:8765 -p api_advanced --api --api-spec openapi.json --graphql-endpoint /graphql --schemathesis --dry-run` showed 123 checklist items and 14 API checks (0 applicable without engagement authorization), as expected |

Wheel SHA-256:
`98ae7c40b3c0f55d50de04ea7954ce7f45c14887dbbe55d54d1184bbd138b9bc`

## Dependencies

Runtime dependencies are unchanged: `httpx`, `beautifulsoup4`, `tldextract`,
`rich`, `pydantic`, `pyyaml`. Optional extras:

- `browser` → `playwright>=1.40.0` (unchanged)
- `api` → `schemathesis>=3.38.0` (new; only needed for ID 122)
- OWASP ZAP is an external optional binary, not a Python dependency.

All 212 regression tests are offline. Schemathesis and ZAP are exercised with
mocked `ToolResult` objects and on-disk evidence fixtures; no real tool binary
is invoked by the test suite.

## Known limitations and unresolved issues

- Real Schemathesis/ZAP binaries were not executed in the offline regression
  environment; their wrappers were verified with mocks and real evidence files.
- BOLA/BFLA confirmation depends on a configured non-secret resource marker and
  disposable test resource. Without them, findings remain manual.
- Rate limiting and bounded GraphQL complexity probes are intentionally
  `INCONCLUSIVE`; no server threshold is inferred from client pacing.
- Business-logic checks only replay configured workflows whose steps are inside
  the disposable resource path. No real financial or irreversible operation is
  attempted.
- The stale v1.3.0 wheel predates the late browser fixes and remains in `dist/`
  only as historical output; it should not be published.
- v1.5.0 infrastructure/cloud work is not part of this report.
