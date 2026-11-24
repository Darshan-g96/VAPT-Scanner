# Contributing

Thanks for helping improve VAPT Scanner.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m pip install -r requirements.txt
```

Run the test suite before opening a pull request:

```bash
python -m unittest discover -s tests -v
```

All tests are offline — they must not contact external hosts.

## Where to add things

| Goal | Location |
|------|----------|
| New checklist check | `scanner/checks/<module>.py` + `@register(...)` decorator |
| New checklist metadata | `scanner/checklist.py` and `checklist.txt` |
| Legacy/raw finding attribution | `scanner/checks/legacy.py` |
| Nuclei template | `templates/custom/*.yaml` |
| Original Python check | `scanner/engine/custom_checks/` |
| External tool wrapper | `scanner/tools/registry.py` |
| Report section | `scanner/report/` |

## Safety requirements for new checks

- Declare the correct `safety` level (`P`, `S`, `A`, `I`, `D`) in `@register`.
- `I` checks must require a real opt-in; `D` checks must require `--allow-execution`.
- Use `ctx.request()` (not raw `httpx`) so rate limiting and the scope guard apply.
- Never perform state-changing requests by default.
- If a tool may be absent, provide a Python fallback or return `SKIPPED` with an
  install hint. A missing tool must never be reported as a pass.

## Pull requests

- Keep changes focused and add tests for new behavior.
- Update `README.md` when adding profiles, flags, or checklist items.
- Do not include generated reports, credentials, scope files with real data, or
  downloaded tool binaries.

## Legal reminder

Do not run your tests against systems you do not own or have written permission
to test. Use `http://127.0.0.1:<port>` for local verification.
