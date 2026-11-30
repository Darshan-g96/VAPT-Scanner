# Browser-Assisted Automation (v1.3.0)

## Overview

v1.3.0 adds optional Playwright/Chromium automation and complementary Katana
JS-aware crawling. These are **additive**: the original httpx crawler, Nuclei
integration and all existing checks remain unchanged. Browser checks are
selected through the new `browser` profile or by including the `browser`
checklist module.

## Authorization and scope

Browser automation requires explicit engagement authorization. JavaScript
payload execution for DOM XSS verification requires a separate opt-in, so a
read-only browser crawl can never silently execute payloads.

```yaml
engagement:
  name: Authorized Browser Assessment
  browser_scan_authorization: true
  browser_js_execution_authorization: true   # only for --browser-js
  browser:
    role: viewer                             # used with --browser-auth
  roles:
    viewer:
      session_header: X-Session
      token: "<test-session-value>"          # supplied by the engagement
  scope:
    in_scope:
      - "127.0.0.1:8765"
    out_of_scope:
      - "thirdparty.test"
```

Scope is enforced during execution, not only on results:

1. Seed URLs are filtered with the centralized `allowed_url()` guard.
2. Katana receives `-fs`, `-cs` and `-cos` flags built from the target host and
   engagement allowlists/exclusions, so excluded hosts, third-party hosts and
   out-of-scope redirects are blocked before any request is sent.
3. A Playwright `route("**/*")` handler aborts every out-of-scope request, and
   discovered endpoints/links are filtered again before they are stored or
   enqueued. Third-party hosts are recorded as reconnaissance only and are
   never scanned automatically.

## CLI

```bash
python scan.py -t http://127.0.0.1:8765 -p browser \
  --engagement engagement.yaml \
  --browser --browser-auth \
  --browser-timeout 30 --browser-max-urls 50 --browser-max-depth 2 \
  --browser-wait-until domcontentloaded --browser-js-wait 500 \
  --katana --katana-timeout 180 \
  -o browser_report.html
```

Runtime DOM XSS verification (executes a benign marker payload in the page):

```bash
python scan.py -t http://127.0.0.1:8765 -p browser \
  --engagement engagement.yaml \
  --browser --browser-js \
  --output dom_xss_report.html
```

`--browser-js` requires `--engagement` with
`browser_js_execution_authorization: true`; otherwise the check is skipped.

Activation flags are independent:

- `--browser` enables Playwright crawling (IDs 106/107).
- `--browser-js` enables the benign runtime XSS probe (ID 109); it does not
  enable general crawling.
- `--katana` enables Katana crawling (ID 108).
- `--browser-auth` and `--browser-executable` only modify a browser session;
  neither enables crawling by itself. Engagement role credentials are applied
  only when `--browser-auth` is present.

The CLI dry run prints the effective state for each flag so a plan cannot claim
that a disabled crawler will run.

## Features

| Feature | Source | Notes |
|---------|--------|-------|
| Authenticated crawling | Playwright context headers / engagement role | Uses configured headers/cookies/session headers; no credential guessing |
| JS/SPA rendering | Chromium | `domcontentloaded`, `load` or `networkidle` wait condition plus configurable JS wait |
| REST / XHR / Fetch / GraphQL / WebSocket discovery | Captured browser network events | Classified from observed traffic, deduplicated and scope-filtered |
| JS-aware crawling | Katana (`-jc`) | Complementary to the built-in crawler; optional headless mode |
| Runtime DOM XSS proof | In-browser marker payload | `CONFIRMED` only when Chromium actually executes the payload |
| Redacted evidence | JSON artifacts with SHA-256 | DOM excerpts, console/network events and tool output are redacted on disk |
| Version provenance | Findings and recon export | Playwright package, Chromium version/executable, Katana version |

## Validation policy

- Browser crawl and endpoint observations are informational (`NOT_TESTED`) and
  categorized as `browser`; they never auto-confirm a vulnerability.
- GraphQL and WebSocket observations require manual authorization and input
  validation review.
- A payload reflected in HTML but **not executed** stays
  `NEEDS_MANUAL_VERIFICATION`.
- A marker that executes in the browser confirms XSS, but DOM origin is not
  inferred from execution alone. Without a client-side source-to-sink proof the
  finding is reported as `browser_confirmed_xss` with
  `dom_origin_confirmed: false`; server-reflected execution is not DOM XSS.
- DOM XSS (`dom_xss`) becomes `CONFIRMED` only when the browser-set marker is
  observed, a real redacted evidence artifact exists, and the check supplies an
  explicit `browser_execution_proof`, marker name and `dom_origin_confirmed`
  source-to-sink evidence.

## New checklist IDs

| ID | Check | Gate |
|----|-------|------|
| 106 | Browser-assisted crawling (Playwright/Chromium) | engagement + `browser_scan_authorization` + `--browser` |
| 107 | JS/SPA endpoint discovery (REST/GraphQL/WebSocket/XHR/Fetch) | engagement + `browser_scan_authorization` + `--browser` |
| 108 | Katana JS-aware crawling (complementary) | engagement + `browser_scan_authorization` + `--katana` + Katana installed |
| 109 | Runtime DOM XSS verification in browser | additionally requires `browser_js_execution_authorization` + `--browser-js` |

Original IDs 1–105 are unchanged.

## Dependencies and limitations

- Playwright is optional: `pip install "vapt-scanner[browser]" && playwright install chromium`.
  When absent, browser checks are recorded as `SKIPPED` with an install hint,
  never as a pass.
- Katana is an external binary (`go install github.com/projectdiscovery/katana/cmd/katana@latest`).
  It runs once with all in-scope seeds (`-jc` + JSONL output, with a fallback to
  the legacy `-json` flag). `--katana-timeout` controls the crawl; the checklist
  outer timeout is automatically extended for browser checks so a cancelled
  wrapper cannot leave the crawler running in the background.
- Evidence is JSON-only (redacted DOM/text/network records); screenshots and
  full HAR/trace files are not captured in this release.
- Authentication uses configured headers/cookies/role session headers. Complex
  multi-step form logins and MFA are out of scope and remain a manual handoff.
- No third-party domain discovered during crawling is tested automatically.
