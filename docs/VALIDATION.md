# Evidence-Based Validation Methodology

This document describes how VAPT Scanner 1.1 turns raw detector output into
audit-ready findings. The guiding order is **evidence first, validation second,
classification third, reporting last**.

## 1. Evidence collection

- HTTP requests and responses are captured through `httpx` event hooks in the
  shared `ScanContext.http_client()`.
- Before classification, every payload is redacted: tokens, cookies,
  authorization headers, sensitive query keys and common secret patterns are
  replaced with `[REDACTED]`.
- Each captured exchange is written to a real JSON artifact and indexed by
  SHA-256. Tool output is also preserved as an artifact when available.
- A custom-404 baseline is primed only from genuine not-found responses. A
  normal application page is never used as a fallback baseline.
- HEAD responses have no body and are excluded from body-similarity decisions.

Evidence artifacts live under `--evidence-dir/<scan-id>/`:

```text
findings/   Complete redacted finding records
http/       Captured request/response pairs
tools/      Raw tool output
manifest.json
```

## 2. Validation statuses

Every finding receives exactly one status:

| Status | Rule |
|--------|------|
| `CONFIRMED` | Category-specific proof exists and is supported by preserved evidence; no positive contradiction applies. |
| `FALSE_POSITIVE` | Positive contradictory evidence exists: tool negation, WAF/CDN block, authentication redirect, custom 404/fallback, or generic fallback for content-dependent findings. |
| `NEEDS_MANUAL_VERIFICATION` | Evidence is incomplete, ambiguous, or requires authorized human review. Missing evidence stays here; it is never a false positive. |
| `INCONCLUSIVE` | Observations conflict or a measurement (for example rate limiting) cannot be reliably decided from the captured sample. |
| `NOT_TESTED` | Informational observation rather than a vulnerability assertion. |

HTTP 200 alone is never proof. Header and cookie state can be confirmed from a
successful response, but file disclosure, access control and injection findings
require content-specific proof or a corroborating tool artifact.

## 3. Category checks

Validators are implemented for JWT/authentication, access control, injection,
XSS, headers/cookies, TLS, uploads, rate limiting, information disclosure,
redirects, SSRF, business logic, source secrets, dependencies and
misconfiguration. Each validator records:

- `technical_proof`
- `technical_impact`
- `baseline_comparison`
- `missing_evidence`
- `contradictions`
- `root_cause` and `remediation`

## 4. Confidence and CVSS

Confidence is a deterministic 0–100 score derived from evidence quality: captured
exchanges, payloads, baseline comparisons, corroborating tools, reproduction
guidance and timestamps. It is independent of severity and is not used to invent
proof.

CVSS v4.0 Base (CVSS-B) uses the FIRST reference MacroVector tables. Threat and
Environmental metrics are left Not Defined. A score is marked `provisional` when
impact or prerequisites were not independently demonstrated. No CVE, advisory or
vendor link is invented.

## 5. Reproduction and correlation

Every finding includes safe, redacted cURL and Burp Repeater guidance, expected
versus observed behavior, cleanup notes and safety reminders. State-changing or
intrusive reproduction is never implied by default profiles.

Correlation groups findings by a stable fingerprint while preserving all
affected URLs, original detection IDs, source findings and related finding IDs.
A duplicate is annotated, never silently discarded.

## 6. Reports

| Format | Purpose |
|--------|---------|
| JSON | Machine-readable audit record with `report_schema`, validation summary, per-finding evidence refs and audit section. |
| HTML | Offline, self-contained review UI with status/confidence filters, duplicate groups, evidence links and reproduction details. |
| CSV | One row per finding with stable audit columns, evidence paths, hashes, CVSS, taxonomy and reproduction fields. |

All formats are generated from the same normalized report data, so IDs,
statuses, confidence scores, CVSS values and evidence references stay consistent.
