# DNS & Domain Security (v1.2.1)

## Overview

The DNS module adds controlled DNS enumeration, subdomain discovery, AXFR
verification, DNSSEC record review (without cryptographic validation) and
email authentication checks.
It reuses the scanner's engagement model, tool registry, evidence store and
validation engine.

## Authorization

DNS checks require an engagement file with explicit authorization and in-scope
domains. Discovered third-party domains are recorded as reconnaissance only —
they are never tested automatically.

```yaml
engagement:
  name: Authorized DNS Assessment
  dns_scan_authorization: true
  scope:
    in_scope:
      - "example.com"
      - "*.example.com"
      - "ns1.example.com"
    out_of_scope:
      - "staging.example.com"
  # Optional: only these selectors are checked; none are guessed.
  dkim_selectors:
    - "s1"
```

## CLI

```bash
python scan.py -t https://example.com -p dns \
  --engagement engagement.yaml \
  --dns-domain example.com \
  --dns-timeout 120 \
  --dns-max-results 200 \
  --dns-dkim-selector s1 \
  --dns-axfr \
  -o dns_report.html
```

`--dns-axfr` is opt-in. AXFR is attempted only against authoritative
nameservers discovered from in-scope NS/SOA records and validated against
engagement scope.

## Tools

| Tool | Purpose | Evidence |
|------|---------|----------|
| DNSRecon (`-t std`, no `-a`/`-z`) | A/AAAA/MX/NS/TXT/SOA/CAA enumeration | stdout/stderr, version, timing, exit code, SHA-256 artifact |
| Subfinder | Subdomain discovery | same |
| Amass | Subdomain discovery | same |
| dig | Controlled AXFR verification (check 103 only) | same |

Missing tools are recorded as `SKIPPED` with install hints — never as a pass.

DNSenum is deliberately not used or registered as a tool: dnsenum 1.3.x
performs AXFR unconditionally during normal enumeration and provides no flag
to disable it. Its parser is retained only for offline analysis of previously
captured evidence. Ordinary enumeration can therefore never trigger a zone
transfer; AXFR runs exclusively through the dedicated, authorized check 103
(`--dns-axfr` plus engagement authorization, authoritative in-scope NS only).

## Validation policy

- Enumeration results are reconnaissance (`NOT_TESTED`).
- AXFR is `CONFIRMED` only when actual zone records are returned from an
  authorized authoritative nameserver. Connection, timeout, refusal and
  nameserver discovery are never successful transfers.
- A CNAME to a takeover-prone provider is a manual-verification lead, not a
  confirmed subdomain takeover.
- DKIM is never reported as missing when no selectors are configured; the
  finding is explicitly `NOT_TESTED` with an unavailable-evidence explanation.
- SPF/DMARC weaknesses are `NEEDS_MANUAL_VERIFICATION` unless independently
  verified.

## Evidence

Every DNS finding carries the affected domain/record, severity, CWE where
applicable, technical explanation, reproduction steps, remediation, tool and
version information, a real evidence artifact reference and its SHA-256 hash.
Parsed DNS results are also exported in JSON/HTML/CSV report telemetry.

## New checklist IDs

| ID | Check | Gate |
|----|-------|------|
| 101 | DNS record enumeration | engagement + `dns_scan_authorization` |
| 102 | Subdomain discovery | engagement + `dns_scan_authorization` |
| 103 | Controlled AXFR | additionally requires `--dns-axfr` |
| 104 | DNSSEC record review and authoritative DNS | engagement + `dns_scan_authorization` |
| 105 | Email domain security | engagement + `dns_scan_authorization` |

Original IDs 1–100 are unchanged. AXFR is `CONFIRMED` only when the response
has matching opening/closing SOA boundaries (or an explicit completion marker
when no SOA is present) and no declared record-count shortfall; partial dumps
are never confirmed. DNSSEC findings are record observations only and never
claim that a cryptographic chain was validated.
