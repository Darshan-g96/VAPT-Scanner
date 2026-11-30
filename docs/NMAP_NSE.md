# Nmap NSE Integration (v1.2.0)

## Overview

The network scanning module adds controlled Nmap discovery and NSE script
execution to VAPT Scanner. It follows the same authorization and safety model
as web checks and never executes arbitrary scripts found on a target.

## Authorization Requirements

Network scanning is **disabled by default**. It requires:

1. An engagement YAML file with `network_scan_authorization: true`.
2. An explicit `scope.in_scope` entry matching each target host/IP.
3. The `--network-target HOST` CLI flag (repeatable).
4. The `nmap` binary installed.

Example engagement snippet:

```yaml
engagement:
  name: Authorized Internal Assessment
  network_scan_authorization: true
  scope:
    in_scope:
      - "127.0.0.1"
      - "10.0.0.0/24"
    out_of_scope:
      - "10.0.0.5"
```

## CLI Usage

```bash
python scan.py \
  -t https://example.com \
  -p network \
  --engagement engagement.yaml \
  --network-target 10.0.0.10 \
  --network-ports 22,80,443 \
  --network-timeout 120 \
  --network-rate 5 \
  -o network_report.html
```

## Script Safety Classes

Only scripts in the curated catalog (`scanner/nmap/scripts.py`) can run:

| Class | Gate | Examples |
|-------|------|----------|
| P/S | Authorized network scan | `banner`, `ssl-cert`, `http-title` |
| A/I | `--intrusive` | `http-enum`, `ssl-heartbleed`, `ssh-brute` |
| D | `--intrusive --allow-execution` | `smb-vuln-ms17-010`, `redis-server-exploit` |

Unlisted scripts are rejected, never auto-discovered or executed.

## Validation Honesty

NSE script output is **not** treated as a confirmed vulnerability by default:

- Explicit proof markers (`VULNERABLE`, `confirmed`) → `CONFIRMED`.
- Weak markers (`possibly`, `potential`, version banners) → `NEEDS_MANUAL_VERIFICATION`.
- Informational discovery output → `NOT_TESTED`.

CVE/CWE references are extracted only when the script output contains them
verbatim; no identifiers are invented.

## Evidence

Each scan records:

- Nmap/NSE version
- Full command (redacted)
- Start/finish timestamps and duration
- Exit code and timeout status
- Raw stdout/stderr
- Original Nmap XML output
- SHA-256 hash of the evidence artifact

Findings link to the real evidence artifact path and include host, IP, port,
protocol, service, version, script ID, script output, validation status,
confidence, severity, CWE/CVE (when verified), and remediation.
