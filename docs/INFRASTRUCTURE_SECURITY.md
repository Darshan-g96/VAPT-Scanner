# Infrastructure and Cloud Security (v1.5.0)

v1.5.0 adds checklist IDs **124–143** additively. It reuses the existing Nmap
runner, tool registry, scope guard, evidence store and validation pipeline. No
cloud provider SDK or API is called. Provider posture is reviewed **only** from
an explicitly supplied local snapshot, and TLS observations are reused from
`--tls-evidence` or the existing `ctx._tls_cache`; no duplicate handshake is
performed.

## Activation and safety gates

| Requirement | Flag / engagement field | Applies to |
| --- | --- | --- |
| Enable infrastructure module | `--infrastructure` (or `-p infrastructure`) | all 124–143 |
| Explicit written authorization | `infrastructure_scan_authorization: true` | all 124–143 |
| Active testing window | `testing_window: YYYY-MM-DD..YYYY-MM-DD` | all 124–143 |
| Explicit scope | `--scope-file` or engagement `scope.in_scope` | all 124–143 |
| Network authorization | `network_scan_authorization: true` and `--infra-target` in scope | 124–127 |
| Cloud authorization | `cloud_scan_authorization: true` | 131–139 |
| Explicit cloud account allow-list | `cloud_accounts: [...]` in the engagement | 131–139 |
| Cloud posture snapshot | `--cloud-config PATH` (local JSON/YAML) | 131–139 |
| TLS observation | `--tls-evidence PATH` or a prior `ctx._tls_cache` entry | 128–130 |
| Container manifests | `--container-manifest PATH_OR_DIR` | 140 |
| Source/config tree for secret indicators | `--source-dir PATH` | 142 |
| Optional Trivy | `trivy` binary available | 141 |
| Optional infrastructure Nuclei | `--infrastructure-nuclei` and `nuclei` binary | 143 |

Brute force, DoS, resource-exhaustion, exploit and unrelated cloud enumeration
are never performed. Nuclei infrastructure runs use only the curated
`exposure` and `misconfiguration` tags; `fuzz`, `brute`, `dos` and `exploit`
tags are rejected at configuration time. Bundled web-specific custom Nuclei
templates are explicitly excluded from ID 143 to avoid duplicate web checks.

## Commands

```bash
# Bounded inventory only (single cached Nmap pass)
python scan.py -t http://127.0.0.1:8765 -p infrastructure \
  --infrastructure --engagement infra-engagement.yaml \
  --infra-target 127.0.0.1 --infra-ports 22,3306,5432 --dry-run

# TLS review from previously captured evidence (no new handshake)
python scan.py -t https://app.example.test -p infrastructure \
  --infrastructure --engagement infra-engagement.yaml \
  --tls-evidence ./tls-observation.json

# Cloud posture from an explicitly supplied local snapshot
python scan.py -t https://app.example.test -p infrastructure \
  --infrastructure --engagement infra-engagement.yaml \
  --cloud-config ./cloud-posture.json

# Container manifests, local secret indicators and optional tools
python scan.py -t https://app.example.test -p infrastructure \
  --infrastructure --engagement infra-engagement.yaml \
  --container-manifest ./deployment.yaml --source-dir ./infra-config \
  --infrastructure-nuclei
```

## Cloud snapshot format

`--cloud-config` accepts a bounded local JSON or YAML mapping. Provider keys
are `cloud.aws`, `cloud.azure` and `cloud.gcp` (a top-level provider key is also
accepted). Each provider section contains explicitly identified account /
subscription / project records; records whose identifier is not present in the
engagement `cloud_accounts` allow-list are skipped and counted, never reviewed.
An example:

```yaml
cloud:
  aws:
    - account_id: "111122223333"
      s3:
        public_access: true
      iam:
        wildcard_actions: true
    - account_id: "999900001111"   # skipped unless explicitly allow-listed
      iam:
        wildcard_actions: true
```

All values are redacted before being written to evidence. Only boolean/flag
indicators are retained; secret-like values are never copied.

## Confirmation policy

- Service banners, versions, open ports and status codes are **observations
  only**. Infrastructure findings are `NEEDS_MANUAL_VERIFICATION` or
  `INCONCLUSIVE`; none become `CONFIRMED` from a banner, version string or
  unvalidated tool output.
- TLS findings are derived solely from a provided/prior observation. Chain
  trust is not independently validated and is reported as such.
- Cloud findings are derived solely from the supplied snapshot and the
  engagement allow-list. No provider state is queried or modified.
- Trivy and Nuclei outputs are preserved as redacted tool artifacts and remain
  `NEEDS_MANUAL_VERIFICATION` until independently reproduced.
- Secret indicator findings record only rule name, relative file path and line
  number. Detected secret values are never written to evidence or reports.
- The single Nmap pass is cached in `ctx.recon` so IDs 124–127 share one
  authorized scan.

JSON, CSV and HTML reports expose the infrastructure fields
(`cloud_provider`, `cloud_accounts_reviewed`, `unauthorized_records_skipped`,
`indicator_count`, `curated_tags`, `values_recorded`). All findings carry
provisional CVSS v4.0 profiles for infrastructure categories.
