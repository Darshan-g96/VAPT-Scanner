# Release plan: v1.4.0 and v1.5.0

This document records the additive implementation plan for the two remaining
milestones. IDs 1–109 are immutable. Each new check is independently gated,
records evidence through the shared store, and passes through the existing
validation pipeline before it can appear in a report.

## v1.4.0 — Advanced API Security

New checklist IDs: 110–123.

| ID | Area | Safety | Gate |
|----|------|--------|------|
| 110 | API surface discovery from OpenAPI/REST/GraphQL observations | P | `--api` + `api_scan_authorization` |
| 111 | OpenAPI/Swagger contract ingestion and schema review | P | `--api-spec` + scope |
| 112 | API authentication coverage | S | `--api` + roles |
| 113 | Two-user BOLA / object-level authorization | S | two roles + disposable test resource |
| 114 | BFLA / function-level authorization | S | roles + admin paths |
| 115 | Mass assignment / property authorization | I | disposable test resource |
| 116 | API injection probes (JSON/query/header) | S | `--api` |
| 117 | Bounded API rate-limit observation | S | `--api` |
| 118 | GraphQL introspection exposure | P | `--graphql-endpoint` |
| 119 | Bounded GraphQL depth/batch/complexity probes | S | disposable test resource |
| 120 | GraphQL field/object authorization | S | roles + disposable resource |
| 121 | API business-logic state verification | I | workflows + disposable resource |
| 122 | Schemathesis schema-based testing (optional) | A | `--schemathesis` + tool |
| 123 | OWASP ZAP API testing (optional) | A | `--zap` + tool |

New module: `scanner/api/`. New checks module: `scanner/checks/api.py`.
Every API finding carries an OWASP API Top 10 2023 reference through
`scanner/api/owasp.py`; existing OWASP Web mappings remain unchanged.

Optional integrations are activated only by their own flags. Missing tools are
recorded as SKIPPED with install hints, never as passes. Injection and business
logic probes use fixed, benign payloads and never brute-force, execute OS
commands, perform destructive operations, or cause resource exhaustion.

Confirmation rules:

- BOLA is CONFIRMED only when the second user's request returns the first
  user's protected resource marker in the response body and both redacted
  exchanges are preserved as evidence.
- BFLA, mass assignment and business-logic findings require a verified state
  or content change on a disposable test resource; status codes alone remain
  NEEDS_MANUAL_VERIFICATION.
- GraphQL introspection requires actual schema content, not only HTTP 200.
- Rate-limit observations never become CONFIRMED from a client-paced burst.

## v1.5.0 — Infrastructure and Cloud Security

New checklist IDs: 124–143.

| ID | Area |
|----|------|
| 124 | Network service inventory and exposure review |
| 125 | SSH service hardening review |
| 126 | FTP/Telnet plaintext service review |
| 127 | SMB/NetBIOS exposure review |
| 128 | RDP exposure review |
| 129 | LDAP/Active Directory exposure review |
| 130 | SNMP exposure review |
| 131 | Database service exposure review |
| 132 | Database authentication/configuration review |
| 133 | TLS certificate and hostname review |
| 134 | TLS protocol/cipher assessment (testssl optional) |
| 135 | AWS configuration/resource review |
| 136 | Azure configuration/resource review |
| 137 | GCP configuration/resource review |
| 138 | Cloud network exposure review |
| 139 | Container runtime/daemon exposure review |
| 140 | Kubernetes/orchestrator API exposure review |
| 141 | Container image/configuration scan (Trivy optional) |
| 142 | Infrastructure secret and configuration review (Gitleaks optional) |
| 143 | Infrastructure Nuclei template scan (optional) |

New module: `scanner/infra/`. New check modules: `scanner/checks/infrastructure.py`
and `scanner/checks/cloud.py`. The existing Nmap runner, curated NSE catalog,
tool registry, evidence store, scope guard and validation pipeline are reused.

Cloud checks only inspect explicitly configured AWS/Azure/GCP account,
subscription or project identifiers and resources supplied in an engagement
inventory or local configuration snapshot. No provider-wide discovery,
credential use, or unrelated enumeration is performed. Network conclusions
never rely on banners or versions alone; they stay manual unless corroborated
by an explicit safe test or a real configuration artifact.

## Verification

Each milestone has its own report. For each:

1. Run the complete offline regression suite with mocks/fixtures.
2. Build the wheel and record its SHA-256.
3. Install into a fresh virtual environment from the wheel and verify version,
   checklist IDs, CLI dry-run, tool registry, and JSON/HTML/CSV generation.
4. Report exact test counts, dependencies, commands, limitations and any
   unresolved issue.

No commit, tag or push is made without explicit approval.
