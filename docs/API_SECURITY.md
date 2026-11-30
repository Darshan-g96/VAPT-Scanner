# Advanced API Security (v1.4.0)

v1.4.0 adds checklist IDs **110–123** additively. The legacy `--profile api`
remains unchanged; use `--profile api_advanced` together with `--api` for the
advanced API checks. All API requests use the shared scope guard, rate limiter,
HTTP evidence capture and redaction pipeline.

## Activation and safety gates

| Requirement | Flag / engagement field | Applies to |
| --- | --- | --- |
| Enable API module | `--api` | all 110–123 |
| Explicit written authorization | `api_scan_authorization: true` | all 110–123 |
| OpenAPI/Swagger contract | `--api-spec PATH_OR_URL` | 111, 122, 123 |
| GraphQL endpoint | `--graphql-endpoint URL` | 118–120 |
| Two configured test accounts | `roles:` with at least two entries | 112, 113, 114, 119–121 |
| Active testing window | `testing_window: YYYY-MM-DD..YYYY-MM-DD` | multi-user and business-logic checks |
| Explicit scope | `--scope-file` or engagement `scope.in_scope` | multi-user checks |
| Disposable test resource | `--api-disposable-resource URL_OR_PATH` | 113–115, 119–121 |
| Protected marker | `--api-resource-marker TEXT` | BOLA/BFLA/auth-content proof |
| Restricted test field | `--api-restricted-property FIELD` | 115, 120 |
| Intrusive opt-in | `--intrusive` | 115, 121 |
| Optional tools | `--schemathesis`, `--zap` | 122, 123 |

The engagement must never contain real production credentials for these
checks. Tokens are used only in memory for authorized test accounts and are
redacted from all artifacts and reports.

## Commands

```bash
# Contract and surface review (no state-changing probes)
python scan.py -t https://api.example.test --profile api_advanced \
  --api --api-spec ./openapi.json --dry-run

# Two-user authorization on a disposable resource
python scan.py -t https://api.example.test --profile api_advanced --api \
  --engagement api-engagement.yaml \
  --api-disposable-resource /api/test-items/1 \
  --api-resource-marker VAPT-TEST-ITEM-1 \
  --output api-report.html --csv api-findings.csv

# GraphQL checks on an authorized endpoint
python scan.py -t https://api.example.test --profile api_advanced --api \
  --engagement api-engagement.yaml --graphql-endpoint /graphql \
  --api-disposable-resource /api/test-items/1 \
  --api-resource-marker VAPT-TEST-ITEM-1

# Optional Schemathesis/ZAP (same command works without them: SKIPPED)
python scan.py -t https://api.example.test --profile api_advanced --api \
  --api-spec ./openapi.json --schemathesis --zap
```

## Confirmation policy

- **BOLA (113)** is CONFIRMED only when the second principal's response contains
  the first principal's configured protected-resource marker and two redacted
  exchanges are preserved. Status-code changes alone remain
  `NEEDS_MANUAL_VERIFICATION`.
- **BFLA (114)**, **mass assignment (115)** and **business logic (121)** require
  verified state/content change on the disposable resource.
- **GraphQL introspection (118)** requires actual schema types and fields; a 200
  response or banner is not proof.
- **Rate-limit observation (117)** and bounded GraphQL complexity probes (119)
  are always `INCONCLUSIVE`; client pacing cannot establish a server threshold.
- **Schemathesis (122)** and **ZAP (123)** output is always
  `NEEDS_MANUAL_VERIFICATION`; optional tool output is evidence, not proof.
- No brute force, OS command execution, destructive method, resource-exhaustion
  query, real financial operation or external exfiltration is performed.

Findings carry `owasp_api` and `owasp_api_refs` fields with OWASP API Security
Top 10 2023 identifiers. JSON, CSV and HTML reports expose those fields.
