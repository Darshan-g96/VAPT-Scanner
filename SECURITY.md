# Security Policy

## Authorized use only

VAPT Scanner is a security testing tool. It is intended **only** for use on
systems you own or have explicit, written authorization to test. Unauthorized
scanning is illegal in most jurisdictions.

## Reporting vulnerabilities in this project

If you find a vulnerability in VAPT Scanner itself (for example, a scope guard
bypass, unsafe default, or injection in report generation), please report it
privately:

- Use GitHub's **Report a vulnerability** button on the **Security** tab of the
  repository, or
- Email the maintainers privately (see repository profile for contact details).

Please include:

- A description of the issue and its impact
- Steps to reproduce (preferably against a local target)
- Affected version / commit
- Any suggested fix

Please **do not** open a public issue for security vulnerabilities.

## Safety model

The scanner enforces several gates by default:

| Gate | Requirement |
|------|-------------|
| Intrusive checks (`I`) | `--intrusive` |
| Execution probes (`D`) | `--intrusive --allow-execution` |
| Source-code checks | `--source-dir` or `engagement.source_dir` |
| Headless browser checks | `--headless` |
| Testing window | Current date must be inside `engagement.testing_window` |
| Scope | Target must match `in_scope` and not `out_of_scope` when `--scope-file` is used |

All external tools are bounded by `--check-timeout` and missing tools are
reported as `SKIPPED` with install hints — never as a pass.

## Supported versions

Security fixes are applied to the latest released version only.
