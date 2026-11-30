# Quick Start — choose the right command

`scan.py -h` and `scan.py --help` are now short starting points. Use
`--help-all` when you want the full option reference.

## 1. New users: start with the wizard

```bash
python scan.py --wizard
```

The wizard asks:

1. Target URL
2. Written authorization confirmation
3. What you want to do — choose any combination of website, DNS, network/Nmap,
   browser, API, infrastructure/cloud snapshot, or everything safe (`-A`)
4. Which active areas you are explicitly authorized for
5. Report prefix
6. Engagement setup — create a safe local engagement file or supply an existing one
7. Credentials — anonymous, session cookie, bearer token/API key, basic auth, or engagement roles
8. Whether to run a dry run first

The generated engagement file contains scope, testing window and authorization
keys only; it never contains credentials. Selecting an active module without
authorizing it leaves that stage `SKIPPED` in the dry run.

It prints a masked recommended command and asks before running anything.

Example preview:

```text
Set the secret in your shell first (typed input is hidden and not stored in history):
  printf 'Session cookie: '; stty -echo; read -r VAPT_SESSION_COOKIE; stty echo; printf '\n'; export VAPT_SESSION_COOKIE
Then run:
python scan.py -t https://example.com -A --dns-domain example.com --network-target example.com --browser --api --infrastructure --infra-target example.com --engagement report-engagement.yaml --cookie-env VAPT_SESSION_COOKIE -o report.html --json report.json --csv report.csv --dry-run
```

The real secret is never placed in the command line, shell history, process
listing, report, or evidence. The wizard never enables intrusive, execution,
AXFR, browser-JS, browser-auth, or state-changing API options.

## 2. Decision tree

| I want to... | Use |
|--------------|-----|
| Understand what the tool can do | `python scan.py --list-modules` |
| Compare scan profiles | `python scan.py --list-profiles` |
| Copy a ready-made command | `python scan.py --examples` |
| Understand a command in plain English | `python scan.py --explain -t URL -A` |
| Scan a normal website | `python scan.py -t URL -p full -o report.html` |
| Run every safe/applicable module | `python scan.py -t URL -A -o final.html --json final.json --csv final.csv` |
| See exactly what would happen first | add `--dry-run` |
| Scan DNS/network/browser/API/infrastructure | supply `--engagement engagement.yaml` with the matching authorization key |
| Use safe credentials | see the credential section below |

## 3. Goal presets

Goal presets map to existing profiles and module flags. They add no permissions.

```bash
python scan.py -t https://example.com --goal website
python scan.py -t https://example.com --goal api --engagement engagement.yaml
python scan.py -t https://example.com --goal everything-safe --dry-run
```

Available goals: `website`, `api`, `network`, `infrastructure`,
`everything-safe`.

- `everything-safe` is the same module selection as `-A` / `--all`.
- `api`, `network`, and `infrastructure` require an engagement YAML for their
  active checks.
- `-A` always wins over `--goal` and `--profile` for module selection.

## 4. Safe credential inputs

Never pass a real secret directly to `--cookie` or `--auth-header`; those values
can appear in shell history and process listings. Use one of these instead:

```bash
# Session cookie from an environment variable
export VAPT_SESSION_COOKIE='session=...'
python scan.py -t https://example.com -A --cookie-env VAPT_SESSION_COOKIE

# Authorization header from an environment variable
export VAPT_AUTH_HEADER='Bearer ...'
python scan.py -t https://example.com -A --auth-header-env VAPT_AUTH_HEADER

# Basic username:password from an environment variable
export VAPT_BASIC_AUTH='user:password'
python scan.py -t https://example.com -A --basic-auth-env VAPT_BASIC_AUTH
```

For a reusable file, use placeholders only:

```yaml
# credentials.yaml
credentials:
  cookie: ${VAPT_SESSION_COOKIE}
```

```bash
python scan.py -t https://example.com -A --credential-file credentials.yaml
```

Literal secrets in a credential file are rejected. Precedence is:

1. Legacy `--cookie` / `--auth-header`
2. `--credential-file`
3. `--cookie-env`, `--auth-header-env`, `--basic-auth-env`

Credentials only make authenticated checks applicable. They do **not** grant
authorization or enable browser-authenticated crawling, engagement roles, or
API state changes.

## 5. Dry run before a real scan

```bash
python scan.py -t https://example.com -A --cookie-env VAPT_SESSION_COOKIE --dry-run -o final_report.html --json final_report.json --csv final_report.csv
```

If you do not have an `engagement.yaml`, omit `--engagement` entirely. If you do
have one, pass only the file path, for example `--engagement engagement.yaml`.

The dry run prints the 15-stage plan, authorization keys, checklist denominator,
skipped checks, dependency inventory, and expected outputs. It performs no tests
and writes no reports.

Remove `--dry-run` when the plan is correct.

## 6. Full help

```bash
python scan.py --help-all
```

Use this only when you need the complete option reference. The ordinary `-h`
output is intentionally short.
