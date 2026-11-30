"""Beginner-friendly CLI guidance for the VAPT scanner.

This module is deliberately presentation-only. It never runs a scan and never
prints or persists a secret value. The interactive wizard builds an argv list
that uses environment-variable credential flags so secrets stay out of shell
history, process listings, reports and evidence.
"""

from __future__ import annotations

import os
import re
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import yaml

SHORT_HELP = """VAPT Scanner — choose a starting point

Start here:
  python scan.py --wizard
  python scan.py -t https://example.com -p full -o report.html
  python scan.py -t https://example.com -A --dry-run
  python scan.py -t https://example.com -A -o final.html --json final.json --csv final.csv

Understand the options:
  --list-profiles          Explain the scan profiles
  --list-modules           Explain what each module does
  --examples               Copy-paste command examples
  --explain -t URL -A      Plain-English explanation of a command
  --goal NAME              Task presets: website, api, network, infrastructure, everything-safe
  --help-all               Full option reference

Safe credentials (never placed on the command line):
  --cookie-env NAME        Read cookie from an environment variable
  --auth-header-env NAME   Read Authorization header from an environment variable
  --basic-auth-env NAME    Read 'user:password' from an environment variable
  --credential-file PATH   Read credentials from a YAML file with ${ENV} placeholders

Remember: -A enables modules but never grants authorization or enables
intrusive, execution, AXFR, browser-JS, browser-auth or API state changes.
"""

PROFILES: Dict[str, str] = {
    "quick": "Fast triage: headers plus critical/high Nuclei templates.",
    "full": "Default website scan: all safe web checks and Nuclei templates.",
    "api": "API-focused headers, IDOR, JWT and API templates.",
    "headers": "Security-header and cookie configuration audit only.",
    "recon": "Passive reconnaissance and fingerprinting only.",
    "safe": "All non-intrusive checklist checks; no state changes.",
    "auth": "Authentication and session checks; needs an engagement.",
    "intrusive": "Intrusive checks; requires --intrusive and written authorization.",
    "checklist": "Full 143-item checklist coverage reporting.",
    "network": "Authorized Nmap/NSE discovery; needs engagement authorization.",
    "dns": "Authorized DNS/domain review; needs engagement authorization.",
    "browser": "Playwright/Katana browser crawling; needs engagement authorization.",
    "api_advanced": "Advanced API checks; needs engagement authorization.",
    "infrastructure": "Local infrastructure/cloud snapshot review; needs authorization.",
}

MODULES: Dict[str, str] = {
    "web": "Crawler, headers/cookies, IDOR, JWT, forms, injection and misconfiguration checks.",
    "dns": "DNSRecon, Subfinder/Amass, DNSSEC, SPF/DMARC/DKIM. AXFR is separately gated.",
    "network": "Authorized Nmap discovery, service/OS detection and curated NSE scripts.",
    "browser": "Playwright/Chromium and Katana JS-aware crawling. DOM XSS is separately gated.",
    "api": "OpenAPI/GraphQL discovery, BOLA/BFLA, mass assignment and bounded observations.",
    "infrastructure": "Cached TLS/Nmap evidence, cloud snapshots, container manifests and secrets review.",
    "integrations": "Records external tool executions once; missing tools are SKIPPED, never a pass.",
    "evidence": "Preserves artifacts and re-verifies every SHA-256 hash.",
    "report": "Writes HTML, JSON and CSV with the same IDs and validation statuses.",
}

EXAMPLES: Tuple[str, ...] = (
    "python scan.py --wizard",
    "python scan.py -t https://example.com -p full -o report.html",
    "python scan.py -t https://example.com -A --dry-run",
    "python scan.py -t https://example.com -A -o final.html --json final.json --csv final.csv",
    "python scan.py --explain -t https://example.com -A",
    "python scan.py -t https://example.com --goal website",
    "python scan.py -t https://example.com -A --engagement engagement.yaml --browser-auth",
    "python scan.py -t https://example.com -A --cookie-env VAPT_SESSION_COOKIE",
    "python scan.py -t https://example.com -A --auth-header-env VAPT_AUTH_HEADER",
    "python scan.py -t https://example.com -A --credential-file credentials.yaml",
)

GOAL_PROFILES: Dict[str, str] = {
    "website": "full",
    "api": "api_advanced",
    "network": "network",
    "infrastructure": "infrastructure",
    "everything-safe": "all",
}

CREDENTIAL_ENV_NAMES: Dict[str, str] = {
    "cookie": "VAPT_SESSION_COOKIE",
    "bearer": "VAPT_AUTH_HEADER",
    "basic": "VAPT_BASIC_AUTH",
}

# Wizard module choices. These are plain-language labels mapped to the existing
# profiles/flags; the wizard never creates a new permission level.
WIZARD_MODULE_CHOICES: Tuple[Tuple[str, str], ...] = (
    ("web", "Website security checks (crawler, headers, injection, Nuclei)"),
    ("dns", "DNS and domain checks"),
    ("network", "Network discovery and Nmap"),
    ("browser", "Browser automation and JS-aware crawling"),
    ("api", "API discovery and API security checks"),
    ("infrastructure", "Infrastructure and local cloud snapshot review"),
    ("all", "Everything safe - master -A (authorization still required for active modules)"),
)

ACTIVE_MODULES: Tuple[str, ...] = ("dns", "network", "browser", "api", "infrastructure")

MODULE_PROFILES: Dict[str, str] = {
    "web": "full",
    "dns": "dns",
    "network": "network",
    "browser": "browser",
    "api": "api_advanced",
    "infrastructure": "infrastructure",
}

AUTHORIZATION_KEYS: Dict[str, str] = {
    "dns": "dns_scan_authorization",
    "network": "network_scan_authorization",
    "browser": "browser_scan_authorization",
    "api": "api_scan_authorization",
    "infrastructure": "infrastructure_scan_authorization",
}

AUTHORIZATION_LABELS: Dict[str, str] = {
    "dns": "DNS and domain checks",
    "network": "Network discovery and Nmap",
    "browser": "Browser automation",
    "api": "API security checks",
    "infrastructure": "Infrastructure and cloud snapshot review",
}

SAFETY_NEVER_IMPLIED = (
    "--intrusive",
    "--allow-execution",
    "--browser-js",
    "--browser-auth",
    "--dns-axfr",
    "--api-disposable-resource",
)


def print_short_help() -> None:
    print(SHORT_HELP)


def print_profiles() -> None:
    print("Available scan profiles")
    print("=======================")
    for name, description in PROFILES.items():
        print(f"  {name:<16} {description}")
    print("\n-A / --all uses an internal master plan and overrides --profile.")


def print_modules() -> None:
    print("Scanner modules")
    print("===============")
    for name, description in MODULES.items():
        print(f"  {name:<16} {description}")


def print_examples() -> None:
    print("Copy-paste examples")
    print("===================")
    for example in EXAMPLES:
        print(f"  {example}")
    print("\nSecrets are read from environment variables or masked prompts.")


def _goal_modules(goal: str) -> List[str]:
    if goal == "website":
        return ["web crawling", "web security checks", "external integrations"]
    if goal == "api":
        return ["API discovery", "API security checks"]
    if goal == "network":
        return ["network discovery", "Nmap assessment", "network service checks"]
    if goal == "infrastructure":
        return ["infrastructure assessment"]
    return ["all 15 master stages (subject to authorization and applicability)"]


def credentials_configured(args: Any) -> bool:
    """Return whether any safe or legacy credential input was supplied."""
    return bool(
        getattr(args, "cookie", None)
        or getattr(args, "auth_header", None)
        or getattr(args, "cookie_env", None)
        or getattr(args, "auth_header_env", None)
        or getattr(args, "basic_auth_env", None)
        or getattr(args, "credential_file", None)
    )


def print_explanation(args: Any) -> None:
    """Print a plain-English explanation of a parsed command."""
    master = bool(getattr(args, "all", False))
    goal = getattr(args, "goal", None)
    profile = GOAL_PROFILES.get(goal or "", getattr(args, "profile", "full"))
    target = getattr(args, "target", "") or "<missing target>"
    engagement = bool(getattr(args, "engagement", None))

    print("Plain-English scan explanation")
    print("==============================")
    print(f"Target: {target}")
    if master:
        print("Mode: master scan (-A); all modules are enabled but authorization still applies.")
    elif goal:
        print(f"Mode: goal '{goal}' mapped to profile '{profile}'.")
    else:
        print(f"Mode: profile '{profile}'.")

    print("\nThis will:")
    for item in _goal_modules("everything-safe" if master else (goal or "website")):
        print(f"  - {item}")
    if getattr(args, "dry_run", False):
        print("  - print the full plan without executing tests or writing reports")
    outputs = [value for value in (
        getattr(args, "output", None), getattr(args, "json_report", None),
        getattr(args, "csv_report", None),
    ) if value]
    if outputs:
        print("  - write: " + ", ".join(outputs))

    print("\nThis will NOT:")
    for flag in SAFETY_NEVER_IMPLIED:
        if not getattr(args, flag.lstrip("-").replace("-", "_"), False):
            print(f"  - enable {flag}")

    print("\nAuthorization status:")
    if engagement:
        print("  - an engagement file was supplied; its authorization keys will be enforced")
    else:
        print("  - no engagement file: DNS, network, browser, API and infrastructure stages are SKIPPED")
    print(f"  - credentials configured: {credentials_configured(args)}")
    print("  - credentials never imply --browser-auth, engagement roles or state-changing API checks")
    print("\nFor the exact stage-by-stage plan, add --dry-run.")


def _ask(question: str, input_fn: Callable[[str], str], default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    answer = input_fn(f"{question}{suffix}: ").strip()
    return answer or default


def _ask_yes_no(question: str, input_fn: Callable[[str], str], default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    answer = _ask(f"{question} ({hint})", input_fn, "y" if default else "n").lower()
    return answer in {"y", "yes"}


def _split_choices(value: str) -> List[str]:
    """Split a comma/space separated answer into normalized tokens."""
    return [part for part in re.split(r"[,\s]+", value.strip()) if part]


def _ask_multi(
    question: str,
    choices: Sequence[Tuple[str, str]],
    input_fn: Callable[[str], str],
    default: str = "",
) -> List[str]:
    """Ask a numbered multi-select question and return selected choice keys."""
    print(f"\n{question}")
    for index, (_, label) in enumerate(choices, 1):
        print(f"  {index}) {label}")
    answer = _ask(
        "Choose one or more numbers separated by commas (e.g. 1,3)",
        input_fn,
        default,
    )
    selected: List[str] = []
    for token in _split_choices(answer):
        if token.isdigit():
            index = int(token)
            if not 1 <= index <= len(choices):
                raise ValueError(f"Invalid choice: {token}")
            key = choices[index - 1][0]
        elif token.lower() in {key.lower() for key, _ in choices}:
            key = next(key for key, _ in choices if key.lower() == token.lower())
        else:
            raise ValueError(f"Invalid choice: {token}")
        if key not in selected:
            selected.append(key)
    return selected


def _valid_window(value: str) -> str:
    parts = [part.strip() for part in value.split("..")]
    if len(parts) != 2:
        raise ValueError("Testing window must use YYYY-MM-DD..YYYY-MM-DD")
    try:
        start = date.fromisoformat(parts[0])
        end = date.fromisoformat(parts[1])
    except ValueError as exc:
        raise ValueError("Testing window dates must be YYYY-MM-DD") from exc
    if start > end:
        raise ValueError("Testing window start must not be after end")
    return f"{start.isoformat()}..{end.isoformat()}"


def _csv_values(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _write_engagement_file(path: Path, answers: Dict[str, Any]) -> None:
    """Write a wizard-generated engagement record containing no secrets."""
    auth_keys = set(answers.get("authorized_modules") or [])
    document = {
        "engagement": {
            "name": answers.get("engagement_name") or answers["target"],
            "environment": answers.get("environment", ""),
            "testing_window": answers.get("testing_window", ""),
            "scope": {
                "in_scope": answers.get("in_scope") or [answers["target"]],
                "out_of_scope": [],
            },
            "exclusions": answers.get("exclusions") or [],
            "dns_scan_authorization": "dns" in auth_keys,
            "network_scan_authorization": "network" in auth_keys,
            "browser_scan_authorization": "browser" in auth_keys,
            "api_scan_authorization": "api" in auth_keys,
            "infrastructure_scan_authorization": "infrastructure" in auth_keys,
            "cloud_scan_authorization": "infrastructure" in auth_keys,
        }
    }
    path.write_text(
        yaml.safe_dump(document, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _valid_target(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def collect_wizard_answers(
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = None,
) -> Optional[Dict[str, Any]]:
    """Collect wizard answers. ``secret_fn`` defaults to ``getpass.getpass``."""
    if secret_fn is None:
        import getpass
        secret_fn = getpass.getpass

    target = _ask("Target URL", input_fn).rstrip("/")
    if not _valid_target(target):
        raise ValueError("Target must be an http:// or https:// URL")

    if not _ask_yes_no("Do you have explicit written authorization to test this target?", input_fn):
        print("Stopped. The scanner requires explicit authorization.")
        return None

    selected = _ask_multi(
        "What do you want to do?", WIZARD_MODULE_CHOICES, input_fn, "1"
    )
    if not selected:
        raise ValueError("Select at least one module")
    use_all = "all" in selected
    modules = (
        ["web", "dns", "network", "browser", "api", "infrastructure"]
        if use_all else list(selected)
    )

    active_selected = [module for module in modules if module in ACTIVE_MODULES]
    authorized_modules: List[str] = []
    if active_selected:
        auth_choices = tuple(
            (module, AUTHORIZATION_LABELS[module]) for module in active_selected
        )
        authorized_modules = _ask_multi(
            "Which active areas are you explicitly authorized for?",
            auth_choices,
            input_fn,
            ",".join(str(index) for index in range(1, len(auth_choices) + 1)),
        )
        unauthorized = set(authorized_modules) - set(active_selected)
        if unauthorized:
            raise ValueError(f"Not selected for this scan: {', '.join(sorted(unauthorized))}")

    prefix = _ask("Report prefix", input_fn, "report").strip() or "report"
    if (
        prefix.startswith(".")
        or "/" in prefix
        or "\\" in prefix
        or prefix.lower().endswith((".html", ".json", ".csv"))
    ):
        print("Invalid report prefix; using 'report'.")
        prefix = "report"

    engagement = ""
    engagement_source = "none"
    engagement_name = ""
    environment = ""
    testing_window = ""
    in_scope: List[str] = []
    exclusions: List[str] = []

    if authorized_modules:
        print("\nEngagement file setup")
        print("  1) Create a new local engagement file (recommended)")
        print("  2) Use an existing engagement file")
        mode = _ask("Choose 1-2", input_fn, "1")
        host = urlparse(target).hostname or target
        if mode == "1":
            path = Path(f"{prefix}-engagement.yaml")
            if path.exists() and not _ask_yes_no(
                f"{path} already exists. Overwrite it?", input_fn, False
            ):
                raise ValueError(f"Engagement file already exists: {path}")
            engagement_name = _ask("Engagement name", input_fn, host)
            environment = _ask("Environment label", input_fn, "")
            default_window = (
                f"{date.today().isoformat()}.."
                f"{(date.today() + timedelta(days=30)).isoformat()}"
            )
            testing_window = _valid_window(
                _ask("Testing window (YYYY-MM-DD..YYYY-MM-DD)", input_fn, default_window)
            )
            in_scope = _csv_values(
                _ask("In-scope hosts or URL patterns (comma separated)", input_fn, host)
            ) or [host]
            exclusions = _csv_values(
                _ask("Out-of-scope patterns (comma separated)", input_fn, "")
            )
            _write_engagement_file(path, {
                "target": target,
                "authorized_modules": authorized_modules,
                "engagement_name": engagement_name,
                "environment": environment,
                "testing_window": testing_window,
                "in_scope": in_scope,
                "exclusions": exclusions,
            })
            engagement = str(path)
            engagement_source = "created"
            print(f"Created engagement file: {engagement}")
            print("No credentials were written to this file.")
        elif mode == "2":
            raw_engagement = _ask(
                "Engagement YAML path (file path only)", input_fn
            ).strip()
            if raw_engagement.startswith("--engagement"):
                print("Tip: enter only the file path; the wizard adds --engagement for you.")
                raw_engagement = raw_engagement[len("--engagement"):].strip()
            engagement = raw_engagement.strip("\"'")
            if not engagement:
                raise ValueError("Engagement path cannot be empty")
            if not Path(engagement).is_file():
                raise ValueError(f"Engagement file not found: {engagement}")
            try:
                from scanner.engagement import Engagement
                Engagement.load(engagement)
            except Exception as exc:
                raise ValueError(f"Could not read engagement file {engagement}: {exc}") from exc
            engagement_source = "existing"
            print(f"Using existing engagement file as-is: {engagement}")
        else:
            raise ValueError("Active modules require an engagement file")

    skipped_active = [module for module in active_selected if module not in authorized_modules]
    if skipped_active:
        print(
            "Not authorized for this run (stages will be SKIPPED): "
            + ", ".join(AUTHORIZATION_LABELS[module] for module in skipped_active)
        )

    credential_mode = ""
    credential_value = ""

    print("\nDo you have credentials or a session cookie?")
    print("  1) No, scan anonymously")
    print("  2) Session cookie")
    print("  3) Bearer token / API key header")
    print("  4) Basic username:password")
    print("  5) Use roles from the engagement YAML")
    cred_choice = _ask("Choose 1-5", input_fn, "1")
    if cred_choice == "2":
        credential_mode = "cookie"
        credential_value = secret_fn("Session cookie (input hidden): ")
    elif cred_choice == "3":
        credential_mode = "bearer"
        token = secret_fn("Bearer token (input hidden): ").strip()
        credential_value = f"Bearer {token}"
    elif cred_choice == "4":
        credential_mode = "basic"
        credential_value = secret_fn("Basic credentials as username:password (input hidden): ").strip()
    elif cred_choice == "5":
        if not engagement:
            raise ValueError("Engagement roles require an engagement YAML path")
    elif cred_choice != "1":
        raise ValueError("Invalid credential choice")

    if credential_mode and not credential_value:
        raise ValueError("Credential value cannot be empty")

    dry_run = _ask_yes_no("Run a dry run first?", input_fn, True)
    goal = "everything-safe" if use_all else (
        modules[0] if len(modules) == 1 and modules[0] in GOAL_PROFILES else "custom"
    )
    return {
        "target": target,
        "authorized": True,
        "goal": goal,
        "modules": modules,
        "use_all": use_all,
        "active_modules": active_selected,
        "authorized_modules": authorized_modules,
        "engagement": engagement,
        "engagement_source": engagement_source,
        "engagement_name": engagement_name,
        "environment": environment,
        "testing_window": testing_window,
        "in_scope": in_scope,
        "exclusions": exclusions,
        "credential_mode": credential_mode,
        "credential_value": credential_value,
        "dry_run": dry_run,
        "prefix": prefix,
    }


def build_wizard_command(answers: Dict[str, Any]) -> Tuple[List[str], Dict[str, str]]:
    """Return ``(argv, env)`` from wizard answers. No secret is placed in argv."""
    target = answers["target"]
    host = urlparse(target).hostname or target
    modules = list(answers.get("modules") or ["web"])
    all_modules = {"web", *ACTIVE_MODULES}
    argv: List[str] = ["-t", target]

    if answers.get("use_all") or set(modules) >= all_modules or len(modules) > 1:
        argv.append("-A")
    elif modules == ["web"]:
        argv.extend(["-p", "full"])
    else:
        module = modules[0]
        argv.extend(["-p", MODULE_PROFILES.get(module, "full")])

    if "dns" in modules:
        argv.extend(["--dns-domain", host])
    if "network" in modules:
        argv.extend(["--network-target", host])
    if "browser" in modules:
        argv.append("--browser")
    if "api" in modules:
        argv.append("--api")
    if "infrastructure" in modules:
        argv.extend(["--infrastructure", "--infra-target", host])

    engagement = answers.get("engagement")
    if engagement:
        argv.extend(["--engagement", engagement])

    env: Dict[str, str] = {}
    credential_mode = answers.get("credential_mode")
    if credential_mode:
        env_name = CREDENTIAL_ENV_NAMES[credential_mode]
        env[env_name] = answers["credential_value"]
        flag = {
            "cookie": "--cookie-env",
            "bearer": "--auth-header-env",
            "basic": "--basic-auth-env",
        }[credential_mode]
        argv.extend([flag, env_name])

    prefix = answers.get("prefix") or "report"
    argv.extend([
        "-o", f"{prefix}.html",
        "--json", f"{prefix}.json",
        "--csv", f"{prefix}.csv",
    ])
    if answers.get("dry_run"):
        argv.append("--dry-run")
    return argv, env


def _masked_command(argv: Sequence[str], env: Dict[str, str]) -> str:
    """Return a directly copyable command.

    The environment-variable name is not a secret and stays visible. The secret
    belongs in a separate ``export`` line, so no placeholder is placed before
    ``python scan.py`` where a copied command would try to execute it.
    """
    return "python scan.py " + " ".join(argv)


def _secret_setup_lines(answers: Dict[str, Any]) -> List[str]:
    mode = answers.get("credential_mode")
    env_name = CREDENTIAL_ENV_NAMES.get(mode or "")
    if not env_name:
        return []
    labels = {
        "cookie": "Session cookie",
        "bearer": "Authorization header (Bearer ...)",
        "basic": "Basic credentials (username:password)",
    }
    hidden_read = (
        f"printf '{labels[mode]}: '; stty -echo; read -r {env_name}; "
        f"stty echo; printf '\\n'; export {env_name}"
    )
    return [
        "Set the secret in your shell first (typed input is hidden and not stored in history):",
        f"  {hidden_read}",
        "Then run:",
    ]


def run_wizard(
    runner: Callable[[List[str]], None],
    *,
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = None,
    confirm_fn: Callable[[str], bool] = None,
) -> bool:
    """Collect answers, print a masked command and optionally run the scan."""
    if confirm_fn is None:
        def confirm_fn(question: str) -> bool:
            return _ask_yes_no(question, input_fn, False)

    try:
        answers = collect_wizard_answers(input_fn=input_fn, secret_fn=secret_fn)
    except ValueError as exc:
        print(f"Wizard input error: {exc}")
        return False
    except EOFError:
        print("Wizard input ended before completion. No scan was started.")
        return False
    if not answers:
        return False

    argv, env = build_wizard_command(answers)
    print("\nSelected work: " + ", ".join(AUTHORIZATION_LABELS.get(module, "Website security checks")
                                          for module in answers.get("modules", ["web"])))
    if answers.get("authorized_modules"):
        print("Authorized active areas: " + ", ".join(
            AUTHORIZATION_LABELS[module] for module in answers["authorized_modules"]
        ))
    if answers.get("engagement"):
        print(f"Engagement file: {answers['engagement']}")
    print("\nRecommended command")
    print("===================")
    for line in _secret_setup_lines(answers):
        print(line)
    print(_masked_command(argv, env))
    print("\nCredentials are held only in this process and were not written to disk.")
    print("Intrusive, execution, AXFR, browser-auth and state-changing options are not enabled.")

    try:
        confirmed = confirm_fn("Run this scan now?")
    except EOFError:
        print("\nWizard input ended before confirmation. No scan was started.")
        return False
    if not confirmed:
        print("Scan not started. Copy the command above or rerun with --wizard.")
        return False

    previous_env = {name: os.environ.get(name) for name in env}
    os.environ.update(env)
    print("\nStarting scan...\n")
    try:
        runner(argv)
    finally:
        for name, old_value in previous_env.items():
            if old_value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old_value
    return True
