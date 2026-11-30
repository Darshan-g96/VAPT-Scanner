#!/usr/bin/env bash
# One-command, idempotent setup for VAPT Scanner external dependencies.
#
# Usage:
#   bash scripts/setup_dependencies.sh              # check and install missing tools
#   bash scripts/setup_dependencies.sh --check      # only report current state
#   bash scripts/setup_dependencies.sh https://target  # custom inventory preview target
#
# Existing tools are never reinstalled. Python packages are installed into the
# project .venv-vapt so Kali's externally-managed system Python is not modified.
# Low disk space aborts early with a cleanup hint. Optional tool failures are
# warnings; the scanner continues with those modules marked SKIPPED.

set -u
set -o pipefail

CHECK_ONLY=0
if [[ "${1:-}" == "--check" ]]; then
  CHECK_ONLY=1
  shift
fi
TARGET="${1:-https://example.com}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(id -u)" -eq 0 ]]; then
  SUDO=""
else
  SUDO="sudo"
fi

ok()   { printf 'OK       %s\n' "$*"; }
warn() { printf 'WARN     %s\n' "$*"; }
miss() { printf 'MISSING  %s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  local bin="$1" pkg="$2"
  if have "$bin"; then
    ok "$bin"
    return 0
  fi
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    miss "$bin ($pkg)"
    return 0
  fi
  printf 'INSTALL  %s\n' "$pkg"
  if ! $SUDO apt-get install -y "$pkg"; then
    warn "could not install $pkg; scanner will mark it SKIPPED"
  fi
}

pip_install() {
  local module="$1" package="$2"
  if "$PY" -c "import ${module}" >/dev/null 2>&1; then
    ok "python:${module} ($PY)"
    return 0
  fi
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    miss "python:${module} ($package)"
    return 0
  fi
  printf 'INSTALL  %s into %s\n' "$package" "$PY"
  if ! "$PY" -m pip install "$package"; then
    warn "could not install $package; scanner will mark it SKIPPED"
  fi
}

go_install() {
  local bin="$1" module="$2"
  export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin"
  if have "$bin"; then
    ok "$bin"
    return 0
  fi
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    miss "$bin ($module)"
    return 0
  fi
  printf 'INSTALL  %s\n' "$module"
  if ! go install "$module"; then
    warn "could not install $bin; scanner will mark it SKIPPED"
  fi
}

printf 'VAPT Scanner dependency setup\n'
printf 'Mode: %s\n\n' "$([[ "$CHECK_ONLY" -eq 1 ]] && echo 'check only' || echo 'install missing')"

PY="python3"

if [[ "$CHECK_ONLY" -eq 0 ]]; then
  AVAILABLE_BYTES="$(df -PB1 / | awk 'NR==2 {print $4}')"
  if [[ -n "$AVAILABLE_BYTES" ]] && (( AVAILABLE_BYTES < 524288000 )); then
    warn "only $((AVAILABLE_BYTES / 1048576)) MB free on /."
    warn "run 'sudo apt-get clean' first; review 'sudo apt-get autoremove' before accepting."
    exit 2
  fi
  printf 'Preparing project virtual environment (.venv-vapt)...\n'
  if [[ ! -x .venv-vapt/bin/python ]]; then
    python3 -m venv --system-site-packages .venv-vapt || warn 'could not create .venv-vapt'
  fi
  if [[ -x .venv-vapt/bin/python ]]; then
    PY=".venv-vapt/bin/python"
    export PATH="$ROOT_DIR/.venv-vapt/bin:$PATH"
    ok "using $PY for Python packages"
  else
    warn 'falling back to system python3; pip installs may be blocked by PEP 668'
  fi
  printf '\n'
else
  if [[ -x .venv-vapt/bin/python ]]; then
    PY=".venv-vapt/bin/python"
    export PATH="$ROOT_DIR/.venv-vapt/bin:$PATH"
  fi
fi

if [[ "$CHECK_ONLY" -eq 0 ]]; then
  printf 'Updating apt package index...\n'
  $SUDO apt-get update || warn 'apt update failed; continuing with cached package data'
  printf '\n'
fi

# Core and network tooling.
apt_install nmap nmap
apt_install dig dnsutils
apt_install amass amass
apt_install whatweb whatweb
apt_install ffuf ffuf
apt_install sqlmap sqlmap
apt_install commix commix
apt_install sslscan sslscan
apt_install chromium chromium
apt_install node nodejs

# TLS: accept either executable name used by Kali and upstream testssl.sh.
if have testssl || have testssl.sh; then
  ok 'testssl (testssl or testssl.sh)'
elif [[ "$CHECK_ONLY" -eq 1 ]]; then
  miss 'testssl (testssl.sh)'
else
  printf 'INSTALL  testssl.sh\n'
  if ! $SUDO apt-get install -y testssl.sh; then
    warn 'could not install testssl.sh via apt; scanner will mark it SKIPPED'
  fi
fi

# Python-provided tools.
pip_install dnsrecon dnsrecon
pip_install playwright 'playwright>=1.40.0'
pip_install schemathesis 'schemathesis>=3.38.0'

playwright_driver_ready() {
  "$PY" - <<'PY' >/dev/null 2>&1
import pathlib
import playwright
root = pathlib.Path(playwright.__file__).parent
raise SystemExit(0 if (root / "driver" / "package" / "cli.js").is_file() else 1)
PY
}

# Kali's system playwright package can be importable but missing its Node
# driver. Install a venv-local copy so `playwright install chromium` works.
if [[ "$CHECK_ONLY" -eq 0 ]] && ! playwright_driver_ready; then
  printf 'INSTALL  playwright into .venv-vapt (bundled Node driver)\n'
  "$PY" -m pip install --ignore-installed --upgrade 'playwright>=1.40.0' \
    || warn 'could not install venv-local Playwright'
fi

if [[ "$CHECK_ONLY" -eq 0 ]] && "$PY" -c 'import playwright' >/dev/null 2>&1; then
  printf 'INSTALL  Playwright Chromium browser\n'
  "$PY" -m playwright install chromium || warn 'Playwright browser install failed'
fi

# Go-provided tools.
if ! have subfinder || ! have katana || ! have nuclei; then
  if ! have go; then
    if [[ "$CHECK_ONLY" -eq 1 ]]; then
      miss 'go (needed for subfinder/katana/nuclei)'
    else
      printf 'INSTALL  golang-go\n'
      $SUDO apt-get install -y golang-go || warn 'could not install Go; Go-based tools skipped'
    fi
  fi
fi

if have go; then
  go_install subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  go_install katana github.com/projectdiscovery/katana/cmd/katana@latest
  go_install nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
fi

# Container/secret scanning.
apt_install trivy trivy
if have gitleaks; then
  ok gitleaks
elif [[ "$CHECK_ONLY" -eq 1 ]]; then
  miss 'gitleaks'
else
  if ! $SUDO apt-get install -y gitleaks; then
    if have go; then
      go_install gitleaks github.com/gitleaks/gitleaks/v8@latest
    else
      warn 'could not install gitleaks; scanner will mark it SKIPPED'
    fi
  fi
fi

# OWASP ZAP API scan script.
apt_install zaproxy zaproxy
if have zap-api-scan.py; then
  ok zap-api-scan.py
else
  ZAP_SCRIPT="$(find /usr/share/zaproxy /opt/zaproxy -maxdepth 2 -name 'zap-api-scan.py' -print -quit 2>/dev/null || true)"
  if [[ -n "$ZAP_SCRIPT" ]]; then
    if [[ "$CHECK_ONLY" -eq 1 ]]; then
      miss 'zap-api-scan.py on PATH'
    else
      printf 'LINK     /usr/local/bin/zap-api-scan.py -> %s\n' "$ZAP_SCRIPT"
      $SUDO ln -sf "$ZAP_SCRIPT" /usr/local/bin/zap-api-scan.py
    fi
  else
    warn 'zap-api-scan.py not found on PATH; scanner will mark ZAP SKIPPED'
  fi
fi

printf '\nTo use the venv-local Python tools in a new shell, run:\n'
printf '  source %s/.venv-vapt/bin/activate\n' "$ROOT_DIR"
printf '\nScanner dependency inventory for %s:\n' "$TARGET"
"$PY" scan.py -t "$TARGET" -A --dry-run 2>&1 \
  | sed -n '/^Dependencies:/,/^Expected outputs:/p' \
  || warn 'could not print inventory; run the dry-run command manually'
