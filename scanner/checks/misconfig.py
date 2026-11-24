"""Misconfiguration, exposure and source-assisted checks."""

import asyncio
import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlparse

from scanner.checks import register
from scanner.context import ScanContext

STACK_PATTERNS = [
    r"Traceback \(most recent call last\)", r"\bat [A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*\(",
    r"java\.lang\.\w+Exception", r"at [\w.]+\([\w.]+\.java:\d+\)",
    r"#\d+\s+0x[0-9a-f]+", r"PHP (?:Fatal error|Warning|Stack trace)",
    r"Microsoft OLE DB Provider", r"Exception in thread",
]
DEBUG_MARKERS = [
    ("?debug=true", r"debug|trace|stack|sql|query"),
    ("/actuator/env", r"spring|env|property"),
    ("/debug", r"debug|trace|stack"),
    ("/server-status", r"apache|server status"),
    ("/phpinfo.php", r"phpinfo|/php info/"),
]
DIR_PATHS = ["/backup/", "/uploads/", "/static/", "/assets/", "/logs/", "/tmp/", "/files/"]
INDEX_OF = re.compile(r"Index of\s+/|<title>\s*Index of", re.I)
ADMIN_PATHS = ["/admin", "/administrator", "/wp-admin", "/manage", "/console", "/phpmyadmin"]


async def _get(ctx, url, *, params=None, follow_redirects=True):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client(follow_redirects=follow_redirects) as client:
        try:
            return await client.get(url, params=params, timeout=8.0)
        except Exception:
            return None


@register("misconfig_predictable", 71, "Predictable token analysis")
async def predictable(ctx: ScanContext):
    findings = []
    values = []
    base = await _get(ctx, ctx.target)
    if base:
        values.extend(cookie.split("=", 1)[1].split(";", 1)[0]
                      for cookie in base.headers.get_list("set-cookie") if "=" in cookie)
    for url in ctx.urls[:15]:
        values.extend(value for _, value in parse_qsl(urlparse(url).query)
                      if value.isdigit() and len(value) <= 8)
    numeric = [int(v) for v in values if v.isdigit()]
    if len(numeric) >= 3:
        diffs = [b - a for a, b in zip(sorted(numeric), sorted(numeric)[1:])]
        if diffs and len(set(diffs)) <= 2:
            findings.append({
                "type": "predictable_value", "name": "Sequential identifiers observed",
                "severity": "low", "description": "Numeric identifiers follow a predictable sequence",
                "url": ctx.target, "evidence": str(sorted(numeric)[:10]),
                "recommendation": "Use cryptographically random identifiers (UUIDv4)",
            })
    short = [v for v in values if v and len(v) < 12 and math.log2(max(2, len(set(v)))) < 8]
    if short:
        ctx.add_info(71, "Low-entropy values observed", f"{len(short)} short values inspected",
                     evidence=", ".join(short[:5]))
    return findings


@register("misconfig_debug", 77, "Debug mode and management endpoints")
async def debug_mode(ctx: ScanContext):
    findings = []
    for suffix, marker in DEBUG_MARKERS:
        url = urljoin(ctx.target + "/", suffix.lstrip("/"))
        resp = await _get(ctx, url)
        if not resp or resp.status_code >= 400:
            continue
        if re.search(marker, resp.text[:10000], re.I) or "text/plain" in resp.headers.get("content-type", ""):
            findings.append({
                "type": "debug_mode", "name": "Debug or management endpoint exposed",
                "severity": "medium", "description": f"{suffix} returns diagnostic information",
                "url": url, "evidence": resp.text[:200],
                "recommendation": "Disable debug endpoints in production",
            })
    return findings


async def _error_probe(ctx, checklist_id, name):
    findings = []
    targets = []
    for endpoint in ctx.endpoints[:8]:
        if endpoint.get("parameters"):
            targets.append((endpoint["url"], endpoint["parameters"][0]["name"]))
    if not targets:
        targets.append((ctx.target, "id"))
    for url, param in targets[:8]:
        for payload in ("'", "\"", "../../../../etc/passwd", "${7*7}", "{{7*7}}", "@@VERSION"):
            resp = await _get(ctx, url, params={param: payload})
            if not resp:
                continue
            for pattern in STACK_PATTERNS:
                match = re.search(pattern, resp.text[:20000], re.I)
                if match:
                    findings.append({
                        "type": "stack_trace", "name": name,
                        "severity": "medium",
                        "description": f"Stack trace or database error triggered by '{payload}'",
                        "url": url, "parameter": param, "payload": payload,
                        "evidence": resp.text[max(0, match.start() - 60):match.start() + 160],
                        "recommendation": "Return generic error pages and log details server-side",
                    })
                    break
            if findings and findings[-1].get("parameter") == param:
                break
    return findings


@register("misconfig_stack_trace", 78, "Stack trace exposure")
async def stack_trace(ctx: ScanContext):
    return await _error_probe(ctx, 78, "Stack trace exposure")


@register("misconfig_stack_leak", 85, "Stack trace leakage")
async def stack_leak(ctx: ScanContext):
    # Deliberately bounded duplicate: different target set (non-parameter URLs).
    findings = []
    for url in ctx.urls[:8]:
        resp = await _get(ctx, url + ("&" if "?" in url else "?") + "vapt= '")
        if not resp:
            continue
        for pattern in STACK_PATTERNS[:4]:
            match = re.search(pattern, resp.text[:15000], re.I)
            if match:
                findings.append({
                    "type": "stack_trace", "name": "Stack trace leakage",
                    "severity": "medium", "description": "Detailed error returned on malformed request",
                    "url": url, "evidence": resp.text[max(0, match.start() - 40):match.start() + 160],
                    "recommendation": "Suppress stack traces in production responses",
                })
                break
    return findings


@register("misconfig_error_messages", 84, "Improper error messages")
async def error_messages(ctx: ScanContext):
    findings = []
    for url in ctx.urls[:6]:
        resp = await _get(ctx, url + ("&" if "?" in url else "?") + "id=not-a-number")
        if not resp or resp.status_code < 400:
            continue
        body = resp.text[:1500].lower()
        if re.search(r"(sql|select|insert|update|exception|stack|file|path|/var/|c:\\)", body):
            findings.append({
                "type": "verbose_error", "name": "Verbose error message",
                "severity": "low", "description": "Error response exposes implementation details",
                "url": url, "evidence": resp.text[:200],
                "recommendation": "Use generic error messages for clients",
            })
    return findings


@register("misconfig_directory_listing", 75, "Directory listing")
async def directory_listing(ctx: ScanContext):
    findings = []
    for path in DIR_PATHS:
        url = urljoin(ctx.target + "/", path.lstrip("/"))
        resp = await _get(ctx, url)
        if resp and resp.status_code == 200 and INDEX_OF.search(resp.text[:4000]):
            findings.append({
                "type": "directory_listing", "name": "Directory listing enabled",
                "severity": "medium", "description": f"Directory index exposed at {path}",
                "url": url, "evidence": resp.text[:200],
                "recommendation": "Disable directory indexes on the web server",
            })
    return findings


@register("misconfig_admin", 80, "Open admin interfaces")
async def admin_interfaces(ctx: ScanContext):
    findings = []
    paths = ctx.engagement.paths("admin_paths", ADMIN_PATHS) if ctx.engagement else ADMIN_PATHS
    for path in paths[:12]:
        url = urljoin(ctx.target + "/", path.lstrip("/"))
        resp = await _get(ctx, url, follow_redirects=False)
        if not resp or resp.status_code not in (200, 301, 302):
            continue
        if resp.status_code == 200 or "login" in resp.headers.get("location", "").lower():
            findings.append({
                "type": "admin_interface", "name": "Administrative interface reachable",
                "severity": "medium", "description": f"Admin path {path} is reachable",
                "url": url, "evidence": f"HTTP {resp.status_code}",
                "recommendation": "Restrict admin interfaces by network or strong authentication",
            })
    return findings


@register("misconfig_deserialization", 81, "Insecure deserialization")
async def deserialization(ctx: ScanContext):
    # Nuclei's vulnerability templates cover common Java/.NET/Node gadgets.
    ctx.notes[81] = "Delegated to Nuclei vulnerability templates; manual gadget review still advised"
    return []


def _scan_source(ctx, patterns, label):
    findings = []
    root = ctx.source_dir()
    if not root:
        return findings
    for path in list(root.rglob("*.js"))[:50] + list(root.rglob("*.py"))[:50] + list(root.rglob("*.json"))[:20]:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:200000]
        except OSError:
            continue
        for name, pattern in patterns:
            match = re.search(pattern, text, re.I)
            if match:
                findings.append({
                    "type": label, "name": name,
                    "severity": "medium" if label == "source_secret" else "low",
                    "description": f"Pattern found in {path.relative_to(root)}",
                    "evidence": match.group(0)[:120],
                    "recommendation": "Remove hardcoded material and rotate exposed credentials",
                })
                break
    return findings


@register("misconfig_hashing", 70, "Insecure hashing algorithms", needs=("source_dir",))
async def hashing(ctx: ScanContext):
    patterns = [("Weak hash function", r"\b(md5|sha1)\s*\(")]
    return await asyncio.to_thread(_scan_source, ctx, patterns, "weak_hash")


@register("misconfig_secrets", 72, "Hardcoded secrets", needs=("source_dir",))
async def secrets(ctx: ScanContext):
    patterns = [("Hardcoded credential", r"(?i)(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")]
    findings = await asyncio.to_thread(_scan_source, ctx, patterns, "source_secret")
    if ctx.tools.available("gitleaks"):
        result = await asyncio.to_thread(ctx.tools.run, "gitleaks",
                                         ["detect", "--source", str(ctx.source_dir()), "--no-banner", "--redact"],
                                         timeout=120)
        if result.output:
            ctx.recon["gitleaks"] = result.output[:10000]
            ctx.add_info(72, "gitleaks output available", result.output[:300], tool="gitleaks")
    return findings


@register("misconfig_keys", 73, "Insecure key management", needs=("source_dir",))
async def key_management(ctx: ScanContext):
    root = ctx.source_dir()
    findings = []
    if not root:
        return findings
    for path in list(root.rglob("*.pem"))[:20] + list(root.rglob("*.key"))[:20]:
        findings.append({
            "type": "exposed_key", "name": "Private key material in source tree",
            "severity": "high", "description": f"Key file found: {path.relative_to(root)}",
            "evidence": str(path.relative_to(root)),
            "recommendation": "Remove key material and rotate the affected key",
        })
    if not findings:
        ctx.notes[73] = "No private key files found in source tree"
    return findings


@register("misconfig_dependencies", 82, "Dependency vulnerabilities", needs=("source_dir",))
async def dependencies(ctx: ScanContext):
    findings = []
    root = ctx.source_dir()
    if not root:
        return findings
    if (root / "requirements.txt").exists() or (root / "pyproject.toml").exists():
        if ctx.tools.available("pip-audit"):
            result = await asyncio.to_thread(ctx.tools.run, "pip-audit", ["--directory", str(root)], timeout=120)
            if result.output:
                ctx.recon["pip_audit"] = result.output[:10000]
                for line in result.output.splitlines():
                    if re.search(r"\b(CVE-|GHSA-)", line):
                        findings.append({
                            "type": "vulnerable_dependency", "name": "Vulnerable Python dependency",
                            "severity": "high", "description": line[:300], "evidence": line[:200],
                            "recommendation": "Upgrade the affected dependency",
                            "tool": "pip-audit",
                        })
        else:
            ctx.notes[82] = "pip-audit not installed"
    if (root / "package.json").exists():
        if ctx.tools.available("npm-audit"):
            result = await asyncio.to_thread(ctx.tools.run, "npm", ["audit", "--json", "--prefix", str(root)], timeout=120)
            ctx.recon["npm_audit"] = result.output[:10000]
        else:
            ctx.notes[82] = "npm audit unavailable"
    if ctx.tools.available("trivy"):
        result = await asyncio.to_thread(ctx.tools.run, "trivy", ["fs", "--quiet", str(root)], timeout=120)
        ctx.recon["trivy"] = result.output[:10000]
        if re.search(r"HIGH|CRITICAL", result.output):
            findings.append({
                "type": "vulnerable_dependency", "name": "Trivy reported high/critical issues",
                "severity": "high", "description": result.output[:400], "tool": "trivy",
                "recommendation": "Update dependencies flagged by Trivy",
            })
    return findings


@register("misconfig_logs", 83, "Sensitive data in logs", needs=("source_dir",))
async def logs(ctx: ScanContext):
    root = ctx.source_dir()
    findings = []
    if not root:
        return findings
    for path in list(root.rglob("*.log"))[:30]:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:100000]
        except OSError:
            continue
        if re.search(r"(?i)(password|token|authorization|cookie|credit card|ssn)", text):
            findings.append({
                "type": "sensitive_log", "name": "Sensitive data written to log file",
                "severity": "high", "description": f"Sensitive values found in {path.relative_to(root)}",
                "evidence": str(path.relative_to(root)),
                "recommendation": "Redact credentials and tokens before logging",
            })
    if not findings:
        ctx.notes[83] = "No log files with sensitive patterns found in source tree"
    return findings
