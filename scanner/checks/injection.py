"""Injection checks (checklist 32-41). External tools are used when available."""

import asyncio
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from scanner.checks import register
from scanner.context import ScanContext

SQL_ERRORS = re.compile(r"(sql syntax|mysql_fetch|quoted string|unclosed quotation|ora-0\d{4}|pg_query)", re.I)
XPATH_ERRORS = re.compile(r"(xpath|xml parser|domdocument|XPathException)", re.I)
LDAP_ERRORS = re.compile(r"(ldap|invalid filter|search filter)", re.I)
SSTI_MARKERS = ("49", "vapt1337")
# Only the explicitly dangerous check may pass this argument. Ordinary SSTI
# detection uses a harmless template-expression probe instead.
SSTI_EXECUTION_ARGS = ("--os-shell",)


async def _send(ctx, url, *, params=None, headers=None, method="GET", data=None):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client() as client:
        try:
            return await client.request(method, url, params=params, headers=headers,
                                        data=data, timeout=9.0)
        except Exception:
            return None


def _targets(ctx):
    targets = []
    for endpoint in ctx.endpoints[:8]:
        params = [p["name"] for p in endpoint.get("parameters", [])]
        if params:
            targets.append((endpoint["url"], params[0], endpoint.get("method", "GET")))
    return targets


@register("injection_sqli", 32, "SQL injection", safety="I", needs=("intrusive",))
async def sqli(ctx: ScanContext):
    findings = []
    if ctx.tools.available("sqlmap"):
        result = await asyncio.to_thread(
            ctx.tools.run, "sqlmap",
            ["-u", ctx.target, "--batch", "--level", "1", "--risk", "1",
             "--technique", "BEUST", "--output-dir", "/tmp/vapt-sqlmap", "--flush-session"],
            timeout=120,
        )
        if result.output:
            ctx.recon["sqlmap"] = result.output[:12000]
            for line in result.output.splitlines():
                if re.search(r"parameter.*vulnerable|is vulnerable", line, re.I):
                    findings.append({
                        "type": "sqli", "name": "SQL injection confirmed by sqlmap",
                        "severity": "critical", "description": line[:300], "url": ctx.target,
                        "tool": "sqlmap", "recommendation": "Use parameterized queries",
                    })
        if findings:
            return findings
        ctx.notes[32] = "sqlmap found no injection; Python form probes also run in full profile"
    else:
        ctx.notes[32] = f"sqlmap not installed ({ctx.tools.missing_hint('sqlmap')}); form-input probes used"
    return findings


@register("injection_blind_sqli", 33, "Blind SQL injection", safety="I", needs=("intrusive",))
async def blind_sqli(ctx: ScanContext):
    findings = []
    for url, param, method in _targets(ctx)[:4]:
        baseline = await _send(ctx, url, params={param: "1"}, method=method)
        if not baseline:
            continue
        for payload in ("1' AND SLEEP(3)--", "1'; WAITFOR DELAY '0:0:3'--", "1' OR 1=1--"):
            import time
            start = time.monotonic()
            resp = await _send(ctx, url, params={param: payload}, method=method)
            elapsed = time.monotonic() - start
            if resp and elapsed >= 2.5:
                findings.append({
                    "type": "blind_sqli", "name": "Time-based blind SQL injection",
                    "severity": "high", "description": f"Payload '{payload}' delayed the response",
                    "url": url, "parameter": param, "payload": payload,
                    "evidence": f"{elapsed:.2f}s", "recommendation": "Use parameterized queries",
                })
                break
    return findings


@register("injection_xss", 34, "Cross-site scripting")
async def xss(ctx: ScanContext):
    findings = []
    if ctx.tools.available("dalfox"):
        result = await asyncio.to_thread(
            ctx.tools.run, "dalfox", ["url", ctx.target, "--silence", "--format", "json"], timeout=120
        )
        if result.output:
            ctx.recon["dalfox"] = result.output[:12000]
            for line in result.output.splitlines():
                if line.strip().startswith("{"):
                    findings.append({
                        "type": "xss", "name": "XSS reported by dalfox",
                        "severity": "high", "description": line[:300], "url": ctx.target,
                        "tool": "dalfox", "recommendation": "Contextually escape output and add a strict CSP",
                    })
    if not findings:
        ctx.notes[34] = "Form-input XSS probes run in the 'Form inputs' check; stored/DOM XSS needs manual validation"
    return findings


@register("injection_cmdi", 35, "Command injection", safety="I", needs=("intrusive",))
@register("injection_osi", 36, "OS injection", safety="I", needs=("intrusive",))
async def command_injection(ctx: ScanContext):
    findings = []
    if ctx.tools.available("commix"):
        result = await asyncio.to_thread(
            ctx.tools.run, "commix", ["--url", ctx.target, "--batch"], timeout=120
        )
        if result.output:
            ctx.recon["commix"] = result.output[:10000]
            if re.search(r"vulnerab|inject", result.output, re.I):
                findings.append({
                    "type": "command_injection", "name": "Command injection reported by commix",
                    "severity": "critical", "description": result.output[:400], "url": ctx.target,
                    "tool": "commix", "recommendation": "Avoid shell invocation with user input",
                })
    if not findings:
        ctx.notes[35] = "commix unavailable; Nuclei injection templates also cover this category"
        ctx.notes[36] = "commix unavailable; Nuclei injection templates also cover this category"
    return findings


@register("injection_xpath", 37, "XPath injection")
async def xpath(ctx: ScanContext):
    findings = []
    for url, param, method in _targets(ctx)[:4]:
        for payload in ("' or '1'='1", "'] | //* | //*['", "' or 1=1 or '"):
            resp = await _send(ctx, url, params={param: payload}, method=method)
            if resp and XPATH_ERRORS.search(resp.text[:20000]):
                findings.append({
                    "type": "xpath_injection", "name": "Possible XPath injection",
                    "severity": "high", "description": f"XPath error triggered by '{payload}'",
                    "url": url, "parameter": param, "payload": payload,
                    "evidence": resp.text[:200], "recommendation": "Use parameterized XPath queries",
                })
                break
    return findings


@register("injection_ldap", 38, "LDAP injection")
async def ldap(ctx: ScanContext):
    findings = []
    for url, param, method in _targets(ctx)[:4]:
        for payload in ("*", ")(&", "*)(uid=*))(|(uid=*"):
            resp = await _send(ctx, url, params={param: payload}, method=method)
            if resp and LDAP_ERRORS.search(resp.text[:20000]):
                findings.append({
                    "type": "ldap_injection", "name": "Possible LDAP injection",
                    "severity": "high", "description": f"LDAP error triggered by '{payload}'",
                    "url": url, "parameter": param, "payload": payload,
                    "evidence": resp.text[:200], "recommendation": "Escape LDAP filter metacharacters",
                })
                break
    return findings


@register("injection_ssti", 39, "Server-side template injection (safe detection)")
async def ssti(ctx: ScanContext):
    """Non-executing SSTI detection; never requests an OS shell."""
    findings = []
    if not ctx.allowed(ctx.target):
        ctx.notes[39] = "target outside authorized scope; SSTI probes skipped"
        return findings
    if ctx.tools.available("tplmap"):
        # Plain tplmap invocation detects template evaluation without opening a
        # shell. Execution-capable arguments are isolated in the gated check.
        result = await asyncio.to_thread(
            ctx.tools.run, "tplmap", ["-u", ctx.target], timeout=120
        )
        ctx.recon["tplmap"] = result.output[:10000]
        if re.search(r"vulnerab|inject", result.output, re.I):
            findings.append({
                "type": "ssti", "name": "SSTI reported by tplmap",
                "severity": "critical", "description": result.output[:300], "url": ctx.target,
                "tool": "tplmap", "recommendation": "Never render user input as a template",
            })
    for url, param, method in _targets(ctx)[:4]:
        if not ctx.allowed(url):
            continue
        resp = await _send(ctx, url, params={param: "{{7*7}}${7*7}<%= 7*7 %>"}, method=method)
        if resp and any(marker in resp.text for marker in SSTI_MARKERS):
            findings.append({
                "type": "ssti", "name": "Template expression evaluated in input",
                "severity": "critical", "description": f"Template payload reflected as evaluated value in '{param}'",
                "url": url, "parameter": param, "payload": "{{7*7}}",
                "evidence": resp.text[:200], "recommendation": "Never render user input as a template",
            })
    return findings


@register(
    "injection_ssti_execution", 39, "SSTI OS-shell proof (dangerous)",
    safety="D", needs=("intrusive", "allow_execution", "tool:tplmap"),
)
async def ssti_execution(ctx: ScanContext):
    """Explicitly gated execution proof. Never reachable from default profiles."""
    findings = []
    if not ctx.allowed(ctx.target):
        ctx.notes[39] = "target outside authorized scope; SSTI execution skipped"
        return findings
    result = await asyncio.to_thread(
        ctx.tools.run, "tplmap", ["-u", ctx.target, *SSTI_EXECUTION_ARGS], timeout=120
    )
    ctx.recon["tplmap_execution"] = result.output[:10000]
    if re.search(r"shell|vulnerab|inject", result.output, re.I):
        findings.append({
            "type": "ssti_execution", "name": "SSTI OS command execution verified",
            "severity": "critical", "description": result.output[:300], "url": ctx.target,
            "tool": "tplmap", "recommendation": "Never render user input as a template",
        })
    return findings


@register("injection_header", 40, "HTTP header injection")
async def header_injection(ctx: ScanContext):
    findings = []
    url = ctx.target
    for header in ("X-Forwarded-For", "Referer", "User-Agent"):
        resp = await _send(ctx, url, headers={header: "vapt-test\r\nX-Injected: yes"})
        if resp and "x-injected" in {key.lower() for key in resp.headers}:
            findings.append({
                "type": "header_injection", "name": "HTTP header injection",
                "severity": "high", "description": f"Header {header} injected a response header",
                "url": url, "evidence": "X-Injected reflected", "recommendation": "Strip CR/LF from headers",
            })
    return findings


@register("injection_crlf", 41, "CRLF injection")
async def crlf(ctx: ScanContext):
    findings = []
    for url, param, method in _targets(ctx)[:4]:
        resp = await _send(ctx, url, params={param: "%0d%0aX-Vapt-CRLF:%20yes"}, method=method)
        if resp and "x-vapt-crlf" in {key.lower() for key in resp.headers}:
            findings.append({
                "type": "crlf_injection", "name": "CRLF injection",
                "severity": "high", "description": f"Parameter '{param}' injected a response header",
                "url": url, "parameter": param, "recommendation": "Reject CR/LF in all input",
            })
    return findings
