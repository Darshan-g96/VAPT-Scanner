"""Transport-layer and browser-isolation checks (checklist 64-69)."""

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from scanner.checks import register
from scanner.context import ScanContext

EVIL = "https://vapt-example.invalid/redirect"
WEAK_CIPHERS = re.compile(r"(RC4|3DES|DES-CBC|AES(128|256)-CBC|NULL|EXPORT|MD5)", re.I)
REDIRECT_PARAMS = ("url", "redirect", "redirect_uri", "return", "returnUrl", "next", "target", "to", "dest")


async def _get(ctx, url, **kwargs):
    if not ctx.allowed(url):
        return None
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client(**kwargs) as client:
        try:
            return await client.get(url, timeout=8.0)
        except Exception:
            return None


@register("transport_clickjacking", 64, "Clickjacking protection")
async def clickjacking(ctx: ScanContext):
    findings = []
    urls = [ctx.target]
    login_ish = [u for u in ctx.urls if re.search(r"login|signin|auth", u, re.I)]
    urls.extend(login_ish[:2])
    for url in dict.fromkeys(urls):
        resp = await _get(ctx, url, follow_redirects=True)
        if not resp:
            continue
        xfo = resp.headers.get("x-frame-options", "").strip()
        csp = resp.headers.get("content-security-policy", "").strip()
        frame_ancestors = re.search(r"frame-ancestors\s+([^;]+)", csp, re.I)
        if not xfo and not frame_ancestors:
            findings.append({
                "type": "clickjacking", "name": "Missing clickjacking protection",
                "severity": "medium", "description": "No X-Frame-Options or CSP frame-ancestors",
                "url": str(resp.url),
                "recommendation": "Send 'X-Frame-Options: DENY' or 'Content-Security-Policy: frame-ancestors none'",
            })
        elif xfo.upper() in ("ALLOWALL", "ALLOW-FROM *"):
            findings.append({
                "type": "clickjacking", "name": "Weak X-Frame-Options value",
                "severity": "medium", "description": f"X-Frame-Options: {xfo}", "url": str(resp.url),
                "recommendation": "Use DENY or SAMEORIGIN",
            })
    return findings


@register("transport_cors", 65, "CORS misconfiguration")
async def cors(ctx: ScanContext):
    findings = []
    url = ctx.target
    if not ctx.allowed(url):
        return findings
    for origin in (EVIL, "null", ctx.target):
        await ctx.rate_limiter.acquire_async()
        async with ctx.http_client() as client:
            try:
                resp = await client.get(url, headers={"Origin": origin}, timeout=8.0)
            except Exception:
                continue
        allow = resp.headers.get("access-control-allow-origin", "").strip()
        credentials = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
        reflects = allow == origin or (allow == "*" and not credentials)
        if allow == "*" and credentials:
            findings.append({
                "type": "cors", "name": "CORS wildcard with credentials",
                "severity": "high", "description": "Any origin may read credentialed responses",
                "url": url, "evidence": f"Origin: {origin}; ACAO: *; ACAC: true",
                "recommendation": "Use an explicit origin allowlist with credentials",
            })
        elif reflects and origin != ctx.target and origin != "null":
            findings.append({
                "type": "cors", "name": "CORS reflects arbitrary Origin",
                "severity": "medium", "description": f"Origin {origin} is trusted",
                "url": url, "evidence": f"ACAO: {allow}",
                "recommendation": "Validate Origin against an allowlist",
            })
    return findings


@register("transport_redirect", 66, "Open redirect")
async def open_redirect(ctx: ScanContext):
    findings = []
    candidates = []
    for url in ctx.urls[:20]:
        parsed = urlparse(url)
        for key, _ in parse_qsl(parsed.query):
            if key.lower() in REDIRECT_PARAMS or re.search(r"redirect|return|next|url", key, re.I):
                candidates.append((url, key))
    if not candidates:
        ctx.notes[66] = "No redirect-like parameter found in crawled URLs"
        return findings
    for url, key in candidates[:10]:
        await ctx.rate_limiter.acquire_async()
        async with ctx.http_client(follow_redirects=False) as client:
            try:
                resp = await client.get(url, params={key: EVIL}, timeout=8.0)
            except Exception:
                continue
        location = resp.headers.get("location", "")
        if "vapt-example.invalid" in location:
            findings.append({
                "type": "open_redirect", "name": "Open redirect",
                "severity": "medium", "description": f"Parameter '{key}' redirects to an external host",
                "url": str(resp.url), "parameter": key, "evidence": location,
                "recommendation": "Allow only relative URLs or an allowlist of destinations",
            })
    return findings


def _tls_probe(ctx: ScanContext) -> dict:
    parsed = urlparse(ctx.target)
    host = parsed.hostname or ""
    port = parsed.port or 443
    result = {"host": host, "port": port, "protocol": "", "cipher": "", "cert": {}}
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=6) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                result["protocol"] = tls.version()
                result["cipher"] = tls.cipher()[0] if tls.cipher() else ""
                cert = tls.getpeercert() or {}
                result["cert"] = {
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "notBefore": cert.get("notBefore", ""),
                    "notAfter": cert.get("notAfter", ""),
                    "san": [value for _, value in cert.get("subjectAltName", ())],
                }
    except Exception as exc:
        result["error"] = str(exc)
    return result


async def _tls_info(ctx: ScanContext):
    if hasattr(ctx, "_tls_cache"):
        return ctx._tls_cache
    result = await asyncio.to_thread(_tls_probe, ctx)
    ctx._tls_cache = result
    return result


@register("transport_tls_version", 67, "TLS version and cipher strength")
async def tls_version(ctx: ScanContext):
    findings = []
    if not ctx.target.lower().startswith("https://"):
        ctx.notes[67] = "Target is HTTP; TLS checks not applicable"
        return findings
    info = await _tls_info(ctx)
    if info.get("error"):
        ctx.notes[67] = f"TLS probe failed: {info['error']}"
        return findings
    protocol = info.get("protocol", "")
    if protocol in ("SSLv3", "TLSv1", "TLSv1.1"):
        findings.append({
            "type": "weak_tls", "name": "Deprecated TLS protocol",
            "severity": "high", "description": f"Server negotiated {protocol}",
            "url": ctx.target, "evidence": protocol,
            "recommendation": "Disable SSLv3/TLS 1.0/1.1; require TLS 1.2+",
        })
    else:
        ctx.add_info(67, "TLS protocol accepted", protocol)
    if ctx.tools.available("testssl"):
        result = await asyncio.to_thread(
            ctx.tools.run, "testssl", ["--tlsv1", "--ciphers", "--quiet", ctx.target], timeout=280
        )
        if result.output:
            ctx.recon["testssl"] = result.output[:10000]
    return findings


@register("transport_weak_ciphers", 68, "Weak ciphers")
async def weak_ciphers(ctx: ScanContext):
    findings = []
    if not ctx.target.lower().startswith("https://"):
        ctx.notes[68] = "Target is HTTP; cipher checks not applicable"
        return findings
    info = await _tls_info(ctx)
    cipher = info.get("cipher", "")
    if WEAK_CIPHERS.search(cipher):
        findings.append({
            "type": "weak_cipher", "name": "Weak TLS cipher suite",
            "severity": "medium", "description": f"Server negotiated {cipher}",
            "url": ctx.target, "evidence": cipher,
            "recommendation": "Disable CBC, RC4, 3DES and export cipher suites",
        })
    elif cipher:
        ctx.add_info(68, "TLS cipher accepted", cipher)
    else:
        ctx.notes[68] = "Cipher information unavailable"
    return findings


@register("transport_cert", 69, "Certificate validation")
async def cert_validation(ctx: ScanContext):
    findings = []
    if not ctx.target.lower().startswith("https://"):
        ctx.notes[69] = "Target is HTTP; certificate checks not applicable"
        return findings
    info = await _tls_info(ctx)
    cert = info.get("cert") or {}
    if not cert:
        ctx.notes[69] = info.get("error", "No certificate information")
        return findings
    host = ctx.target_host
    names = cert.get("san") or [cert.get("subject", {}).get("commonName", "")]
    if names and not any(re.match(rf"^{re.escape(name).replace(r'\*', '.*')}$", host, re.I) for name in names):
        findings.append({
            "type": "cert_hostname", "name": "Certificate hostname mismatch",
            "severity": "high", "description": f"Certificate for {', '.join(names[:3])} served for {host}",
            "url": ctx.target, "evidence": ", ".join(names[:5]),
            "recommendation": "Install a certificate valid for the served hostname",
        })
    not_after = cert.get("notAfter", "")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if expiry < datetime.now(timezone.utc):
                findings.append({
                    "type": "cert_expired", "name": "Expired TLS certificate",
                    "severity": "high", "description": f"Expired on {not_after}",
                    "url": ctx.target, "evidence": not_after,
                    "recommendation": "Renew the certificate",
                })
        except ValueError:
            pass
    return findings
