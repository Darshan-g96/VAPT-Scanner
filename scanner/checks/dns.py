"""DNS and domain security checklist checks (v1.2.1, IDs 101-105).

All DNS activity requires an engagement with ``dns_scan_authorization: true``
and an explicit in-scope domain. Discovered third-party domains are recorded as
reconnaissance only and are never tested automatically.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Iterable, List, Optional

from scanner.checks import register
from scanner.context import ScanContext
from scanner.dns.axfr import (
    attempt_axfr, extract_authoritative_ns, verify_zone_transfer,
)
from scanner.dns.email import dkim_findings, dmarc_findings, spf_findings
from scanner.dns.records import (
    RecordSet, normalize_domain, registrable_domain,
)
from scanner.dns.scope import filter_authorized, is_authorized_domain
from scanner.dns.security import (
    authoritative_ns_findings, dangling_record_findings,
    dnssec_findings, inconsistency_findings,
)
from scanner.dns.tools import (
    parse_amass_output, parse_dnsrecon_output, parse_subfinder_output,
)
from scanner.validation.status import NOT_TESTED

# DNSenum v1.3.1 unconditionally performs AXFR as part of its normal
# enumeration (there is no flag to disable it). It is therefore never invoked
# here. Zone transfers run exclusively through dns_zone_transfer (check 103),
# which requires explicit --dns-axfr authorization and validated authoritative
# nameservers. DNSRecon only performs AXFR when -a/-z/-t axfr is supplied.
ENUMERATION_TOOLS = ("dnsrecon",)
AXFR_FLAGS = ("-a", "-z", "axfr")


CWE_FOR_TYPE = {
    "axfr_success": [357], "spf_missing": [290], "spf_permissive": [290],
    "spf_softfail": [290], "dmarc_missing": [290], "dmarc_none": [290],
    "dkim_selector_not_found": [290],
}


def _configured_domains(ctx: ScanContext) -> List[str]:
    """Resolve authorized domains from config/engagement/target."""
    configured = list(ctx.config.dns.domains or [])
    if not configured:
        configured.append(registrable_domain(ctx.target_host) or ctx.target_host)
    return filter_authorized(configured, ctx.engagement, ctx.config.scope)


def _run_tool(ctx: ScanContext, name: str, args: List[str]) -> Any:
    """Run an external tool through the shared, evidence-capturing registry."""
    return asyncio.to_thread(
        ctx.tools.run, name, args,
        timeout=ctx.config.dns.timeout, context=ctx,
    )


def _artifact(ctx: ScanContext, tool: str) -> str:
    """Return the most recent real artifact path for a tool."""
    for path in reversed(getattr(ctx, "tool_artifacts", [])):
        if tool in path.lower():
            return path
    return ""


def _write_dns_blob(ctx: ScanContext, name: str, payload: Dict[str, Any]) -> str:
    if ctx.evidence is None:
        return ""
    ref = ctx.evidence.write_blob(
        "dns", name, payload, description=f"DNS {name} evidence"
    )
    return ref.get("relative_path", "") if ref else ""


def _attach(findings: Iterable[Dict[str, Any]], ctx: ScanContext, *,
            tool: str = "dnsrecon", artifact: str = "") -> List[Dict[str, Any]]:
    """Attach category, tool metadata, references and CWE where applicable."""
    rows: List[Dict[str, Any]] = []
    reference = artifact or _artifact(ctx, tool)
    version = ""
    try:
        version = ctx.tools.version(tool)
    except Exception:
        version = ""
    for finding in findings:
        finding.setdefault("category", "dns")
        finding.setdefault("tool", tool)
        finding.setdefault("tool_version", version)
        finding["cwe"] = [f"CWE-{cwe}" for cwe in CWE_FOR_TYPE.get(finding.get("type", ""), [])]
        if reference:
            finding["evidence_refs"] = [{
                "path": str(ctx.evidence.base / reference) if ctx.evidence else reference,
                "relative_path": reference,
                "file_name": reference.rsplit("/", 1)[-1],
                "kind": "dns",
                "description": f"Original {tool} output and parsed DNS records",
            }]
        rows.append(finding)
    return rows


@register("dns_record_enumeration", 101, "DNS record enumeration (DNSRecon)",
          needs=("engagement", "dns_authorization"), safety="P")
async def dns_record_enumeration(ctx: ScanContext):
    findings: List[Dict[str, Any]] = []
    all_records = RecordSet()
    evidence: Dict[str, Any] = {}

    for domain in _configured_domains(ctx):
        domain_output: Dict[str, Any] = {"domain": domain, "tools": {}}
        for tool, args in (
            ("dnsrecon", ["-d", domain, "-t", "std"]),
        ):
            if any(flag in args for flag in AXFR_FLAGS):
                raise ValueError("AXFR flags are not allowed in DNS enumeration")
            if not ctx.tools.available(tool):
                ctx.record_skip("dns", f"{tool} not installed: {ctx.tools.missing_hint(tool)}")
                domain_output["tools"][tool] = {"status": "SKIPPED", "reason": "not installed"}
                continue
            result = await _run_tool(ctx, tool, args)
            if result.timed_out:
                ctx.record_timeout("dns", result.error or f"{tool} timed out")
            elif result.error:
                ctx.record_error("dns", result.error, kind="dns_tool_error")
            domain_output["tools"][tool] = {
                "status": "OK" if result.ok else "FAILED",
                "returncode": result.returncode,
                "timed_out": result.timed_out,
                "error": result.error,
                "artifact": result.artifact_path,
                "version": result.version,
                "output_excerpt": result.output[:2000],
            }
            if not result.output:
                continue
            parsed = parse_dnsrecon_output(result.stdout, source=tool)
            all_records.extend(parsed.records)
            domain_output["tools"][tool]["record_count"] = len(parsed.records)

        if domain_output["tools"]:
            evidence[domain] = domain_output

    if all_records.records:
        blob = _write_dns_blob(ctx, "records", {
            "records": all_records.to_dict(), "sources": evidence,
        })
        ctx.recon["dns_records"] = all_records.to_dict()
        ctx.recon["dns"] = all_records.to_dict()
        for tool in ENUMERATION_TOOLS:
            artifact = _artifact(ctx, tool)
            if artifact:
                findings.extend(_attach([
                    {
                        "type": "dns_enumeration",
                        "name": f"DNS records enumerated for {len(all_records.records)} records",
                        "severity": "info",
                        "description": (
                            f"Enumerated {len(all_records.records)} DNS records "
                            f"({', '.join(sorted(all_records.to_dict()['records']))})."
                        ),
                        "affected_dns_record": ", ".join(_configured_domains(ctx)),
                        "url": ctx.target,
                        "validation_status": NOT_TESTED,
                        "confidence": 90,
                    }
                ], ctx, tool=tool, artifact=blob or artifact))
                break
    else:
        ctx.notes[101] = "No DNS records were parsed from tool output; verify tool availability and output format"
    return findings


@register("dns_subdomain_discovery", 102, "Subdomain discovery (Subfinder/Amass)",
          needs=("engagement", "dns_authorization"), safety="P")
async def dns_subdomain_discovery(ctx: ScanContext):
    findings: List[Dict[str, Any]] = []
    results: Dict[str, List[str]] = {}
    sources: Dict[str, List[str]] = {}
    evidence: Dict[str, Any] = {}

    for domain in _configured_domains(ctx):
        domain_output: Dict[str, Any] = {"domain": domain, "tools": {}}
        for tool, args in (
            ("subfinder", ["-d", domain, "-silent"]),
            ("amass", ["enum", "-d", domain, "-o", "-"]),
        ):
            if not ctx.tools.available(tool):
                ctx.record_skip("dns", f"{tool} not installed: {ctx.tools.missing_hint(tool)}")
                domain_output["tools"][tool] = {"status": "SKIPPED", "reason": "not installed"}
                continue
            result = await _run_tool(ctx, tool, args)
            if result.timed_out:
                ctx.record_timeout("dns", result.error or f"{tool} timed out")
            elif result.error:
                ctx.record_error("dns", result.error, kind="dns_tool_error")
            names = (
                parse_subfinder_output(result.stdout) if tool == "subfinder"
                else parse_amass_output(result.stdout)
            )
            names = [n for n in names if is_authorized_domain(n, ctx.engagement, ctx.config.scope)]
            limit = ctx.config.dns.max_results
            names = names[:limit]
            results.setdefault(domain, [])
            for name in names:
                if name not in results[domain]:
                    results[domain].append(name)
                sources.setdefault(name, [])
                if tool not in sources[name]:
                    sources[name].append(tool)
            domain_output["tools"][tool] = {
                "status": "OK" if result.ok else "FAILED",
                "returncode": result.returncode,
                "timed_out": result.timed_out,
                "error": result.error,
                "artifact": result.artifact_path,
                "version": result.version,
                "discovered_count": len(names),
                "discovered": names,
            }
        if domain_output["tools"]:
            evidence[domain] = domain_output

    subdomains = sorted({name for names in results.values() for name in names})
    blob = _write_dns_blob(ctx, "subdomains", {
        "subdomains": subdomains, "sources": sources, "details": evidence,
    })
    ctx.recon["subdomains"] = subdomains
    ctx.recon["subdomain_sources"] = sources
    if subdomains:
        findings.extend(_attach([
            {
                "type": "dns_subdomains",
                "name": f"{len(subdomains)} authorized subdomains discovered",
                "severity": "info",
                "description": (
                    f"Discovered {len(subdomains)} in-scope subdomains from "
                    f"{', '.join(sorted(set(sum(sources.values(), []))))}. "
                    "Out-of-scope hosts were excluded and were not tested."
                ),
                "affected_dns_record": ", ".join(subdomains[:20]),
                "url": ctx.target,
                "validation_status": NOT_TESTED,
                "confidence": 90,
            }
        ], ctx, tool="subfinder", artifact=blob or _artifact(ctx, "subfinder")))
    else:
        ctx.notes[102] = "No in-scope subdomains were discovered; third-party results were not tested"
    return findings


@register("dns_zone_transfer", 103, "Controlled DNS zone transfer verification (AXFR)",
          needs=("engagement", "dns_authorization", "dns_axfr"), safety="A")
async def dns_zone_transfer(ctx: ScanContext):
    findings: List[Dict[str, Any]] = []
    records_data = ctx.recon.get("dns_records") or {}
    records = RecordSet()
    for record_type, rows in (records_data.get("records") or {}).items():
        for row in rows or []:
            from scanner.dns.records import DnsRecord
            records.add(DnsRecord(
                name=str(row.get("name", "")), record_type=str(row.get("type", record_type)),
                value=str(row.get("value", "")), source=str(row.get("source", "dns")),
                raw=str(row.get("raw", "")),
            ))

    attempts = []
    for domain in _configured_domains(ctx):
        nameservers = extract_authoritative_ns(records, domain)
        if not nameservers:
            ctx.notes[103] = "No authoritative nameservers were discovered; AXFR was not attempted"
            continue

        def resolver(_domain, nameserver, timeout):
            # Called from the worker thread created by asyncio.to_thread below.
            result = ctx.tools.run(
                "dig", ["AXFR", f"@{nameserver}", _domain, "+time=2", "+tries=1"],
                timeout=timeout, context=ctx,
            )
            return result.returncode or 1, result.stdout, result.stderr

        for ns in nameservers:
            if not is_authorized_domain(ns, ctx.engagement, ctx.config.scope):
                ctx.record_skip("dns", f"AXFR against {ns} denied: nameserver out of scope")
                attempts.append({
                    "domain": domain, "nameserver": ns,
                    "status": "OUT_OF_SCOPE", "authorized": False,
                })
                continue
            if not ctx.tools.available("dig"):
                ctx.record_skip("dns", f"dig not installed: {ctx.tools.missing_hint('dig')}")
                continue
            attempt = await asyncio.to_thread(
                attempt_axfr, domain, ns,
                engagement=ctx.engagement, scope=ctx.config.scope,
                timeout=ctx.config.dns.timeout, resolver=resolver,
            )
            if attempt.status == "TIMEOUT":
                ctx.record_timeout("dns", attempt.error or f"AXFR timeout for {ns}")
            elif attempt.error:
                ctx.record_error("dns", attempt.error, kind="axfr_error")
            attempts.append(attempt.to_dict())
            if attempt.confirmed:
                findings.extend(_attach([{
                    "type": "axfr_success",
                    "name": f"Unauthorized DNS zone transfer succeeded for {domain}",
                    "severity": "high",
                    "description": (
                        f"AXFR against authorized authoritative nameserver {ns} returned "
                        f"{len(attempt.records)} zone records for {domain}."
                    ),
                    "affected_dns_record": domain,
                    "url": domain,
                    "evidence": f"AXFR output: {attempt.output[:800]}",
                    "technical_proof": f"AXFR output: {attempt.output[:800]}",
                    "evidence_available": True,
                    "confirmed_evidence": True,
                }], ctx, tool="dig", artifact=_artifact(ctx, "dig")))

    blob = _write_dns_blob(ctx, "axfr", {"attempts": attempts})
    ctx.recon["axfr"] = attempts
    if blob and findings:
        for finding in findings:
            finding["evidence_refs"].insert(0, {
                "relative_path": blob, "path": blob, "file_name": blob.rsplit("/", 1)[-1],
                "kind": "dns", "description": "AXFR verification attempts and transferred records",
            })
    if not attempts:
        ctx.notes[103] = "No AXFR attempts were made (no authorized authoritative nameserver with dig available)"
    return findings


@register("dns_security_review", 104, "DNSSEC record review and authoritative DNS",
          needs=("engagement", "dns_authorization"), safety="P")
async def dns_security_review(ctx: ScanContext):
    records_data = ctx.recon.get("dns_records") or {}
    records = RecordSet()
    for record_type, rows in (records_data.get("records") or {}).items():
        for row in rows or []:
            from scanner.dns.records import DnsRecord
            records.add(DnsRecord(
                name=str(row.get("name", "")), record_type=str(row.get("type", record_type)),
                value=str(row.get("value", "")), source=str(row.get("source", "dns")),
                raw=str(row.get("raw", "")),
            ))
    if not records.records:
        ctx.notes[104] = "DNS records are required for DNSSEC record/misconfiguration review"
        return []

    findings: List[Dict[str, Any]] = []
    for domain in _configured_domains(ctx):
        findings.extend(dnssec_findings(records, domain))
        findings.extend(authoritative_ns_findings(records, domain))
        findings.extend(dangling_record_findings(records, domain))
        findings.extend(inconsistency_findings(records, domain))
    for finding in findings:
        finding.setdefault("affected_dns_record", finding.get("url", ""))
        finding.setdefault("evidence", finding.get("description", ""))
    return _attach(findings, ctx)


@register("dns_email_security", 105, "Email domain security (SPF/DMARC/DKIM)",
          needs=("engagement", "dns_authorization"), safety="P")
async def dns_email_security(ctx: ScanContext):
    records_data = ctx.recon.get("dns_records") or {}
    records = RecordSet()
    for record_type, rows in (records_data.get("records") or {}).items():
        for row in rows or []:
            from scanner.dns.records import DnsRecord
            records.add(DnsRecord(
                name=str(row.get("name", "")), record_type=str(row.get("type", record_type)),
                value=str(row.get("value", "")), source=str(row.get("source", "dns")),
                raw=str(row.get("raw", "")),
            ))
    if not records.records:
        ctx.notes[105] = "DNS records are required for email authentication review"
        return []

    selectors = list(ctx.config.dns.dkim_selectors)
    if ctx.engagement:
        selectors.extend(ctx.engagement.dkim_selectors)
    findings: List[Dict[str, Any]] = []
    for domain in _configured_domains(ctx):
        findings.extend(spf_findings(records, domain))
        findings.extend(dmarc_findings(records, domain))
        findings.extend(dkim_findings(records, domain, selectors=selectors))
    for finding in findings:
        finding.setdefault("evidence", finding.get("description", ""))
        finding.setdefault("affected_dns_record", finding.get("url", ""))
    return _attach(findings, ctx)
