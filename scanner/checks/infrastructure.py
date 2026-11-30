"""Infrastructure and cloud security checklist checks (v1.5.0, IDs 124-143).

Every active observation is either a single cached, authorized Nmap pass, the
shared transport TLS observation, or an explicitly supplied local configuration
snapshot/manifest. No cloud provider API, shell command, brute-force request,
destructive action or unrelated enumeration is performed. Findings never become
CONFIRMED from banners, versions, status codes or unvalidated tool output.
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scanner.checks import register
from scanner.context import ScanContext
from scanner.evidence.redaction import redact_mapping, redact_text
from scanner.infrastructure.review import (
    CLOUD_PROVIDERS,
    artifact_refs,
    as_list,
    cloud_artifact,
    cloud_records,
    dig,
    infra_finding,
    info_finding,
    is_false,
    is_true,
    read_structured_file,
    record_label,
    scan_local_secrets,
    write_artifact,
)
from scanner.nmap.runner import (
    NetworkScanDenied, NmapOutput, NmapRunConfig, NmapUnavailable, run_nmap,
)
from scanner.validation.status import NEEDS_MANUAL_VERIFICATION

WEAK_CIPHER = re.compile(r"(RC4|3DES|DES-CBC|AES(128|256)-CBC|NULL|EXPORT|MD5)", re.I)
LEGACY_PROTOCOL = re.compile(r"^(SSLv?2|SSLv?3|TLSv?1(\.0|\.1)?)$", re.I)
ADMIN_PORTS = {21, 22, 23, 445, 3389, 5900, 5985, 5986, 8080, 8443, 9200, 15672}
DATABASE_PORTS = {1433, 1521, 3306, 5432, 6379, 9042, 27017, 9200, 11211}
LEGACY_PORTS = {21, 23, 139, 445, 161, 389, 512, 513, 514}
LEGACY_SERVICES = {"ftp", "telnet", "netbios", "smb", "snmp", "ldap", "rsh", "rlogin"}


def _cfg(ctx: ScanContext):
    return getattr(ctx.config, "infrastructure", None)


def _nmap_ref(ctx: ScanContext, output: NmapOutput) -> Optional[Dict[str, str]]:
    relative = str(output.artifact_path or "")
    if not relative or ctx.evidence is None:
        return None
    path = ctx.evidence.base / relative
    if not path.is_file():
        return None
    return {
        "path": str(path),
        "relative_path": relative,
        "file_name": path.name,
        "kind": "nmap",
        "description": "Authorized Nmap service inventory",
        "sha256": output.artifact_sha256,
    }


async def _infra_scan(ctx: ScanContext) -> Dict[str, Any]:
    """Run one bounded Nmap pass and cache the complete result for all checks."""
    cached = ctx.recon.get("infrastructure_scan")
    if isinstance(cached, dict):
        return cached

    cfg = _cfg(ctx)
    targets = [str(item) for item in (getattr(cfg, "targets", None) or []) if str(item).strip()]
    if not targets and ctx.target_host:
        targets = [ctx.target_host]
    if not targets:
        result = {"error": "no authorized infrastructure target was configured", "ports": [], "refs": []}
        ctx.recon["infrastructure_scan"] = result
        return result

    run_config = NmapRunConfig(
        targets=targets,
        ports=str(getattr(cfg, "ports", "1-1000") or "1-1000"),
        scan_types=["tcp", "service", "version"],
        scripts=[],
        timeout=int(getattr(cfg, "timeout", 300) or 300),
        rate_limit=int(getattr(cfg, "rate_limit", 10) or 10),
        max_parallel=max(1, int(getattr(cfg, "rate_limit", 10) or 10)),
        intrusive=False,
        allow_execution=False,
        udp=False,
        os_detect=False,
    )
    try:
        output = await asyncio.to_thread(
            run_nmap, run_config, ctx.engagement, evidence=ctx.evidence, scope=ctx.config.scope
        )
    except (NetworkScanDenied, NmapUnavailable) as exc:
        ctx.record_error("infrastructure", exc, kind="infrastructure_scan")
        result = {"error": str(exc), "ports": [], "refs": []}
        ctx.recon["infrastructure_scan"] = result
        return result

    ports: List[Dict[str, Any]] = []
    hosts: List[str] = []
    if output.parsed is not None:
        for host in output.parsed.hosts:
            hosts.append(host.address)
            for port in host.ports:
                if str(port.state or "").lower() != "open":
                    continue
                ports.append({
                    "host": host.address,
                    "port": port.port,
                    "protocol": port.protocol,
                    "service": port.service,
                    "version": port.version,
                    "product": port.product,
                })
    if output.error:
        ctx.record_error("infrastructure", output.error, kind="nmap_error")
    if output.timed_out:
        ctx.record_timeout("infrastructure", output.error or "nmap timed out")
    ctx.record_tool_run({
        "tool": "nmap",
        "version": output.version,
        "command": output.redacted_command,
        "started_at": output.started_at,
        "finished_at": output.finished_at,
        "duration_ms": output.duration_ms,
        "returncode": output.returncode,
        "timed_out": output.timed_out,
        "error": output.error,
        "artifact": output.artifact_path,
        "artifact_sha256": output.artifact_sha256,
    })
    result = {
        "targets": targets,
        "hosts": hosts,
        "ports": ports,
        "refs": artifact_refs(_nmap_ref(ctx, output)),
        "error": output.error,
        "timed_out": output.timed_out,
    }
    ctx.recon["infrastructure_scan"] = result
    return result


def _service_finding(
    ctx: ScanContext,
    *,
    check_id: str,
    checklist_id: int,
    row: Dict[str, Any],
    title: str,
    severity: str,
) -> Dict[str, Any]:
    label = f"{row.get('host')}:{row.get('port')}"
    service = str(row.get("service") or "unknown")
    version = str(row.get("version") or "").strip()
    return infra_finding(
        check_id=check_id,
        checklist_id=checklist_id,
        finding_type="infra_service_exposure",
        name=title,
        description=(
            f"The authorized service inventory reported tcp/{row.get('port')} open on "
            f"{row.get('host')} with service label '{service}'"
            + (f" and version '{version}'" if version else "")
            + ". This is an observation only; banners and version strings are not proof of exploitability."
        ),
        severity=severity,
        url=label,
        evidence_refs=artifact_refs(*ctx.recon.get("infrastructure_scan", {}).get("refs", [])),
        host=str(row.get("host") or ""),
        port=int(row.get("port") or 0),
        protocol=str(row.get("protocol") or "tcp"),
        service=service,
        observed_version=redact_text(version, limit=120),
        banner_derived=False,
        tool="nmap",
    )


@register("infrastructure_inventory", 124,
          "Infrastructure service inventory (single authorized Nmap pass)",
          needs=("infrastructure", "infrastructure_authorization", "infrastructure_ready",
                 "network_authorization", "tool:nmap"), safety="S")
async def infrastructure_inventory(ctx: ScanContext) -> List[Dict[str, Any]]:
    scan = await _infra_scan(ctx)
    refs = artifact_refs(*scan.get("refs", []))
    summary = {
        "targets": scan.get("targets", []),
        "host_count": len(scan.get("hosts", [])),
        "open_port_count": len(scan.get("ports", [])),
        "error": scan.get("error", ""),
        "timed_out": bool(scan.get("timed_out")),
    }
    ctx.recon["infrastructure"] = summary
    return [info_finding(
        check_id="infrastructure_inventory",
        checklist_id=124,
        finding_type="recon_info",
        name="Authorized infrastructure service inventory",
        description=(
            f"One bounded Nmap pass inspected {len(scan.get('targets', []))} authorized target(s) "
            f"and reported {len(scan.get('ports', []))} open port(s). Service labels remain review evidence."
        ),
        url=ctx.target,
        evidence_refs=refs,
        tool="nmap",
        **summary,
    )]


@register("infrastructure_admin_services", 125,
          "Exposed administrative and management services",
          needs=("infrastructure", "infrastructure_authorization", "infrastructure_ready",
                 "network_authorization", "tool:nmap"), safety="S")
async def infrastructure_admin_services(ctx: ScanContext) -> List[Dict[str, Any]]:
    scan = await _infra_scan(ctx)
    findings: List[Dict[str, Any]] = []
    for row in scan.get("ports", []):
        if int(row.get("port") or 0) in ADMIN_PORTS:
            findings.append(_service_finding(
                ctx, check_id="infrastructure_admin_services", checklist_id=125, row=row,
                title="Administrative/management service observed", severity="medium",
            ))
    return findings


@register("infrastructure_database_exposure", 126,
          "Database service exposure review",
          needs=("infrastructure", "infrastructure_authorization", "infrastructure_ready",
                 "network_authorization", "tool:nmap"), safety="S")
async def infrastructure_database_exposure(ctx: ScanContext) -> List[Dict[str, Any]]:
    scan = await _infra_scan(ctx)
    findings: List[Dict[str, Any]] = []
    for row in scan.get("ports", []):
        port = int(row.get("port") or 0)
        service = str(row.get("service") or "").lower()
        if port in DATABASE_PORTS or "sql" in service or "redis" in service or "mongo" in service:
            findings.append(_service_finding(
                ctx, check_id="infrastructure_database_exposure", checklist_id=126, row=row,
                title="Database service observed on the network", severity="high",
            ))
    return findings


@register("infrastructure_legacy_protocols", 127,
          "Legacy and unencrypted management protocol review",
          needs=("infrastructure", "infrastructure_authorization", "infrastructure_ready",
                 "network_authorization", "tool:nmap"), safety="S")
async def infrastructure_legacy_protocols(ctx: ScanContext) -> List[Dict[str, Any]]:
    scan = await _infra_scan(ctx)
    findings: List[Dict[str, Any]] = []
    for row in scan.get("ports", []):
        port = int(row.get("port") or 0)
        service = str(row.get("service") or "").lower()
        if port in LEGACY_PORTS or service in LEGACY_SERVICES:
            findings.append(_service_finding(
                ctx, check_id="infrastructure_legacy_protocols", checklist_id=127, row=row,
                title="Legacy or plaintext management protocol observed", severity="medium",
            ))
    return findings


async def _tls_observation(ctx: ScanContext) -> Dict[str, Any]:
    cached = ctx.recon.get("infrastructure_tls")
    if isinstance(cached, dict):
        return cached

    observation: Dict[str, Any] = {}
    inline = getattr(ctx, "_tls_cache", None)
    if isinstance(inline, dict) and inline:
        observation = dict(inline)
    else:
        cfg = _cfg(ctx)
        for source in list(getattr(cfg, "tls_evidence_paths", []) or []):
            try:
                document = read_structured_file(source, label="TLS evidence snapshot")
            except ValueError as exc:
                ctx.record_error("infrastructure_tls", exc, kind="tls_evidence")
                continue
            if any(key in document for key in ("protocol", "cipher", "cert")):
                observation = document
                break
    if not observation:
        # Never open a second TLS connection. The applicability gate requires
        # explicit TLS evidence or an already captured transport observation.
        ctx.notes[128] = "No reusable TLS observation was available"
        return {"observation": {}, "refs": []}

    observation = redact_mapping(observation)
    if not isinstance(observation, dict):
        observation = {}
    artifact = write_artifact(
        ctx, "tls_observation",
        {
            "host": observation.get("host", ctx.target_host),
            "port": observation.get("port", 443),
            "protocol": observation.get("protocol", ""),
            "cipher": observation.get("cipher", ""),
            "certificate_summary": {
                "subject": dig(observation, "cert.subject", {}),
                "issuer": dig(observation, "cert.issuer", {}),
                "notBefore": dig(observation, "cert.notBefore", ""),
                "notAfter": dig(observation, "cert.notAfter", ""),
                "san_count": len(as_list(dig(observation, "cert.san", []))),
            },
        },
        description="Redacted TLS observation reused by infrastructure checks",
    )
    result = {"observation": observation, "refs": artifact_refs(artifact)}
    ctx.recon["infrastructure_tls"] = result
    return result


def _tls_finding(
    ctx: ScanContext,
    *,
    check_id: str,
    checklist_id: int,
    finding_type: str,
    name: str,
    description: str,
    severity: str = "medium",
    **extra: Any,
) -> Dict[str, Any]:
    return infra_finding(
        check_id=check_id,
        checklist_id=checklist_id,
        finding_type=finding_type,
        name=name,
        description=description,
        severity=severity,
        url=ctx.target,
        category="infrastructure_tls",
        evidence_refs=artifact_refs(*ctx.recon.get("infrastructure_tls", {}).get("refs", [])),
        **extra,
    )


@register("infrastructure_tls_protocol", 128,
          "TLS protocol and cipher posture review",
          needs=("infrastructure", "infrastructure_authorization", "tls_evidence"), safety="P")
async def infrastructure_tls_protocol(ctx: ScanContext) -> List[Dict[str, Any]]:
    cached = await _tls_observation(ctx)
    observation = cached.get("observation", {})
    protocol = str(observation.get("protocol") or "")
    cipher = str(observation.get("cipher") or "")
    if not protocol and not cipher:
        ctx.notes[128] = "No TLS protocol or cipher observation was available"
        return []
    signals: List[str] = []
    if protocol and LEGACY_PROTOCOL.match(protocol):
        signals.append(f"legacy protocol {protocol}")
    if cipher and WEAK_CIPHER.search(cipher):
        signals.append("weak cipher suite")
    if not signals:
        return []
    return [_tls_finding(
        ctx, check_id="infrastructure_tls_protocol", checklist_id=128,
        finding_type="infra_tls_protocol", name="TLS protocol/cipher posture requires review",
        description=(
            "The shared TLS observation recorded " + " and ".join(signals)
            + ". The negotiated parameters alone do not prove exploitability."
        ),
        protocol=redact_text(protocol, limit=80),
        cipher=redact_text(cipher, limit=120),
    )]


@register("infrastructure_cert_dates", 129,
          "TLS certificate expiry and hostname review",
          needs=("infrastructure", "infrastructure_authorization", "tls_evidence"), safety="P")
async def infrastructure_cert_dates(ctx: ScanContext) -> List[Dict[str, Any]]:
    cached = await _tls_observation(ctx)
    cert = dig(cached.get("observation", {}), "cert", {}) or {}
    if not isinstance(cert, dict) or not cert:
        ctx.notes[129] = "No certificate fields were available in the TLS observation"
        return []
    signals: List[str] = []
    not_after = str(cert.get("notAfter") or "")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            if expiry < datetime.now(timezone.utc):
                signals.append("certificate expiry date is in the past")
        except ValueError:
            pass
    host = ctx.target_host
    names = [str(item) for item in as_list(cert.get("san") or []) if str(item).strip()]
    if not names:
        common = dig(cert, "subject.commonName", "")
        names = [str(common)] if common else []
    if host and names and not any(
        re.match(rf"^{re.escape(name).replace(r'\*', '.*')}$", host, re.I) for name in names
    ):
        signals.append("served hostname does not match the recorded SAN/CN fields")
    if not signals:
        return []
    return [_tls_finding(
        ctx, check_id="infrastructure_cert_dates", checklist_id=129,
        finding_type="infra_cert_dates", name="Certificate validity requires review",
        description="The captured certificate observation showed " + "; ".join(signals) + ".",
        not_after=redact_text(not_after, limit=80),
        hostname_match_observed=not any("hostname" in item for item in signals),
        severity="high" if any("expiry" in item for item in signals) else "medium",
    )]


@register("infrastructure_cert_chain", 130,
          "TLS certificate chain and trust metadata review",
          needs=("infrastructure", "infrastructure_authorization", "tls_evidence"), safety="P")
async def infrastructure_cert_chain(ctx: ScanContext) -> List[Dict[str, Any]]:
    cached = await _tls_observation(ctx)
    cert = dig(cached.get("observation", {}), "cert", {}) or {}
    if not isinstance(cert, dict) or not cert:
        ctx.notes[130] = "No certificate chain metadata was available"
        return []
    subject = dig(cert, "subject", {}) or {}
    issuer = dig(cert, "issuer", {}) or {}
    chain_complete = bool(str(dig(issuer, "organizationName", "") or dig(issuer, "commonName", "")))
    self_signed = str(dig(subject, "organizationName", "")) == str(dig(issuer, "organizationName", "")) and bool(subject)
    if chain_complete and not self_signed:
        return []
    return [_tls_finding(
        ctx, check_id="infrastructure_cert_chain", checklist_id=130,
        finding_type="infra_cert_chain", name="Certificate chain/trust metadata requires review",
        description=(
            "The captured certificate observation did not contain complete issuer metadata "
            "or appeared self-issued. Chain trust was not independently validated."
        ),
        issuer_present=chain_complete,
        self_issued_indicator=bool(self_signed),
    )]


def _cloud_finding(
    ctx: ScanContext,
    *,
    check_id: str,
    checklist_id: int,
    provider: str,
    slug: str,
    title: str,
    indicators: Sequence[Dict[str, Any]],
    artifact: Optional[Dict[str, str]],
    records: Sequence[Dict[str, Any]],
    skipped: int,
    severity: str = "medium",
) -> Dict[str, Any]:
    return infra_finding(
        check_id=check_id,
        checklist_id=checklist_id,
        finding_type=f"infra_cloud_{provider}_{slug}",
        name=title,
        description=(
            f"The explicitly supplied {provider.upper()} snapshot contained "
            f"{len(indicators)} indicator(s) requiring owner verification. "
            "No provider API was called and no configuration value was changed."
        ),
        severity=severity,
        category="cloud_posture",
        url=ctx.target,
        evidence_refs=artifact_refs(artifact),
        cloud_provider=provider,
        authorized_record_count=len(records),
        unauthorized_records_skipped=skipped,
        indicator_count=len(indicators),
        indicators=[dict(item) for item in indicators[:20]],
        unvalidated_snapshot=True,
    )


async def _cloud_review(
    ctx: ScanContext,
    *,
    provider: str,
    check_id: str,
    checklist_id: int,
    slug: str,
    title: str,
    detector: Any,
    severity: str = "medium",
) -> List[Dict[str, Any]]:
    records, skipped = cloud_records(ctx, provider)
    indicators: List[Dict[str, Any]] = []
    for record in records:
        for item in detector(record):
            entry = dict(item)
            entry.setdefault("asset", record_label(provider, record))
            indicators.append(entry)
    artifact = cloud_artifact(
        ctx, check_id=check_id, provider=provider, records=records,
        skipped=skipped, indicators=indicators,
    )
    if not indicators:
        return []
    return [_cloud_finding(
        ctx, check_id=check_id, checklist_id=checklist_id, provider=provider, slug=slug,
        title=title, indicators=indicators, artifact=artifact, records=records,
        skipped=skipped, severity=severity,
    )]


def _aws_storage(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    buckets = (as_list(dig(record, "services.s3.buckets"))
               or as_list(dig(record, "s3.buckets"))
               or as_list(dig(record, "storage.buckets"))
               or as_list(record.get("buckets")))
    out = []
    for bucket in buckets:
        if not isinstance(bucket, dict):
            continue
        public = any([
            is_true(bucket.get("public")), is_true(bucket.get("public_access")),
            is_true(bucket.get("all_users")), is_false(bucket.get("block_public_access")),
            is_false(bucket.get("block_public_acls")),
        ])
        if public:
            out.append({"signal": "storage resource marked public in snapshot",
                        "asset": record_label("aws", bucket)})
    return out


def _aws_iam(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    iam = dig(record, "iam", {}) or {}
    if not isinstance(iam, dict):
        return []
    signals = []
    for key in ("admin_policies", "wildcard_actions", "wildcard_resources", "root_access_keys"):
        if is_true(iam.get(key)):
            signals.append(key.replace("_", " "))
    return [{"signal": f"AWS IAM indicator: {item}"} for item in signals]


def _aws_imds(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    instances = (as_list(dig(record, "instances"))
                 or as_list(dig(record, "ec2.instances")))
    out = []
    for instance in instances:
        if not isinstance(instance, dict):
            continue
        if is_true(instance.get("imdsv1")) or str(instance.get("metadata_service") or "").lower() == "v1":
            out.append({"signal": "instance metadata service v1 indicator",
                        "asset": record_label("aws", instance)})
    return out


def _azure_storage(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    accounts = (as_list(dig(record, "storage.accounts"))
                or as_list(dig(record, "storage.blobs"))
                or as_list(record.get("blobs")))
    out = []
    for account in accounts:
        if not isinstance(account, dict):
            continue
        value = str(account.get("public_access") or account.get("access") or "").lower()
        if value in {"blob", "container", "public", "allusers", "true"} or is_true(value):
            out.append({"signal": "blob storage public access indicator",
                        "asset": record_label("azure", account)})
    return out


def _azure_roles(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    roles = (as_list(dig(record, "rbac.roles"))
             or as_list(dig(record, "roles"))
             or as_list(dig(record, "iam.roles")))
    out = []
    broad = {"owner", "contributor", "user access administrator"}
    for role in roles:
        if not isinstance(role, dict):
            continue
        name = str(role.get("name") or "").lower()
        if name in broad or is_true(role.get("wildcard")):
            out.append({"signal": "broad Azure role assignment indicator",
                        "asset": record_label("azure", role)})
    return out


def _azure_logging(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    checks = ("diagnostic_settings", "logging.enabled", "activity_log.enabled", "monitoring.enabled")
    signals = [path for path in checks if is_false(dig(record, path))]
    return [{"signal": f"Azure logging gap indicator: {path}"} for path in signals]


def _gcp_buckets(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    buckets = (as_list(dig(record, "storage.buckets"))
               or as_list(record.get("buckets")))
    out = []
    for bucket in buckets:
        if not isinstance(bucket, dict):
            continue
        bindings = as_list(dig(bucket, "iam.bindings") or bucket.get("bindings"))
        public_iam = any(
            "allusers" in str(dig(binding, "members", [])).lower()
            or "allauthenticatedusers" in str(dig(binding, "members", [])).lower()
            for binding in bindings if isinstance(binding, dict)
        )
        if is_true(bucket.get("public")) or public_iam:
            out.append({"signal": "GCP bucket public IAM indicator",
                        "asset": record_label("gcp", bucket)})
    return out


def _gcp_iam(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    iam = dig(record, "iam", {}) or {}
    if not isinstance(iam, dict):
        return []
    roles = [str(item).lower() for item in as_list(iam.get("primitive_roles"))]
    signals = [f"primitive role {item}" for item in roles if item in {"roles/owner", "roles/editor", "owner", "editor"}]
    if is_true(iam.get("service_account_keys")):
        signals.append("service account keys enabled")
    return [{"signal": f"GCP IAM indicator: {item}"} for item in signals]


def _gcp_logging(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    checks = ("logging.enabled", "monitoring.enabled", "audit_logs.enabled")
    signals = [path for path in checks if is_false(dig(record, path))]
    return [{"signal": f"GCP logging/monitoring gap indicator: {path}"} for path in signals]


@register("infrastructure_aws_storage", 131, "AWS public storage exposure review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_aws_storage(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="aws", check_id="infrastructure_aws_storage", checklist_id=131,
        slug="storage", title="AWS public storage indicator requires review",
        detector=_aws_storage, severity="high",
    )


@register("infrastructure_aws_iam", 132, "AWS IAM over-privilege review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_aws_iam(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="aws", check_id="infrastructure_aws_iam", checklist_id=132,
        slug="iam", title="AWS IAM over-privilege indicator requires review",
        detector=_aws_iam,
    )


@register("infrastructure_aws_imds", 133, "AWS instance metadata service exposure review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_aws_imds(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="aws", check_id="infrastructure_aws_imds", checklist_id=133,
        slug="imds", title="AWS IMDSv1 indicator requires review", detector=_aws_imds,
    )


@register("infrastructure_azure_storage", 134, "Azure public blob storage exposure review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_azure_storage(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="azure", check_id="infrastructure_azure_storage", checklist_id=134,
        slug="storage", title="Azure public blob storage indicator requires review",
        detector=_azure_storage, severity="high",
    )


@register("infrastructure_azure_roles", 135, "Azure role assignment over-privilege review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_azure_roles(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="azure", check_id="infrastructure_azure_roles", checklist_id=135,
        slug="roles", title="Azure broad role assignment indicator requires review",
        detector=_azure_roles,
    )


@register("infrastructure_azure_logging", 136, "Azure diagnostic logging gap review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_azure_logging(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="azure", check_id="infrastructure_azure_logging", checklist_id=136,
        slug="logging", title="Azure diagnostic logging gap requires review",
        detector=_azure_logging,
    )


@register("infrastructure_gcp_storage", 137, "GCP public bucket IAM review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_gcp_storage(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="gcp", check_id="infrastructure_gcp_storage", checklist_id=137,
        slug="storage", title="GCP public bucket IAM indicator requires review",
        detector=_gcp_buckets, severity="high",
    )


@register("infrastructure_gcp_iam", 138, "GCP IAM over-privilege review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_gcp_iam(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="gcp", check_id="infrastructure_gcp_iam", checklist_id=138,
        slug="iam", title="GCP IAM over-privilege indicator requires review",
        detector=_gcp_iam,
    )


@register("infrastructure_gcp_logging", 139, "GCP logging and monitoring gap review",
          needs=("infrastructure", "infrastructure_authorization", "cloud_authorization",
                 "cloud_scope", "infrastructure_ready", "cloud_config"), safety="P")
async def infrastructure_gcp_logging(ctx: ScanContext):
    return await _cloud_review(
        ctx, provider="gcp", check_id="infrastructure_gcp_logging", checklist_id=139,
        slug="logging", title="GCP logging/monitoring gap requires review",
        detector=_gcp_logging,
    )


def _manifest_indicators(name: str, document: Dict[str, Any]) -> List[Dict[str, Any]]:
    indicators: List[Dict[str, Any]] = []
    pod_specs: List[Dict[str, Any]] = []
    container_lists: List[Dict[str, Any]] = []
    for template in as_list(dig(document, "spec.template") or []):
        if isinstance(template, dict) and isinstance(template.get("spec"), dict):
            pod_specs.append(template["spec"])
    if isinstance(dig(document, "spec", {}), dict):
        pod_specs.append(dig(document, "spec", {}))
    for spec in pod_specs:
        for key in ("hostNetwork", "hostPID", "hostIPC"):
            if is_true(spec.get(key)):
                indicators.append({"file": name, "signal": f"pod {key} enabled"})
        for container in as_list(spec.get("containers")) + as_list(spec.get("initContainers")):
            if isinstance(container, dict):
                container_lists.append(container)
        for volume in as_list(spec.get("volumes")):
            if isinstance(volume, dict) and "hostPath" in volume:
                indicators.append({"file": name, "signal": "hostPath volume mounted"})
    for container in container_lists:
        label = redact_text(str(container.get("name") or "container"), limit=100)
        security = container.get("securityContext")
        if isinstance(security, dict) and (
            is_true(security.get("privileged"))
            or is_true(security.get("allowPrivilegeEscalation"))
        ):
            indicators.append({"file": name, "asset": label, "signal": "privileged container configuration"})
        image = str(container.get("image") or "")
        if image and (image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]):
            indicators.append({"file": name, "asset": label, "signal": "unpinned container image tag"})
    kind = str(document.get("kind") or "").lower()
    service_type = str(dig(document, "spec.type", "")).lower()
    if kind == "service" and service_type in {"nodeport", "loadbalancer"}:
        indicators.append({"file": name, "signal": f"externally exposed service type {service_type}"})
    return indicators


async def _container_review(ctx: ScanContext) -> Dict[str, Any]:
    cached = ctx.recon.get("infrastructure_containers")
    if isinstance(cached, dict):
        return cached
    cfg = _cfg(ctx)
    paths = [str(item) for item in list(getattr(cfg, "container_manifests", []) or []) if str(item).strip()]
    indicators: List[Dict[str, Any]] = []
    reviewed: List[str] = []
    for source in paths[: int(getattr(cfg, "max_assets", 100) or 100)]:
        try:
            document = read_structured_file(source, label="container manifest")
        except ValueError as exc:
            ctx.record_error("infrastructure_containers", exc, kind="container_manifest")
            continue
        reviewed.append(redact_text(Path(source).name, limit=120))
        indicators.extend(_manifest_indicators(Path(source).name, document))
    artifact = write_artifact(ctx, "container_manifests", {
        "manifest_count": len(reviewed),
        "reviewed_files": reviewed,
        "indicators": indicators[:50],
        "note": "Read only from explicitly supplied local manifests; no cluster API was called.",
    }, description="Redacted container/Kubernetes manifest review")
    result = {"indicators": indicators, "reviewed": reviewed, "refs": artifact_refs(artifact), "paths": paths}
    ctx.recon["infrastructure_containers"] = result
    return result


@register("infrastructure_container_manifests", 140,
          "Container and Kubernetes manifest exposure review",
          needs=("infrastructure", "infrastructure_authorization", "container_manifests"), safety="P")
async def infrastructure_container_manifests(ctx: ScanContext) -> List[Dict[str, Any]]:
    review = await _container_review(ctx)
    if not review.get("indicators"):
        return []
    return [infra_finding(
        check_id="infrastructure_container_manifests",
        checklist_id=140,
        finding_type="infra_container_manifest",
        name="Container/Kubernetes manifest indicator requires review",
        description=(
            f"{len(review['indicators'])} hardened-baseline indicator(s) were found in "
            f"{len(review.get('reviewed', []))} explicitly supplied manifest(s)."
        ),
        category="container_posture",
        severity="medium",
        url=ctx.target,
        evidence_refs=artifact_refs(*review.get("refs", [])),
        indicator_count=len(review["indicators"]),
        indicators=[dict(item) for item in review["indicators"][:20]],
        unvalidated_manifest_review=True,
    )]


@register("infrastructure_trivy", 141, "Trivy container/IaC configuration review (optional)",
          needs=("infrastructure", "infrastructure_authorization", "container_manifests",
                 "tool:trivy"), safety="A")
async def infrastructure_trivy(ctx: ScanContext) -> List[Dict[str, Any]]:
    review = await _container_review(ctx)
    sources = list(review.get("paths") or [])
    if not sources and _cfg(ctx) and getattr(_cfg(ctx), "cloud_config", ""):
        sources = [str(getattr(_cfg(ctx), "cloud_config"))]
    if not sources:
        ctx.record_skip("infrastructure_trivy", "no local container/IaC path was supplied")
        return []
    if not ctx.tools.available("trivy"):
        ctx.record_skip("infrastructure_trivy", f"trivy is unavailable ({ctx.tools.missing_hint('trivy')})")
        return []
    cfg = _cfg(ctx)
    try:
        result = await asyncio.to_thread(
            ctx.tools.run, "trivy", ["config", "--quiet", *sources[:20]],
            timeout=int(getattr(cfg, "tool_timeout", 180) or 180),
        )
    except Exception as exc:
        ctx.record_error("infrastructure_trivy", exc, kind="tool_error")
        return []
    if result.error:
        ctx.record_error("infrastructure_trivy", result.error, kind="tool_error")
    return [infra_finding(
        check_id="infrastructure_trivy",
        checklist_id=141,
        finding_type="infra_trivy_review",
        name="Trivy configuration output requires manual verification",
        description=(
            "Trivy configuration output was preserved through the tool registry. "
            "Unvalidated tool text is review material only; a security status is "
            "not inferred from it."
        ),
        category="infrastructure_tool",
        severity="medium",
        url=ctx.target,
        evidence_refs=artifact_refs(result.artifact if isinstance(result.artifact, dict) else None),
        tool="trivy",
        output_bytes=len(result.output or ""),
        returncode=result.returncode,
        timed_out=result.timed_out,
        unvalidated_tool_output=True,
    )]


@register("infrastructure_secrets", 142, "Secrets and configuration exposure review",
          needs=("infrastructure", "infrastructure_authorization", "source_dir"), safety="P")
async def infrastructure_secrets(ctx: ScanContext) -> List[Dict[str, Any]]:
    source_dir = ctx.source_dir()
    if source_dir is None:
        ctx.record_skip("infrastructure_secrets", "no authorized source/config directory was supplied")
        return []
    cfg = _cfg(ctx)
    indicators: List[Dict[str, Any]] = []
    refs: List[Optional[Dict[str, str]]] = []
    tool = "scanner"
    if ctx.tools.available("gitleaks"):
        tool = "gitleaks"
        try:
            result = await asyncio.to_thread(
                ctx.tools.run, "gitleaks",
                ["detect", "--source", str(source_dir), "--no-git", "--redact", "--verbose"],
                timeout=int(getattr(cfg, "tool_timeout", 180) or 180),
            )
        except Exception as exc:
            ctx.record_error("infrastructure_secrets", exc, kind="tool_error")
            return []
        if result.error:
            ctx.record_error("infrastructure_secrets", result.error, kind="tool_error")
        indicators = [{"rule": "gitleaks", "indicator_count": len((result.output or "").splitlines())}]
        refs.append(result.artifact if isinstance(result.artifact, dict) else None)
    else:
        indicators = scan_local_secrets(source_dir)
        refs.append(write_artifact(ctx, "config_secret_review", {
            "indicators": indicators,
            "note": "Only file names, line numbers and rule names are stored; no matched value is recorded.",
        }, description="Redacted infrastructure secret indicator review"))
    if not indicators:
        return []
    return [infra_finding(
        check_id="infrastructure_secrets",
        checklist_id=142,
        finding_type="infra_config_secret",
        name="Infrastructure secret/config indicator requires owner review",
        description=(
            f"{len(indicators)} redacted secret indicator(s) were observed in the authorized "
            "configuration tree. No matched value is stored in evidence or reports."
        ),
        category="infrastructure_secret",
        severity="high",
        url=ctx.target,
        evidence_refs=artifact_refs(*refs),
        tool=tool,
        indicator_count=len(indicators),
        indicators=[dict(item) for item in indicators[:20]],
        values_recorded=False,
    )]


@register("infrastructure_nuclei", 143, "Nuclei infrastructure template review (optional)",
          needs=("infrastructure", "infrastructure_authorization", "infrastructure_ready",
                 "infrastructure_nuclei", "tool:nuclei"), safety="A")
async def infrastructure_nuclei(ctx: ScanContext) -> List[Dict[str, Any]]:
    if not ctx.allowed(ctx.target):
        ctx.record_skip("infrastructure_nuclei", "target is outside the authorized scope")
        return []
    cached = ctx.recon.get("infrastructure_nuclei_findings")
    if isinstance(cached, list):
        raw_findings = cached
    else:
        from scanner.engine.nuclei_wrapper import run_nuclei as run_nuclei_engine
        cfg = _cfg(ctx)
        raw_findings = await run_nuclei_engine(
            ctx.target,
            list(getattr(cfg, "nuclei_tags", []) or ["exposure", "misconfiguration"])[:2],
            ["info", "low", "medium", "high"],
            ctx.rate_limiter,
            custom_templates=None,
            headers=None,
            timeout=int(getattr(cfg, "tool_timeout", 180) or 180),
            ctx=ctx,
            use_custom_templates=False,
        )
        ctx.recon["infrastructure_nuclei_findings"] = list(raw_findings or [])

    ref: Optional[Dict[str, str]] = None
    if ctx.evidence is not None:
        for relative in reversed(list(getattr(ctx, "tool_artifacts", []) or [])):
            if "nuclei" not in Path(relative).name.lower():
                continue
            path = ctx.evidence.base / relative
            if path.is_file():
                ref = {
                    "path": str(path), "relative_path": relative, "file_name": path.name,
                    "kind": "tool", "description": "Nuclei infrastructure template output",
                }
                break

    findings: List[Dict[str, Any]] = []
    for raw in raw_findings[:50]:
        if not isinstance(raw, dict):
            continue
        finding = dict(raw)
        finding.update({
            "check_id": "infrastructure_nuclei",
            "checklist_id": 143,
            "category": "infrastructure_tool",
            "validation_status": NEEDS_MANUAL_VERIFICATION,
            "description": redact_text(str(finding.get("description") or ""), limit=700),
            "evidence_refs": artifact_refs(ref),
            "tool": "nuclei",
            "unvalidated_tool_output": True,
            "curated_tags": list(getattr(_cfg(ctx), "nuclei_tags", []) or []),
        })
        findings.append(finding)
    return findings
