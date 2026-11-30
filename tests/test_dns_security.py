"""v1.2.1 DNS/domain security tests — offline only, mocked tool outputs."""

import json
import tempfile
import unittest
from pathlib import Path

from scanner.checks import CHECKS, all_checks, load_modules, run_check
from scanner.checklist import SKIPPED
from scanner.config import DnsConfig, ScanConfig, ScanProfile, ScopeRules
from scanner.context import ScanContext
from scanner.dns.axfr import (
    attempt_axfr, extract_authoritative_ns, parse_axfr_output,
)
from scanner.dns.email import dkim_findings, dmarc_findings, spf_findings
from scanner.dns.records import (
    DnsRecord, RecordSet, normalize_domain, registrable_domain,
)
from scanner.dns.scope import filter_authorized, is_authorized_domain
from scanner.dns.security import (
    authoritative_ns_findings, dangling_record_findings, dnssec_findings,
)
from scanner.dns.tools import (
    parse_amass_output, parse_dnsenum_output, parse_dnsrecon_output,
    parse_subfinder_output,
)
from scanner.engagement import Engagement
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.store import EvidenceStore
from scanner.tools.registry import SPECS, ToolRegistry, ToolResult
from scanner.validation import enrich_findings
from scanner.validation.status import (
    CONFIRMED, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
)

TARGET = "http://127.0.0.1:8765"

DNSRECON_OUTPUT = """\
example.com.\t3600\tIN\tNS\tns1.example.com.
example.com.\t3600\tIN\tNS\tns2.example.com.
example.com.\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600
www.example.com.\t3600\tIN\tA\t192.0.2.10
example.com.\t3600\tIN\tTXT\t"v=spf1 include:_spf.example.com -all"
_dmarc.example.com.\t3600\tIN\tTXT\t"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
s1._domainkey.example.com.\t3600\tIN\tTXT\t"v=DKIM1; k=rsa; p=MIGfMA0"
example.com.\t3600\tIN\tDNSKEY\t257 3 8 AwEAAabc
dev.example.com.\t3600\tIN\tCNAME\tunclaimed.github.io.
"""

DNSENUM_OUTPUT = """\
Host                    Type    Class   TTL     Address
www.example.com.        A       IN      3600    192.0.2.10
mail.example.com.       MX      IN      3600    10 mail.example.com.
"""

SUBFINDER_OUTPUT = """\
www.example.com
api.example.com
admin.example.com
"""

AMASS_OUTPUT = """\
{"name": "www.example.com"}
{"name": "dev.example.com"}
{"name": "external.thirdparty.test"}
"""

AXFR_SUCCESS_OUTPUT = """\
; <<>> DiG 9.16.1 <<>> AXFR @ns1.example.com example.com
;; XFR size: 4 records
example.com.\t\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600
example.com.\t\t3600\tIN\tNS\tns1.example.com.
www.example.com.\t3600\tIN\tA\t192.0.2.10
example.com.\t\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600
"""

AXFR_PARTIAL_OUTPUT = """\
; <<>> DiG 9.16.1 <<>> AXFR @ns1.example.com example.com
;; XFR size: 4 records
example.com.\t\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600
example.com.\t\t3600\tIN\tNS\tns1.example.com.
www.example.com.\t3600\tIN\tA\t192.0.2.10
"""

AXFR_MISMATCHED_SOA_OUTPUT = """\
; <<>> DiG 9.16.1 <<>> AXFR @ns1.example.com example.com
;; XFR size: 4 records
example.com.\t\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600
example.com.\t\t3600\tIN\tNS\tns1.example.com.
www.example.com.\t3600\tIN\tA\t192.0.2.10
example.com.\t\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 2 7200 3600 1209600 3600
"""

AXFR_REFUSED_OUTPUT = """\
; <<>> DiG 9.16.1 <<>> AXFR @ns1.example.com example.com
; Transfer failed.
;; communications error to 192.0.2.1#53: connection refused
"""


def make_engagement(*, authorized=True, in_scope=None, out_of_scope=None,
                    selectors=None):
    raw = {
        "name": "dns-test",
        "dns_scan_authorization": authorized,
        "scope": {
            "in_scope": in_scope if in_scope is not None else [
                "example.com", "*.example.com", "ns1.example.com", "ns2.example.com",
            ],
            "out_of_scope": out_of_scope or [],
        },
    }
    if selectors:
        raw["dkim_selectors"] = selectors
    return Engagement(raw=raw, name="dns-test")


class FakeTools:
    """Tool registry stub that writes real evidence artifacts."""

    def __init__(self, outputs=None, missing=()):
        self.outputs = dict(outputs or {})
        self.missing = set(missing)
        self.calls = []

    def available(self, name):
        return name not in self.missing and name in self.outputs

    def missing_hint(self, name):
        return f"install {name} (test hint)"

    def version(self, name):
        return f"{name} 1.0-test"

    def bind_context(self, context):
        pass

    def run(self, name, args, timeout=None, context=None, input_text=None):
        self.calls.append((name, list(args)))
        output = self.outputs.get(name, "")
        if isinstance(output, list):
            output = output.pop(0) if output else ""
        result = ToolResult(name, True, stdout=output, returncode=0,
                            version=self.version(name))
        if context is not None and getattr(context, "evidence", None):
            ref = context.evidence.write_tool_run(
                name, command=[name, *args], started_at="2026-01-01T00:00:00+00:00",
                finished_at="2026-01-01T00:00:01+00:00", duration_ms=1000,
                returncode=0, timed_out=False, version=result.version,
                stdout=output, stderr="",
            )
            if ref:
                result.artifact = ref
                context.tool_artifacts.append(ref["relative_path"])
                context.record_tool_run({
                    "tool": name, "version": result.version, "artifact": ref["relative_path"],
                })
        return result


class OfflineDnsTests(unittest.TestCase):
    def test_tldextract_uses_bundled_snapshot_only(self):
        from scanner.dns.records import _extract, registrable_domain

        self.assertEqual(tuple(_extract.suffix_list_urls), ())
        self.assertTrue(_extract.fallback_to_snapshot)
        self.assertEqual(registrable_domain("www.example.com"), "example.com")


class ParserTests(unittest.TestCase):
    def test_normalize_and_registrable_domain(self):
        self.assertEqual(normalize_domain("WWW.Example.COM."), "www.example.com")
        self.assertEqual(normalize_domain("https://example.com/path"), "example.com")
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")

    def test_generic_record_deduplication(self):
        records = RecordSet()
        first = DnsRecord("example.com", "A", "192.0.2.1", source="dnsrecon")
        duplicate = DnsRecord("EXAMPLE.COM.", "a", "192.0.2.1", source="dnsenum")
        different = DnsRecord("example.com", "A", "192.0.2.2", source="dnsrecon")
        self.assertTrue(records.add(first))
        self.assertFalse(records.add(duplicate))
        self.assertTrue(records.add(different))
        self.assertEqual(len(records.records), 2)
        self.assertEqual(records.by_type("A")[0].value, "192.0.2.1")

    def test_dnsrecon_text_and_json(self):
        parsed = parse_dnsrecon_output(DNSRECON_OUTPUT)
        self.assertTrue(parsed.by_type("NS"))
        self.assertTrue(parsed.by_type("TXT"))
        self.assertTrue(parsed.by_type("DNSKEY"))
        json_line = json.dumps({
            "type": "A", "name": "json.example.com", "address": "192.0.2.55", "ttl": 60,
        })
        parsed.extend(parse_dnsrecon_output(json_line).records)
        self.assertIn("192.0.2.55", parsed.values("A"))

    def test_dnsenum_output(self):
        parsed = parse_dnsenum_output(DNSENUM_OUTPUT)
        self.assertIn("192.0.2.10", parsed.values("A"))
        self.assertEqual(parsed.by_type("MX")[0].priority, 10)

    def test_subfinder_and_amass_dedup(self):
        subfinder = parse_subfinder_output(SUBFINDER_OUTPUT)
        amass = parse_amass_output(AMASS_OUTPUT)
        self.assertEqual(subfinder, ["admin.example.com", "api.example.com", "www.example.com"])
        self.assertEqual(amass, ["dev.example.com", "external.thirdparty.test", "www.example.com"])
        grouped = {"www.example.com": ["subfinder"]}
        for name, source in [(n, "amass") for n in amass]:
            grouped.setdefault(name, []).append(source)
        self.assertIn("amass", grouped["www.example.com"])

    def test_malformed_lines_are_ignored(self):
        records = parse_dnsrecon_output("garbage\n{bad json\n")
        self.assertEqual(records.records, [])


class AxfrTests(unittest.TestCase):
    def test_authoritative_ns_discovery(self):
        records = parse_dnsrecon_output(DNSRECON_OUTPUT)
        nameservers = extract_authoritative_ns(records, "example.com")
        self.assertEqual(nameservers, ["ns1.example.com", "ns2.example.com"])

    def test_successful_transfer_with_real_records_is_confirmed(self):
        status, records = parse_axfr_output(AXFR_SUCCESS_OUTPUT, domain="example.com")
        self.assertEqual(status, "SUCCESS")
        self.assertGreaterEqual(len(records.records), 2)

        attempt = attempt_axfr(
            "example.com", "ns1.example.com", engagement=make_engagement(),
            resolver=lambda d, ns, t: (0, AXFR_SUCCESS_OUTPUT, ""),
        )
        self.assertEqual(attempt.status, "SUCCESS")
        self.assertTrue(attempt.confirmed)
        self.assertTrue(attempt.records)
        self.assertTrue(attempt.complete)

    def test_partial_transfer_is_not_confirmed(self):
        status, records = parse_axfr_output(AXFR_PARTIAL_OUTPUT, domain="example.com")
        self.assertEqual(status, "PARTIAL")
        self.assertTrue(records.records)
        attempt = attempt_axfr(
            "example.com", "ns1.example.com", engagement=make_engagement(),
            resolver=lambda d, ns, t: (0, AXFR_PARTIAL_OUTPUT, ""),
        )
        self.assertEqual(attempt.status, "PARTIAL")
        self.assertFalse(attempt.complete)
        self.assertFalse(attempt.confirmed)

    def test_mismatched_soa_boundaries_are_not_confirmed(self):
        status, _ = parse_axfr_output(AXFR_MISMATCHED_SOA_OUTPUT, domain="example.com")
        self.assertEqual(status, "PARTIAL")
        attempt = attempt_axfr(
            "example.com", "ns1.example.com", engagement=make_engagement(),
            resolver=lambda d, ns, t: (0, AXFR_MISMATCHED_SOA_OUTPUT, ""),
        )
        self.assertFalse(attempt.confirmed)

    def test_refused_transfer_is_not_confirmed(self):
        status, records = parse_axfr_output(AXFR_REFUSED_OUTPUT, domain="example.com")
        self.assertEqual(status, "REFUSED")
        attempt = attempt_axfr(
            "example.com", "ns1.example.com", engagement=make_engagement(),
            resolver=lambda d, ns, t: (9, AXFR_REFUSED_OUTPUT, ""),
        )
        self.assertEqual(attempt.status, "REFUSED")
        self.assertFalse(attempt.confirmed)

    def test_timeout_is_not_confirmed(self):
        def timeout_resolver(domain, ns, timeout):
            import subprocess
            raise subprocess.TimeoutExpired("dig", timeout)

        attempt = attempt_axfr(
            "example.com", "ns1.example.com", engagement=make_engagement(),
            resolver=timeout_resolver,
        )
        self.assertEqual(attempt.status, "TIMEOUT")
        self.assertFalse(attempt.confirmed)
        self.assertEqual(attempt.records, [])

    def test_out_of_scope_nameserver_rejected(self):
        self.assertFalse(is_authorized_domain("ns.attacker.test", make_engagement()))
        attempt = attempt_axfr(
            "example.com", "ns.attacker.test", engagement=make_engagement(),
            resolver=lambda *a: (0, AXFR_SUCCESS_OUTPUT, ""),
        )
        self.assertEqual(attempt.status, "OUT_OF_SCOPE")
        self.assertFalse(attempt.authorized)
        self.assertFalse(attempt.confirmed)


class SecurityFindingTests(unittest.TestCase):
    def setUp(self):
        self.records = parse_dnsrecon_output(DNSRECON_OUTPUT)

    def test_dnssec_records_are_review_only_not_validation(self):
        findings = dnssec_findings(self.records, "example.com")
        types = [f["type"] for f in findings]
        self.assertIn("dnssec_info", types)
        self.assertIn("dnssec_signatures", types)
        for finding in findings:
            self.assertNotEqual(finding["validation_status"], CONFIRMED)
            self.assertFalse(finding["cryptographic_validation"])
            text = (finding["name"] + " " + finding["description"]).lower()
            self.assertNotIn("validated", text)
            self.assertNotIn("validated chain", text)

    def test_spf_dmarc_dkim(self):
        spf = spf_findings(self.records, "example.com")
        dmarc = dmarc_findings(self.records, "example.com")
        dkim = dkim_findings(self.records, "example.com", selectors=["s1"])
        self.assertIn("spf_present", [f["type"] for f in spf])
        self.assertIn("dmarc_present", [f["type"] for f in dmarc])
        self.assertIn("dkim_present", [f["type"] for f in dkim])

        permissive = parse_dnsrecon_output(
            'example.com. 60 IN TXT "v=spf1 +all"'
        )
        self.assertIn("spf_permissive", [f["type"] for f in spf_findings(permissive, "example.com")])
        no_dmarc = dmarc_findings(RecordSet(), "example.com")
        self.assertEqual(no_dmarc[0]["validation_status"], NEEDS_MANUAL_VERIFICATION)

    def test_dkim_never_guessed(self):
        findings = dkim_findings(self.records, "example.com")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "dkim_unavailable")
        self.assertEqual(findings[0]["validation_status"], NOT_TESTED)
        self.assertEqual(findings[0]["confidence"], 0)

    def test_dangling_cname_is_manual(self):
        findings = dangling_record_findings(self.records, "example.com")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "dns_dangling_cname")
        self.assertEqual(findings[0]["validation_status"], NEEDS_MANUAL_VERIFICATION)
        self.assertNotEqual(findings[0]["validation_status"], CONFIRMED)
        self.assertIn("unclaimed.github.io", findings[0]["name"])

    def test_authoritative_ns_misconfiguration(self):
        records = RecordSet()
        records.extend(parse_dnsrecon_output(
            "example.com. 60 IN NS ns1.example.com.\n"
            "ns1.example.com. 60 IN CNAME alias.example.net.\n"
        ).records)
        findings = authoritative_ns_findings(records, "example.com")
        types = [f["type"] for f in findings]
        self.assertIn("dns_single_ns", types)
        self.assertIn("dns_ns_cname", types)

    def test_scope_filters_discovered_domains(self):
        engagement = make_engagement()
        allowed = filter_authorized(
            ["www.example.com", "external.thirdparty.test"], engagement
        )
        self.assertEqual(allowed, ["www.example.com"])
        self.assertFalse(is_authorized_domain("example.com", None))


class CheckIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def make_ctx(self, *, authorized=True, axfr=False, missing=(), selectors=None,
                 engagements=None, domain="example.com"):
        config = ScanConfig(
            TARGET, ScanProfile.get("dns"),
            dns=DnsConfig(
                enabled=True, domains=[domain], timeout=30,
                axfr=axfr, dkim_selectors=selectors or [],
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            pass
        store = EvidenceStore(Path(tempfile.mkdtemp()), "dns-test")
        outputs = {
            "dnsrecon": DNSRECON_OUTPUT,
            "dnsenum": DNSENUM_OUTPUT,
            "subfinder": SUBFINDER_OUTPUT,
            "amass": AMASS_OUTPUT,
            "dig": AXFR_SUCCESS_OUTPUT,
        }
        ctx = ScanContext(
            config=config, rate_limiter=RateLimiter(1000),
            engagement=make_engagement(authorized=authorized, selectors=selectors),
            evidence=store, scan_id="dns-scan",
        )
        ctx.tools = FakeTools(outputs, missing=missing)
        return ctx

    async def test_gate_matrix(self):
        load_modules()
        for check_id in ("dns_record_enumeration", "dns_subdomain_discovery",
                         "dns_security_review", "dns_email_security"):
            ctx = self.make_ctx(authorized=False)
            self.assertFalse(CHECKS[check_id].applicability(ctx)[0])
            ctx = self.make_ctx(authorized=True)
            self.assertTrue(CHECKS[check_id].applicability(ctx)[0])
        ctx = self.make_ctx(authorized=True, axfr=False)
        self.assertFalse(CHECKS["dns_zone_transfer"].applicability(ctx)[0])
        ctx = self.make_ctx(authorized=True, axfr=True)
        self.assertTrue(CHECKS["dns_zone_transfer"].applicability(ctx)[0])

    async def test_enumeration_and_subdomain_checks(self):
        load_modules()
        ctx = self.make_ctx()
        for check_id in ("dns_record_enumeration", "dns_subdomain_discovery"):
            status = await run_check(ctx, CHECKS[check_id])
            self.assertNotEqual(status, SKIPPED)
        self.assertIn("dns_records", ctx.recon)
        self.assertIn("subdomains", ctx.recon)
        self.assertIn("www.example.com", ctx.recon["subdomains"])
        self.assertNotIn("external.thirdparty.test", ctx.recon["subdomains"])
        self.assertIn("subfinder", ctx.recon["subdomain_sources"]["www.example.com"])
        self.assertTrue(ctx.tool_runs)
        self.assertGreaterEqual(len(ctx.findings), 2)

    async def test_axfr_check_confirms_only_real_transfer(self):
        load_modules()
        ctx = self.make_ctx(axfr=True)
        await run_check(ctx, CHECKS["dns_record_enumeration"])
        status = await run_check(ctx, CHECKS["dns_zone_transfer"])
        self.assertNotEqual(status, SKIPPED)
        confirmed = [f for f in ctx.findings if f["type"] == "axfr_success"]
        self.assertEqual(len(confirmed), 2)  # ns1 and ns2 both authorized
        for finding in confirmed:
            self.assertTrue(finding["confirmed_evidence"])
            self.assertTrue(finding["evidence_refs"])
            self.assertTrue(finding["cwe"])

    async def test_axfr_refused_not_confirmed(self):
        load_modules()
        ctx = self.make_ctx(axfr=True)
        ctx.tools.outputs["dig"] = AXFR_REFUSED_OUTPUT
        await run_check(ctx, CHECKS["dns_record_enumeration"])
        await run_check(ctx, CHECKS["dns_zone_transfer"])
        self.assertFalse([f for f in ctx.findings if f["type"] == "axfr_success"])

    async def test_dns_security_and_email_checks(self):
        load_modules()
        ctx = self.make_ctx(selectors=["s1"])
        await run_check(ctx, CHECKS["dns_record_enumeration"])
        for check_id in ("dns_security_review", "dns_email_security"):
            await run_check(ctx, CHECKS[check_id])
        types = {f["type"] for f in ctx.findings}
        self.assertIn("dnssec_info", types)
        self.assertIn("dns_dangling_cname", types)
        self.assertIn("dkim_present", types)
        self.assertIn("spf_present", types)
        self.assertIn("dmarc_present", types)
        for finding in ctx.findings:
            self.assertEqual(finding["category"], "dns")
            self.assertIn("tool_version", finding)

    async def test_dnsenum_is_never_invoked_and_axfr_is_dedicated(self):
        load_modules()
        # --dns-axfr is enabled, yet ordinary enumeration must stay AXFR-free.
        ctx = self.make_ctx(axfr=True)
        await run_check(ctx, CHECKS["dns_record_enumeration"])
        names = [name for name, _ in ctx.tools.calls]
        self.assertEqual(names, ["dnsrecon"])
        self.assertNotIn("dnsenum", names)
        for _, args in ctx.tools.calls:
            self.assertFalse(
                any(arg in ("-a", "-z", "axfr", "AXFR") for arg in args),
                f"AXFR flag leaked into enumeration: {args}",
            )
        await run_check(ctx, CHECKS["dns_zone_transfer"])
        dig_calls = [args for name, args in ctx.tools.calls if name == "dig"]
        self.assertTrue(dig_calls)
        self.assertTrue(all(args[0] == "AXFR" for args in dig_calls))

    async def test_missing_tools_are_skipped_not_passed(self):
        load_modules()
        ctx = self.make_ctx(missing={"dnsrecon", "subfinder", "amass"})
        for check_id in ("dns_record_enumeration", "dns_subdomain_discovery"):
            await run_check(ctx, CHECKS[check_id])
        self.assertTrue(ctx.skipped)
        self.assertFalse(ctx.findings)

    async def test_evidence_capture_and_redaction(self):
        load_modules()
        secret = "Bearer abcdefghijklmnopqrstuvwxyz"
        ctx = self.make_ctx()
        ctx.tools.outputs["dnsrecon"] = DNSRECON_OUTPUT + f"\nAuthorization: {secret}\n"
        await run_check(ctx, CHECKS["dns_record_enumeration"])
        self.assertTrue(ctx.tool_runs)
        paths = [ref["artifact"] for ref in ctx.tool_runs if ref.get("artifact")]
        self.assertTrue(paths)
        artifacts = [Path(ctx.evidence.base) / path for path in paths]
        self.assertTrue(all(path.is_file() for path in artifacts))
        text = "".join(path.read_text(encoding="utf-8") for path in artifacts)
        self.assertNotIn(secret, text)
        self.assertIn("[REDACTED]", text)


class ValidationAndCliTests(unittest.TestCase):
    def test_axfr_enrichment_never_auto_confirms(self):
        config = ScanConfig(TARGET, ScanProfile.get("dns"))
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp), "dns-validation")
            ctx = ScanContext(
                config=config, rate_limiter=RateLimiter(100),
                engagement=make_engagement(), evidence=store,
            )
            weak = [{
                "type": "dns_dangling_cname", "name": "potential takeover",
                "severity": "medium", "url": "dev.example.com",
                "description": "CNAME to external provider", "category": "dns",
            }]
            enriched = enrich_findings(weak, ctx, "scan-dns", config)
            self.assertNotEqual(enriched[0]["validation_status"], CONFIRMED)
            self.assertEqual(enriched[0]["validation_status"], NEEDS_MANUAL_VERIFICATION)
            self.assertEqual(enriched[0]["category"], "dns")

    def test_checklist_ids_added_without_changing_original(self):
        from scanner.checklist import ITEMS
        self.assertEqual(sorted(ITEMS)[:100], list(range(1, 101)))
        self.assertGreaterEqual(len(ITEMS), 105)
        for item_id in range(101, 106):
            self.assertIn(item_id, ITEMS)
        self.assertEqual(all_checks()[0].checklist_id, 1)

    def test_dnsenum_tool_is_not_registered(self):
        self.assertNotIn("dnsenum", SPECS)
        with self.assertRaises(ValueError):
            ToolRegistry().require("dnsenum")

    def test_cli_dns_flags(self):
        from scan import build_parser
        args = build_parser().parse_args([
            "-t", TARGET, "-p", "dns", "--dns-domain", "example.com",
            "--dns-timeout", "45", "--dns-max-results", "50",
            "--dns-axfr", "--dns-dkim-selector", "s1",
        ])
        self.assertEqual(args.profile, "dns")
        self.assertEqual(args.dns_domain, ["example.com"])
        self.assertEqual(args.dns_timeout, 45)
        self.assertEqual(args.dns_max_results, 50)
        self.assertTrue(args.dns_axfr)
        self.assertEqual(args.dns_dkim_selector, ["s1"])


if __name__ == "__main__":
    unittest.main()
