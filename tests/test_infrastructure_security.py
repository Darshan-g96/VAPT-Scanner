"""v1.5.0 infrastructure/cloud security tests — fully offline with mocks/fixtures."""

import asyncio
import json
import sys
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scan import build_infrastructure_config, build_parser, check_timeout_for  # noqa: E402
from scanner.checklist import load_checklist  # noqa: E402
from scanner.checks import CHECKS, all_checks, load_modules  # noqa: E402
from scanner.checks import infrastructure as infra_checks  # noqa: E402
from scanner.config import InfrastructureConfig, ScanConfig, ScanProfile, ScopeRules  # noqa: E402
from scanner.context import ScanContext  # noqa: E402
from scanner.engagement import Engagement  # noqa: E402
from scanner.evidence.redaction import redact_text  # noqa: E402
from scanner.evidence.store import EvidenceStore  # noqa: E402
from scanner.infrastructure.review import read_structured_file  # noqa: E402
from scanner.nmap.parser import HostResult, PortResult, ScanResult  # noqa: E402
from scanner.nmap.runner import NmapOutput  # noqa: E402
from scanner.report.csv_report import write_csv_report  # noqa: E402
from scanner.report.html_report import write_html_report  # noqa: E402
from scanner.tools.registry import ToolResult  # noqa: E402
from scanner.validation import enrich_findings  # noqa: E402
from scanner.validation.status import NEEDS_MANUAL_VERIFICATION, NOT_TESTED  # noqa: E402

TARGET = "http://127.0.0.1:8765"
SECRET = "SUPERSECRETVALUE123"
AWS_KEY = "AKIA1234567890ABCDEF"


class NoWaitLimiter:
    async def acquire_async(self):
        return None


class FakeTools:
    """Minimal offline tool registry that writes real evidence artifacts."""

    def __init__(self, ctx, *, names=(), stdout=""):
        self.ctx = ctx
        self.names = set(names)
        self.stdout = stdout
        self.calls = []
        if stdout:
            ref = ctx.evidence.write_tool_run(
                "fake_tool",
                command=["fake-tool"],
                started_at="2026-01-01T00:00:00+00:00",
                finished_at="2026-01-01T00:00:01+00:00",
                duration_ms=1000,
                returncode=0,
                timed_out=False,
                version="test",
                stdout=stdout,
                stderr="",
            )
            if ref:
                ctx.tool_artifacts.append(ref["relative_path"])
            self.artifact = ref
        else:
            self.artifact = None

    def available(self, name):
        return name in self.names

    def missing_hint(self, name):
        return f"install {name}"

    def run(self, name, args, *, timeout=None):
        self.calls.append({"name": name, "args": list(args), "timeout": timeout})
        return ToolResult(
            tool=name,
            ok=True,
            stdout=self.stdout,
            returncode=0,
            command=list(args),
            artifact=dict(self.artifact or {}),
        )


def make_ctx(root, *, infra=None, tools=(), raw=None, scope_allowed=True):
    """Create an authorized infrastructure context without any live network."""
    window = f"{date.today() - timedelta(days=1)}..{date.today() + timedelta(days=1)}"
    cloud_path = Path(root) / "cloud.json"
    if not cloud_path.exists():
        cloud_path.write_text("{}", encoding="utf-8")
    infra_cfg = infra or InfrastructureConfig(
        enabled=True,
        targets=["127.0.0.1"],
        ports="22,3306,5432",
        timeout=60,
        rate_limit=5,
        cloud_config=str(cloud_path),
        tool_timeout=30,
    )
    config = ScanConfig(
        target=TARGET,
        profile=ScanProfile.get("infrastructure"),
        check_timeout=30,
        infrastructure=infra_cfg,
    )
    config.scope = ScopeRules(
        target=TARGET,
        in_scope=[TARGET, TARGET + "/*", "127.0.0.1"] if scope_allowed else ["http://example.invalid/*"],
        out_of_scope=[],
        source="test-scope",
    )
    engagement_raw = {
        "infrastructure_scan_authorization": True,
        "network_scan_authorization": True,
        "cloud_scan_authorization": True,
        "cloud_accounts": ["111122223333"],
        "scope": {"in_scope": [TARGET, TARGET + "/*", "127.0.0.1"]},
        "testing_window": window,
    }
    if raw:
        engagement_raw.update(raw)
    engagement = Engagement(
        raw=engagement_raw,
        testing_window=window,
        roles={"owner": {"token": "owner-token"}},
    )
    evidence = EvidenceStore(Path(root) / "evidence", "infra-unit")
    ctx = ScanContext(
        config=config,
        rate_limiter=NoWaitLimiter(),
        engagement=engagement,
        evidence=evidence,
        scan_id="infra-unit",
    )
    ctx.tools = FakeTools(ctx, names=tools)
    return ctx


def enrich(ctx, findings):
    return enrich_findings(list(findings), ctx, ctx.scan_id, ctx.config)


def run(coro):
    return asyncio.run(coro)


def deny_network(*args, **kwargs):
    raise AssertionError("network access attempted during an offline infrastructure test")


class RegistryAndConfigTests(unittest.TestCase):
    def test_v150_checklist_and_registry_are_additive(self):
        items = load_checklist()
        self.assertEqual(sorted(items), list(range(1, 144)))
        for item_id in range(110, 124):
            self.assertIn(item_id, items)
            self.assertEqual(items[item_id].module, "api")
        for item_id in range(124, 144):
            self.assertIn(item_id, items)
            self.assertEqual(items[item_id].module, "infrastructure")
        load_modules()
        for item_id in range(124, 144):
            self.assertTrue(any(check.checklist_id == item_id for check in CHECKS.values()))
        self.assertGreaterEqual(len(all_checks()), 103 + 14 + 20)

    def test_checklist_file_titles_match_embedded_items(self):
        items = load_checklist()
        lines = (ROOT / "checklist.txt").read_text(encoding="utf-8").splitlines()
        titles = {}
        for line in lines:
            if "\t" not in line:
                continue
            number, title = line.split("\t", 1)
            if number.isdigit():
                titles[int(number)] = title.strip()
        for item_id in range(124, 144):
            self.assertEqual(items[item_id].title, titles[item_id])

    def test_infrastructure_config_defaults_and_curated_tags(self):
        cfg = InfrastructureConfig()
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.ports, "1-1000")
        self.assertEqual(cfg.nuclei_tags, ["exposure", "misconfiguration"])
        for forbidden in ("dos", "exploit", "brute", "fuzz"):
            with self.assertRaises(ValueError):
                InfrastructureConfig(nuclei_tags=[forbidden])
        with self.assertRaises(ValueError):
            InfrastructureConfig(ports="1-1000; --open")
        profile = ScanProfile.get("infrastructure")
        self.assertEqual(profile.checklist_modules, ["infrastructure"])
        self.assertFalse(profile.run_nuclei)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vapt-infra-gates-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, check_id):
        load_modules()
        return CHECKS[check_id]

    def test_infrastructure_activation_gate(self):
        ctx = make_ctx(self.root)
        ctx.config.infrastructure.enabled = False
        applicable, reason = self.check("infrastructure_inventory").applicability(ctx)
        self.assertFalse(applicable)
        self.assertIn("--infrastructure", reason)

    def test_authorization_window_and_scope_gates(self):
        checks = [
            "infrastructure_inventory", "infrastructure_aws_storage",
            "infrastructure_nuclei", "infrastructure_tls_protocol",
        ]
        ctx = make_ctx(self.root)
        ctx.engagement.raw["infrastructure_scan_authorization"] = False
        for check_id in checks:
            self.assertFalse(self.check(check_id).applicability(ctx)[0])
        ctx = make_ctx(self.root)
        ctx.engagement.testing_window = "2020-01-01..2020-01-02"
        self.assertFalse(self.check("infrastructure_inventory").applicability(ctx)[0])
        ctx = make_ctx(self.root, scope_allowed=False)
        self.assertFalse(self.check("infrastructure_inventory").applicability(ctx)[0])

    def test_cloud_gates_require_authorization_config_and_scope(self):
        check = self.check("infrastructure_aws_storage")
        ctx = make_ctx(self.root)
        ctx.engagement.raw["cloud_scan_authorization"] = False
        self.assertFalse(check.applicability(ctx)[0])
        ctx = make_ctx(self.root)
        ctx.config.infrastructure.cloud_config = ""
        self.assertFalse(check.applicability(ctx)[0])
        ctx = make_ctx(self.root, raw={"cloud_accounts": []})
        self.assertFalse(check.applicability(ctx)[0])
        ctx = make_ctx(self.root)
        self.assertTrue(check.applicability(ctx)[0])

    def test_tls_evidence_gate_accepts_cached_observation(self):
        check = self.check("infrastructure_tls_protocol")
        ctx = make_ctx(self.root)
        self.assertFalse(check.applicability(ctx)[0])
        ctx._tls_cache = {"protocol": "TLSv1.2", "cipher": "AES_256_GCM"}
        self.assertTrue(check.applicability(ctx)[0])

    def test_container_and_optional_tool_gates(self):
        load_modules()
        manifest = Path(self.root) / "deployment.yaml"
        manifest.write_text("kind: Deployment\nspec: {}\n", encoding="utf-8")
        ctx = make_ctx(
            self.root,
            infra=InfrastructureConfig(
                enabled=True, container_manifests=[str(manifest)], tool_timeout=30,
            ),
            tools=("trivy", "nuclei"),
        )
        self.assertTrue(CHECKS["infrastructure_container_manifests"].applicability(ctx)[0])
        self.assertTrue(CHECKS["infrastructure_trivy"].applicability(ctx)[0])
        self.assertFalse(CHECKS["infrastructure_nuclei"].applicability(ctx)[0])
        ctx.config.infrastructure.nuclei = True
        self.assertTrue(CHECKS["infrastructure_nuclei"].applicability(ctx)[0])


class OfflineReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vapt-infra-review-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def fake_nmap_output(self, evidence):
        ref = evidence.write_blob(
            "infrastructure", "nmap_cached_scan",
            {"tool": "nmap", "xml": "<nmaprun/>"},
            description="Mocked authorized Nmap output",
        )
        result = ScanResult(
            hosts=[HostResult(
                address="127.0.0.1",
                address_type="ipv4",
                ports=[
                    PortResult(port=22, protocol="tcp", state="open",
                               service="ssh", version="OpenSSH 7.4", product="OpenSSH"),
                    PortResult(port=3306, protocol="tcp", state="open",
                               service="mysql", version="5.7.0", product="MySQL"),
                    PortResult(port=23, protocol="tcp", state="open",
                               service="telnet", version="", product=""),
                ],
            )],
        )
        return NmapOutput(
            version="nmap 7.94",
            redacted_command="nmap -sV 127.0.0.1",
            artifact_path=ref["relative_path"] if ref else "",
            artifact_sha256=ref["sha256"] if ref else "",
            parsed=result,
        )

    def test_single_nmap_pass_is_cached_and_reused(self):
        ctx = make_ctx(self.root, tools=("nmap",))
        calls = []

        def fake_run(config, engagement, *, evidence, scope):
            calls.append(config)
            return self.fake_nmap_output(evidence)

        with patch.object(infra_checks, "run_nmap", fake_run):
            inventory = run(infra_checks.infrastructure_inventory(ctx))
            admin = run(infra_checks.infrastructure_admin_services(ctx))
            database = run(infra_checks.infrastructure_database_exposure(ctx))
            legacy = run(infra_checks.infrastructure_legacy_protocols(ctx))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(inventory), 1)
        self.assertTrue(admin)
        self.assertTrue(database)
        self.assertTrue(legacy)
        refs = inventory[0].get("evidence_refs") or []
        self.assertTrue(refs)
        self.assertTrue((ctx.evidence.base / refs[0]["relative_path"]).is_file())
        self.assertEqual(inventory[0]["validation_status"], NOT_TESTED)
        for finding in admin + database + legacy:
            self.assertEqual(finding["validation_status"], NEEDS_MANUAL_VERIFICATION)
            self.assertFalse(finding["banner_derived"])
            self.assertTrue(finding["evidence_refs"])

    def test_service_findings_never_confirm_from_banner(self):
        ctx = make_ctx(self.root, tools=("nmap",))

        def fake_run(config, engagement, *, evidence, scope):
            return self.fake_nmap_output(evidence)

        with patch.object(infra_checks, "run_nmap", fake_run):
            findings = run(infra_checks.infrastructure_admin_services(ctx))
        enriched = enrich(ctx, findings)
        self.assertTrue(enriched)
        self.assertTrue(all(f["validation_status"] == NEEDS_MANUAL_VERIFICATION for f in enriched))
        self.assertTrue(all(f["cvss"]["provisional"] for f in enriched))
        self.assertTrue(all(f["category"] == "infrastructure_exposure" for f in enriched))

    def test_tls_evidence_is_reused_without_a_second_handshake(self):
        evidence_path = Path(self.root) / "tls.json"
        evidence_path.write_text(json.dumps({
            "host": "127.0.0.1",
            "port": 443,
            "protocol": "TLSv1.0",
            "cipher": "AES_256_CBC",
            "cert": {
                "subject": {"commonName": "other.example"},
                "issuer": {"commonName": "Test CA"},
                "notAfter": "Jan 01 00:00:00 2020 GMT",
                "san": ["other.example"],
            },
        }), encoding="utf-8")
        cfg = InfrastructureConfig(
            enabled=True, tls_evidence_paths=[str(evidence_path)], tool_timeout=30,
        )
        ctx = make_ctx(self.root, infra=cfg)
        with patch("scanner.checks.transport._tls_probe", side_effect=deny_network):
            protocol = run(infra_checks.infrastructure_tls_protocol(ctx))
            cert = run(infra_checks.infrastructure_cert_dates(ctx))
            chain = run(infra_checks.infrastructure_cert_chain(ctx))
        self.assertTrue(protocol)
        self.assertTrue(cert)
        self.assertTrue(chain)
        enriched = enrich(ctx, protocol + cert + chain)
        self.assertTrue(all(f["validation_status"] == NEEDS_MANUAL_VERIFICATION for f in enriched))
        self.assertTrue(all(f["category"] == "infrastructure_tls" for f in enriched))
        self.assertTrue(all(f["evidence_refs"] for f in enriched))

    def test_cloud_snapshot_only_reviews_authorized_ids_and_redacts_secrets(self):
        snapshot = Path(self.root) / "cloud.yaml"
        snapshot.write_text(
            "cloud:\n"
            "  aws:\n"
            "    account_id: '111122223333'\n"
            "    api_key: '" + SECRET + "'\n"
            "    services:\n"
            "      s3:\n"
            "        buckets:\n"
            "          - name: owner-backup\n"
            "            public: true\n"
            "    iam:\n"
            "      wildcard_actions: true\n"
            "    instances:\n"
            "      - name: app-1\n"
            "        imdsv1: true\n"
            "    unauthorized:\n"
            "      account_id: '999900001111'\n"
            "      services:\n"
            "        s3:\n"
            "          buckets:\n"
            "            - name: other-account\n"
            "              public: true\n",
            encoding="utf-8",
        )
        cfg = InfrastructureConfig(enabled=True, cloud_config=str(snapshot), tool_timeout=30)
        ctx = make_ctx(self.root, infra=cfg)
        checks = [
            infra_checks.infrastructure_aws_storage,
            infra_checks.infrastructure_aws_iam,
            infra_checks.infrastructure_aws_imds,
        ]
        with patch("socket.socket.connect", side_effect=deny_network):
            findings = [finding for check in checks for finding in run(check(ctx))]
        enriched = enrich(ctx, findings)
        self.assertTrue(enriched)
        self.assertTrue(all(f["validation_status"] == NEEDS_MANUAL_VERIFICATION for f in enriched))
        self.assertTrue(all(f["unauthorized_records_skipped"] >= 1 for f in enriched))
        for finding in enriched:
            self.assertEqual(finding["cloud_provider"], "aws")
            self.assertTrue(finding["evidence_refs"])
            for ref in finding["evidence_refs"]:
                self.assertNotIn(SECRET, (ctx.evidence.base / ref["relative_path"]).read_text(encoding="utf-8"))
        serialized = json.dumps(enriched, default=str)
        self.assertNotIn(SECRET, serialized)
        self.assertNotIn(AWS_KEY, serialized)

    def test_cloud_review_makes_no_provider_api_calls(self):
        snapshot = Path(self.root) / "cloud.json"
        snapshot.write_text(json.dumps({
            "cloud": {"aws": {
                "account_id": "111122223333",
                "iam": {"wildcard_actions": True},
            }},
        }), encoding="utf-8")
        ctx = make_ctx(self.root, infra=InfrastructureConfig(
            enabled=True, cloud_config=str(snapshot), tool_timeout=30,
        ))
        with patch("socket.socket.connect", side_effect=deny_network):
            findings = run(infra_checks.infrastructure_aws_iam(ctx))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["unvalidated_snapshot"], True)

    def test_local_snapshot_inputs_are_bounded_and_local_only(self):
        with self.assertRaises(ValueError):
            read_structured_file("https://example.invalid/cloud.json")
        oversized = Path(self.root) / "large.json"
        oversized.write_bytes(b"x" * (2 * 1024 * 1024 + 1))
        with self.assertRaises(ValueError):
            read_structured_file(str(oversized))

    def test_container_manifest_review_flags_hardening_indicators(self):
        manifest = Path(self.root) / "deployment.yaml"
        manifest.write_text(
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      hostPID: true\n"
            "      containers:\n"
            "        - name: web\n"
            "          image: nginx:latest\n"
            "          securityContext:\n"
            "            privileged: true\n",
            encoding="utf-8",
        )
        ctx = make_ctx(self.root, infra=InfrastructureConfig(
            enabled=True, container_manifests=[str(manifest)], tool_timeout=30,
        ))
        with patch("socket.socket.connect", side_effect=deny_network):
            findings = run(infra_checks.infrastructure_container_manifests(ctx))
        self.assertEqual(len(findings), 1)
        signals = " ".join(str(item.get("signal", "")) for item in findings[0]["indicators"])
        self.assertIn("hostPID", signals)
        self.assertIn("privileged", signals)
        self.assertIn("unpinned", signals)
        enriched = enrich(ctx, findings)
        self.assertEqual(enriched[0]["validation_status"], NEEDS_MANUAL_VERIFICATION)

    def test_secret_review_stores_only_redacted_indicators(self):
        source = Path(self.root) / "source"
        source.mkdir()
        (source / "config.ini").write_text(f"api_key={SECRET}\n", encoding="utf-8")
        ctx = make_ctx(self.root)
        ctx.config.source_dir = str(source)
        with patch("socket.socket.connect", side_effect=deny_network):
            findings = run(infra_checks.infrastructure_secrets(ctx))
        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0]["values_recorded"])
        self.assertNotIn(SECRET, json.dumps(findings, default=str))
        enriched = enrich(ctx, findings)
        self.assertNotIn(SECRET, json.dumps(enriched, default=str))
        for ref in enriched[0]["evidence_refs"]:
            self.assertNotIn(SECRET, (ctx.evidence.base / ref["relative_path"]).read_text(encoding="utf-8"))

    def test_trivy_output_is_manual_and_redacted(self):
        manifest = Path(self.root) / "deployment.yaml"
        manifest.write_text("kind: Deployment\nspec: {}\n", encoding="utf-8")
        ctx = make_ctx(
            self.root,
            infra=InfrastructureConfig(
                enabled=True, container_manifests=[str(manifest)], tool_timeout=30,
            ),
            tools=("trivy",),
        )
        ctx.tools.stdout = f"api_key={SECRET}\n"
        findings = run(infra_checks.infrastructure_trivy(ctx))
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["unvalidated_tool_output"])
        enriched = enrich(ctx, findings)
        self.assertEqual(enriched[0]["validation_status"], NEEDS_MANUAL_VERIFICATION)
        serialized = json.dumps(enriched, default=str)
        self.assertNotIn(SECRET, serialized)
        for ref in enriched[0]["evidence_refs"]:
            self.assertNotIn(SECRET, (ctx.evidence.base / ref["relative_path"]).read_text(encoding="utf-8"))

    def test_nuclei_uses_only_curated_tags_and_stays_manual(self):
        ctx = make_ctx(
            self.root,
            infra=InfrastructureConfig(
                enabled=True, nuclei=True,
                nuclei_tags=["exposure", "misconfiguration"], tool_timeout=30,
            ),
            tools=("nuclei",),
        )
        ref = ctx.evidence.write_blob(
            "tool", "nuclei_fake_output", {"output": "template-id: test"},
            description="Mocked Nuclei output",
        )
        if ref:
            ctx.tool_artifacts.append(ref["relative_path"])
        calls = {}

        async def fake_nuclei(target, tags, severity, limiter, **kwargs):
            calls.update({"target": target, "tags": tags, "severity": severity})
            return [{
                "type": "infra_nuclei_review",
                "name": "Curated template observation",
                "severity": "medium",
                "description": f"Observed indicator with {AWS_KEY}",
                "template_id": "exposure-test",
            }]

        with patch("scanner.engine.nuclei_wrapper.run_nuclei", fake_nuclei):
            findings = run(infra_checks.infrastructure_nuclei(ctx))
        self.assertEqual(len(findings), 1)
        self.assertEqual(calls["tags"], ["exposure", "misconfiguration"])
        self.assertEqual(calls["severity"], ["info", "low", "medium", "high"])
        self.assertTrue(all(tag in {"exposure", "misconfiguration"} for tag in calls["tags"]))
        enriched = enrich(ctx, findings)
        self.assertEqual(enriched[0]["validation_status"], NEEDS_MANUAL_VERIFICATION)
        self.assertNotIn(AWS_KEY, json.dumps(enriched, default=str))

    def test_generic_secret_assignment_is_redacted(self):
        self.assertNotIn(SECRET, redact_text(f"api_key={SECRET}"))
        self.assertNotIn(SECRET, redact_text(f'{{"api_key": "{SECRET}"}}'))


class CliAndReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="vapt-infra-report-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_flags_profile_and_timeout(self):
        parser = build_parser()
        args = parser.parse_args([
            "--target", TARGET,
            "--profile", "infrastructure",
            "--infrastructure",
            "--infra-target", "127.0.0.1",
            "--infra-ports", "22,443",
            "--cloud-config", str(self.root / "cloud.json"),
            "--tls-evidence", str(self.root / "tls.json"),
            "--container-manifest", str(self.root / "manifest.yaml"),
            "--infrastructure-nuclei",
            "--infra-tool-timeout", "45",
        ])
        cfg = build_infrastructure_config(args)
        self.assertTrue(cfg.enabled)
        self.assertEqual(cfg.targets, ["127.0.0.1"])
        self.assertEqual(cfg.ports, "22,443")
        self.assertTrue(cfg.nuclei)
        self.assertEqual(cfg.tool_timeout, 45)
        self.assertEqual(args.profile, "infrastructure")
        load_modules()
        self.assertGreaterEqual(
            check_timeout_for(CHECKS["infrastructure_trivy"], ScanConfig(
                target=TARGET, profile=ScanProfile.get("infrastructure"),
                infrastructure=cfg,
            )),
            55,
        )

    def test_recon_export_and_reports_include_infrastructure_fields(self):
        ctx = make_ctx(self.root, tools=("nmap",))
        ctx.recon["infrastructure"] = {"open_port_count": 3}
        ctx.recon["infrastructure_scan"] = {"hosts": ["127.0.0.1"]}
        exported = ctx.recon_export()
        self.assertIn("infrastructure", exported)
        self.assertIn("infrastructure_scan", exported["infrastructure"])

        findings = [{
            "type": "infra_service_exposure",
            "name": "Administrative service observed",
            "severity": "medium",
            "description": "Authorized inventory reported tcp/22 open.",
            "url": TARGET,
            "category": "infrastructure_exposure",
            "check_id": "infrastructure_admin_services",
            "checklist_id": 125,
            "cloud_provider": "aws",
            "host": "127.0.0.1",
            "port": 22,
            "service": "ssh",
            "evidence_refs": [],
        }]
        enriched = enrich(ctx, findings)
        results = {
            "scan_id": ctx.scan_id,
            "target": TARGET,
            "findings": enriched,
            "recon": ctx.recon_export(),
            "evidence_directory": str(ctx.evidence.directory),
        }
        html_path = Path(self.root) / "report.html"
        csv_path = Path(self.root) / "findings.csv"
        write_html_report(results, html_path)
        write_csv_report(results, csv_path)
        html_text = html_path.read_text(encoding="utf-8")
        csv_text = csv_path.read_text(encoding="utf-8")
        self.assertIn("Generated by VAPT Scanner v1.6.0", html_text)
        self.assertIn("Cloud provider", html_text)
        self.assertIn("infra_provider", csv_text)
        self.assertIn("infra_service", csv_text)


if __name__ == "__main__":
    unittest.main()
