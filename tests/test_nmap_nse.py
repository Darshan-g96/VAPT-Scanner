"""v1.2.0 Nmap NSE tests — offline only, using mocked Nmap XML.

No real network scans are performed. Nmap execution is mocked at the
subprocess boundary so tests never spawn external binaries.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from scanner.config import NetworkScanConfig, ScanConfig, ScanProfile, ScopeRules
from scanner.context import ScanContext
from scanner.engagement import Engagement
from scanner.evidence.store import EvidenceStore
from scanner.engine.rate_limiter import RateLimiter
from scanner.nmap.correlate import (
    correlate_host_inventory, correlate_scan, proof_level, validation_status_for,
)
from scanner.nmap.parser import parse_nmap_xml, scan_to_dict
from scanner.nmap.runner import (
    NetworkScanDenied, NmapRunConfig, NmapUnavailable, authorize_targets,
    build_command, is_authorized_target, run_nmap,
)
from scanner.nmap.scripts import (
    DANGEROUS_SCRIPTS, DEFAULT_SAFE_SCRIPTS, INTRUSIVE_SCRIPTS, SAFE_SCRIPTS,
    SCRIPT_CATALOG, classify_script, is_script_allowed, validate_script_list,
)
from scanner.validation.status import (
    CONFIRMED, NEEDS_MANUAL_VERIFICATION, NOT_TESTED,
)

TARGET = "http://127.0.0.1:8765"

MOCK_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -O -p 22,80,443 127.0.0.1" start="1700000000" version="7.94SVN">
  <host starttime="1700000000">
    <status state="up" reason="syn-ack"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
        <script id="ssh-hostkey" output="2048 SHA256:abc123"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0"/>
        <script id="ssl-cert" output="Subject: CN=localhost"/>
        <script id="ssl-heartbleed" output="VULNERABLE: Heartbleed CVE-2014-0160 detected"/>
      </port>
      <port protocol="udp" portid="53">
        <state state="open" reason="udp-response"/>
        <service name="domain" product="BIND" version="9.16"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.x" accuracy="98" vendor="Linux" osfamily="Linux"/>
    </os>
    <script id="banner" output="Interesting port 22"/>
  </host>
  <runstats>
    <finished time="1700000060" summary="Nmap done at Tue Nov 25 2026; 1 IP address (1 host up) scanned in 60.00 seconds"/>
  </runstats>
</nmaprun>
"""

MOCK_XML_WEAK = """<?xml version="1.0"?>
<nmaprun version="7.94SVN" args="nmap -sV 127.0.0.1">
  <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80">
      <state state="open"/><service name="http" product="Apache" version="2.4.49"/>
      <script id="http-vuln-cve2017-5638" output="Possibly vulnerable based on version banner"/>
    </port></ports>
  </host>
</nmaprun>
"""


def make_engagement(authorized=True, in_scope=None, out_of_scope=None):
    raw = {
        "name": "test",
        "network_scan_authorization": authorized,
        "scope": {
            "in_scope": in_scope or ["127.0.0.1", "127.0.0.1/32"],
            "out_of_scope": out_of_scope or [],
        },
    }
    return Engagement(raw=raw, name="test")


class ScriptCatalogTests(unittest.TestCase):
    def test_all_scripts_have_valid_safety_and_behavior(self):
        for name, spec in SCRIPT_CATALOG.items():
            self.assertIn(spec.safety, ("P", "S", "A", "I", "D"))
            self.assertTrue(spec.behavior, f"{name} lacks behavior documentation")
            self.assertEqual(spec.name, name)

    def test_safety_gate_matrix(self):
        # Passive/safe always allowed
        self.assertTrue(is_script_allowed("banner"))
        self.assertTrue(is_script_allowed("ssl-cert"))
        # Active/intrusive requires --intrusive
        self.assertFalse(is_script_allowed("http-enum"))
        self.assertTrue(is_script_allowed("http-enum", intrusive=True))
        # Dangerous requires both flags
        self.assertFalse(is_script_allowed("smb-vuln-ms17-010", intrusive=True))
        self.assertFalse(is_script_allowed("smb-vuln-ms17-010", allow_execution=True))
        self.assertTrue(is_script_allowed(
            "smb-vuln-ms17-010", intrusive=True, allow_execution=True
        ))

    def test_unlisted_scripts_never_allowed(self):
        self.assertIsNone(classify_script("http-vuln-unknown-2026"))
        self.assertFalse(is_script_allowed("http-vuln-unknown-2026",
                                           intrusive=True, allow_execution=True))
        accepted, rejected = validate_script_list(
            ["banner", "http-enum", "random-script"], intrusive=True
        )
        self.assertEqual(accepted, ["banner", "http-enum"])
        self.assertEqual(rejected, ["random-script"])

    def test_default_safe_scripts_are_passive(self):
        for name in DEFAULT_SAFE_SCRIPTS:
            self.assertIn(classify_script(name), ("P", "S"))

    def test_catalog_classes_are_distinct(self):
        names = [s.name for s in SAFE_SCRIPTS]
        names += [s.name for s in INTRUSIVE_SCRIPTS]
        names += [s.name for s in DANGEROUS_SCRIPTS]
        self.assertEqual(len(names), len(set(names)))


class ParserTests(unittest.TestCase):
    def test_parse_mocked_xml(self):
        scan = parse_nmap_xml(MOCK_XML)
        self.assertEqual(scan.nmap_version, "7.94SVN")
        self.assertIn("127.0.0.1", scan.command_line)
        self.assertEqual(len(scan.hosts), 1)
        host = scan.hosts[0]
        self.assertEqual(host.address, "127.0.0.1")
        self.assertEqual(host.status, "up")
        self.assertEqual(host.hostnames, ["localhost"])
        self.assertEqual(len(host.ports), 3)
        ports = {p.port: p for p in host.ports}
        self.assertEqual(ports[22].service, "ssh")
        self.assertEqual(ports[22].version, "OpenSSH 8.9p1")
        self.assertEqual(ports[443].scripts[1].id, "ssl-heartbleed")
        self.assertEqual(host.os_guesses[0].name, "Linux 5.x")
        self.assertEqual(host.os_guesses[0].accuracy, 98)

    def test_all_scripts_iteration(self):
        scan = parse_nmap_xml(MOCK_XML)
        scripts = list(scan.all_scripts())
        ids = [s.id for _, _, s in scripts]
        self.assertIn("banner", ids)
        self.assertIn("ssl-cert", ids)
        self.assertIn("ssh-hostkey", ids)
        self.assertIn("ssl-heartbleed", ids)

    def test_malformed_xml_rejected(self):
        with self.assertRaises(ValueError):
            parse_nmap_xml("not xml")
        with self.assertRaises(ValueError):
            parse_nmap_xml("")

    def test_scan_to_dict_is_serializable(self):
        scan = parse_nmap_xml(MOCK_XML)
        data = scan_to_dict(scan)
        self.assertIsInstance(json.loads(json.dumps(data)), dict)
        self.assertEqual(len(data["hosts"][0]["ports"]), 3)


class CorrelationTests(unittest.TestCase):
    def test_proof_levels(self):
        self.assertEqual(proof_level("VULNERABLE: Heartbleed detected"), "strong")
        self.assertEqual(proof_level("Possibly vulnerable based on banner"), "weak")
        self.assertEqual(proof_level("Subject: CN=localhost"), "none")

    def test_strong_proof_becomes_confirmed(self):
        self.assertEqual(
            validation_status_for("VULNERABLE: CVE-2014-0160 confirmed", category="vuln"),
            CONFIRMED,
        )

    def test_weak_or_no_proof_requires_manual_verification(self):
        self.assertEqual(
            validation_status_for("Possibly vulnerable", category="vuln"),
            NEEDS_MANUAL_VERIFICATION,
        )
        self.assertEqual(
            validation_status_for("Banner: nginx 1.24", category="vuln"),
            NEEDS_MANUAL_VERIFICATION,
        )

    def test_informational_scripts_are_not_tested(self):
        self.assertEqual(
            validation_status_for("OpenSSH 8.9p1", category="discovery"), NOT_TESTED
        )

    def test_correlate_scan_includes_full_network_context(self):
        scan = parse_nmap_xml(MOCK_XML)
        findings = correlate_scan(scan, artifact_path="scan/network/nmap_1.json", scan_id="s1")
        self.assertTrue(findings)
        by_script = {f["script_id"]: f for f in findings}
        heartbleed = by_script["ssl-heartbleed"]
        self.assertEqual(heartbleed["host"], "127.0.0.1")
        self.assertEqual(heartbleed["port"], 443)
        self.assertEqual(heartbleed["protocol"], "tcp")
        self.assertEqual(heartbleed["service"], "https")
        self.assertEqual(heartbleed["version"], "nginx 1.24.0")
        self.assertEqual(heartbleed["validation_status"], CONFIRMED)
        self.assertEqual(heartbleed["evidence_refs"][0]["relative_path"],
                         "scan/network/nmap_1.json")
        self.assertIn("CVE-2014-0160", heartbleed["cves"])
        self.assertTrue(heartbleed["remediation"])

    def test_weak_match_not_confirmed(self):
        scan = parse_nmap_xml(MOCK_XML_WEAK)
        findings = correlate_scan(scan)
        finding = findings[0]
        self.assertEqual(finding["validation_status"], NEEDS_MANUAL_VERIFICATION)
        self.assertNotEqual(finding["validation_status"], CONFIRMED)

    def test_inventory_findings(self):
        scan = parse_nmap_xml(MOCK_XML)
        findings = correlate_host_inventory(scan, scan_id="s1")
        types = [f["type"] for f in findings]
        self.assertIn("nse_os_guess", types)
        self.assertIn("nse_service", types)
        for finding in findings:
            self.assertEqual(finding["validation_status"], NOT_TESTED)
            self.assertEqual(finding["severity"], "info")


class ScopeAndExecutionTests(unittest.TestCase):
    def test_authorization_required(self):
        config = NmapRunConfig(targets=["127.0.0.1"])
        self.assertFalse(is_authorized_target("127.0.0.1", None))
        self.assertFalse(is_authorized_target("127.0.0.1", make_engagement(authorized=False)))
        self.assertTrue(is_authorized_target("127.0.0.1", make_engagement()))

    def test_out_of_scope_target_denied(self):
        engagement = make_engagement(out_of_scope=["10.0.0.5"])
        self.assertFalse(is_authorized_target("10.0.0.5", engagement))
        with self.assertRaises(NetworkScanDenied):
            authorize_targets(NmapRunConfig(targets=["10.0.0.5"]), engagement)

    def test_scope_file_rules_also_enforced(self):
        scope = ScopeRules(
            target=TARGET, in_scope=["127.0.0.1"], out_of_scope=[],
            signature_present=True, source="test",
        )
        self.assertTrue(is_authorized_target("127.0.0.1", make_engagement(), scope))
        self.assertFalse(is_authorized_target("192.168.1.1", make_engagement(), scope))

    def test_command_never_includes_unlisted_scripts(self):
        cmd = build_command(
            ["127.0.0.1"],
            NmapRunConfig(
                targets=["127.0.0.1"],
                scripts=["banner", "arbitrary-evil-script", "smb-vuln-ms17-010"],
                intrusive=True,  # dangerous still blocked without allow_execution
            ),
            Path("/tmp/out.xml"),
        )
        script_arg = cmd[cmd.index("--script") + 1]
        self.assertIn("banner", script_arg)
        self.assertNotIn("arbitrary-evil-script", script_arg)
        self.assertNotIn("smb-vuln-ms17-010", script_arg)

    def test_command_is_bounded(self):
        cmd = build_command(
            ["127.0.0.1"], NmapRunConfig(targets=["127.0.0.1"], timeout=45), Path("/tmp/o.xml")
        )
        self.assertIn("-T3", cmd)
        self.assertIn("--max-parallelism", cmd)
        self.assertIn("--host-timeout", cmd)
        self.assertNotIn("-T5", cmd)

    def test_missing_binary_reported(self):
        with patch("scanner.nmap.runner.shutil.which", return_value=None):
            with self.assertRaises(NmapUnavailable):
                run_nmap(NmapRunConfig(targets=["127.0.0.1"]), make_engagement())

    def test_run_nmap_captures_mocked_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = EvidenceStore(Path(tmp), "nmap-test")

            def fake_popen(command, **kwargs):
                # Write real XML to the path nmap was told to use (-oX).
                xml_path = Path(command[command.index("-oX") + 1])
                xml_path.parent.mkdir(parents=True, exist_ok=True)
                xml_path.write_text(MOCK_XML, encoding="utf-8")
                process = MagicMock()
                process.communicate.return_value = ("nmap stdout marker", "nmap stderr marker")
                process.returncode = 0
                return process

            config = NmapRunConfig(targets=["127.0.0.1"], scripts=["banner", "ssl-cert"])
            with patch("scanner.nmap.runner.shutil.which", return_value="/usr/bin/nmap"), \
                 patch("scanner.nmap.runner.get_nmap_version", return_value="Nmap 7.94SVN"), \
                 patch("scanner.nmap.runner.subprocess.Popen", side_effect=fake_popen), \
                 patch("scanner.nmap.runner.time.monotonic", side_effect=[1.0, 2.5]):
                output = run_nmap(config, make_engagement(), evidence=evidence)

            self.assertEqual(output.returncode, 0)
            self.assertFalse(output.timed_out)
            self.assertIn("nmap stdout marker", output.stdout)
            self.assertIn("nmap stderr marker", output.stderr)
            self.assertEqual(output.version, "Nmap 7.94SVN")
            self.assertTrue(output.command)
            self.assertTrue(output.redacted_command)
            self.assertEqual(output.duration_ms, 1500)
            self.assertIsNotNone(output.parsed)
            self.assertEqual(len(output.parsed.hosts), 1)
            self.assertTrue(output.artifact_path)
            artifact = Path(evidence.base) / output.artifact_path
            self.assertTrue(artifact.is_file())
            payload = json.loads(artifact.read_text())
            self.assertEqual(payload["nmap_version"], "Nmap 7.94SVN")
            self.assertEqual(payload["returncode"], 0)
            self.assertIn("nmap stdout marker", payload["stdout"])


class NetworkCheckGateTests(unittest.IsolatedAsyncioTestCase):
    def make_ctx(self, *, authorized=True, intrusive=False, allow_execution=False):
        config = ScanConfig(
            TARGET, ScanProfile.get("network"),
            intrusive=intrusive, allow_execution=allow_execution,
            network=NetworkScanConfig(enabled=True, targets=["127.0.0.1"]),
        )
        return ScanContext(
            config=config, rate_limiter=RateLimiter(1000),
            engagement=make_engagement(authorized=authorized),
        )

    async def test_gate_matrix(self):
        from scanner.checks import CHECKS, load_modules
        load_modules()
        expected = {
            "network_tcp_discovery": (True, True, True, True),
            "network_udp_discovery": (False, True, False, True),
            "network_nse_safe": (True, True, True, True),
            "network_nse_intrusive": (False, True, False, True),
            "network_nse_dangerous": (False, False, False, True),
        }
        combinations = [
            (False, False), (True, False), (False, True), (True, True),
        ]
        for check_id, outcomes in expected.items():
            for index, (intrusive, execution) in enumerate(combinations):
                with self.subTest(check=check_id, intrusive=intrusive, execution=execution):
                    ctx = self.make_ctx(intrusive=intrusive, allow_execution=execution)
                    applicable, reason = CHECKS[check_id].applicability(ctx)
                    self.assertEqual(applicable, outcomes[index], reason)

    async def test_no_authorization_means_no_scan(self):
        from scanner.checks import CHECKS, load_modules, run_check
        from scanner.checklist import SKIPPED
        load_modules()
        ctx = self.make_ctx(authorized=False)
        status = await run_check(ctx, CHECKS["network_tcp_discovery"])
        self.assertEqual(status, SKIPPED)
        self.assertEqual(ctx.errors, [])


class CliNetworkOptionsTests(unittest.TestCase):
    def test_network_flags_accepted(self):
        from scan import build_parser
        args = build_parser().parse_args([
            "-t", TARGET, "-p", "network",
            "--network-target", "127.0.0.1",
            "--network-target", "10.0.0.1",
            "--network-ports", "22,80,443",
            "--network-timeout", "60",
            "--network-rate", "5",
            "--intrusive", "--allow-execution",
        ])
        self.assertEqual(args.profile, "network")
        self.assertEqual(args.network_target, ["127.0.0.1", "10.0.0.1"])
        self.assertEqual(args.network_ports, "22,80,443")
        self.assertEqual(args.network_timeout, 60)
        self.assertEqual(args.network_rate, 5)


if __name__ == "__main__":
    unittest.main()
