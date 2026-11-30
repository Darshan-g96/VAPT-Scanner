"""Offline tests for the v1.6.0 master scan orchestration."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from scanner import __version__
from scanner.checklist import (
    FAILED, NOT_APPLICABLE, SKIPPED, Coverage, classify_applicability, load_checklist,
)
from scanner.checks import Check, all_checks, select_checks
from scanner.config import ScanConfig, ScanProfile
from scanner.context import ScanContext
from scanner.dependencies import inventory as dependency_inventory
from scanner.engagement import Engagement
from scanner.engine.rate_limiter import RateLimiter
from scanner.orchestration import (
    STAGES, StageTracker, build_execution_plan, checks_for_stage, enable_all_modules,
)
from scanner.report.csv_report import CSV_COLUMNS, write_csv_report
from scanner.report.html_report import write_html_report
from scanner.report.json_report import write_json_report
from scanner.tools.registry import ToolRegistry, ToolSpec

ROOT = Path(__file__).resolve().parents[1]
TARGET = "http://127.0.0.1:8765"


def master_config(**overrides: Any) -> ScanConfig:
    values: Dict[str, Any] = {
        "target": TARGET,
        "profile": ScanProfile.get("all"),
        "all_mode": True,
    }
    values.update(overrides)
    return ScanConfig(**values)


def authorized_engagement() -> Engagement:
    return Engagement(raw={
        "name": "master-smoke",
        "testing_window": "2026-11-01..2026-11-30",
        "network_scan_authorization": True,
        "dns_scan_authorization": True,
        "browser_scan_authorization": True,
        "api_scan_authorization": True,
        "infrastructure_scan_authorization": True,
        "cloud_scan_authorization": True,
        "scope": {"in_scope": [TARGET, "127.0.0.1"]},
        "roles": {
            "owner": {"token": "test-only-owner"},
            "viewer": {"token": "test-only-viewer"},
        },
    }, name="master-smoke")


def make_ctx(config: ScanConfig, engagement: Engagement | None = None) -> ScanContext:
    return ScanContext(
        config=config,
        rate_limiter=RateLimiter(requests_per_second=100),
        engagement=engagement,
    )


class FakeProgress:
    def __init__(self) -> None:
        self.updates: List[Dict[str, Any]] = []

    def update(self, task_id: Any, **kwargs: Any) -> None:
        self.updates.append({"task": task_id, **kwargs})


class MasterConfigTests(unittest.TestCase):
    def test_version_and_legacy_profiles_are_preserved(self):
        self.assertEqual(__version__, "1.6.0")
        parser_profile = None
        sys.path.insert(0, str(ROOT))
        try:
            import scan  # noqa: WPS433 - local import keeps test import order simple

            parser_profile = scan.build_parser()._option_string_actions["--profile"].choices
        finally:
            sys.path.remove(str(ROOT))
        expected = {
            "quick", "full", "api", "headers", "recon", "safe", "auth",
            "intrusive", "checklist", "network", "dns", "browser",
            "api_advanced", "infrastructure",
        }
        self.assertEqual(set(parser_profile or []), expected)
        self.assertNotIn("all", parser_profile or [])

    def test_all_flag_is_an_enabler_not_an_authorizer(self):
        config = master_config()
        enabled = enable_all_modules(config)

        self.assertTrue(config.all_mode)
        self.assertTrue(config.browser.enabled)
        self.assertTrue(config.api.enabled)
        self.assertTrue(config.infrastructure.enabled)
        self.assertTrue(config.dns.enabled)
        self.assertTrue(config.network.enabled)
        self.assertEqual(config.dns.domains, ["127.0.0.1"])
        self.assertEqual(config.network.targets, ["127.0.0.1"])
        self.assertIn("browser", enabled)

        # Safety and authorization state is untouched.
        self.assertFalse(config.intrusive)
        self.assertFalse(config.allow_execution)
        self.assertFalse(config.browser.js_execution)
        self.assertFalse(config.browser.authenticated)
        self.assertFalse(config.dns.axfr)
        self.assertFalse(config.api.schemathesis)
        self.assertFalse(config.api.disposable_resource)
        self.assertFalse(config.infrastructure.cloud_config)

    def test_all_and_short_all_parse_identically(self):
        sys.path.insert(0, str(ROOT))
        try:
            import scan

            long_args = scan.build_parser().parse_args(["-t", TARGET, "--all"])
            short_args = scan.build_parser().parse_args(["-t", TARGET, "-A"])
        finally:
            sys.path.remove(str(ROOT))
        self.assertTrue(long_args.all)
        self.assertTrue(short_args.all)

    def test_execution_plan_skips_unauthorized_modules(self):
        config = master_config()
        enable_all_modules(config)
        plan = build_execution_plan(config, None)
        by_key = {row["key"]: row for row in plan}

        self.assertEqual(len(plan), len(STAGES))
        for key in ("dns_recon", "dns_checks", "network", "nmap", "network_checks",
                    "browser", "api_discovery", "api_checks", "infrastructure"):
            self.assertFalse(by_key[key]["run"], key)
            self.assertTrue(by_key[key]["reason"], key)

    def test_execution_plan_runs_all_stages_when_authorized(self):
        config = master_config()
        enable_all_modules(config)
        plan = build_execution_plan(config, authorized_engagement())
        self.assertEqual(len(plan), 15)
        self.assertTrue(all(row["run"] for row in plan), plan)

    def test_dry_run_executes_no_tests_and_writes_no_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "should-not-exist.html"
            run = subprocess.run(
                [sys.executable, str(ROOT / "scan.py"), "-t", TARGET, "-A", "--dry-run",
                 "-o", str(report)],
                cwd=str(ROOT), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("Execution plan (no tests executed)", run.stdout)
            self.assertIn("Checklist denominator: 143 items", run.stdout)
            self.assertIn("MISSING", run.stdout)
            self.assertIn("Expected outputs", run.stdout)
            self.assertFalse(report.exists())


class StagePartitionTests(unittest.TestCase):
    def test_every_registered_check_belongs_to_exactly_one_stage(self):
        config = master_config()
        enable_all_modules(config)
        ctx = make_ctx(config, authorized_engagement())

        registered = [check.checklist_id for check in all_checks()]
        staged: List[int] = []
        for key, _ in STAGES:
            staged.extend(check.checklist_id for check in checks_for_stage(ctx, key))

        self.assertEqual(len(registered), 137)
        self.assertEqual(len(set(staged)), len(staged))
        self.assertLessEqual(len(staged), len(registered))
        self.assertEqual(set(staged), set(registered))

    def test_master_context_selects_all_checks_without_duplicates(self):
        config = master_config()
        enable_all_modules(config)
        ctx = make_ctx(config, authorized_engagement())
        checks = select_checks(ctx)
        self.assertEqual(len(checks), len(all_checks()))
        self.assertEqual(len({check.id for check in checks}), len(checks))

    def test_stage_tracker_reports_failure_and_does_not_claim_success(self):
        tracker = StageTracker(quiet=True)
        tracker.start("config")
        tracker.fail("config", ValueError("bad config"))
        summary = tracker.summary()
        self.assertFalse(summary["success"])
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["failed_stages"], ["Configuration validation"])
        row = next(row for row in summary["rows"] if row["key"] == "config")
        self.assertIn("ValueError", row["error"])
        self.assertGreaterEqual(row["duration_ms"], 0)

    def test_stage_tracker_records_skips_with_reasons(self):
        tracker = StageTracker(quiet=True)
        tracker.skip("browser", "requires browser_scan_authorization")
        summary = tracker.summary()
        self.assertTrue(summary["success"])
        self.assertEqual(summary["skipped"], 1)
        row = next(row for row in summary["rows"] if row["key"] == "browser")
        self.assertEqual(row["status"], SKIPPED)
        self.assertIn("browser_scan_authorization", row["reason"])


class CheckIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_failing_check_does_not_stop_later_checks(self):
        config = master_config()
        ctx = make_ctx(config)
        calls: List[str] = []

        async def boom(_ctx: ScanContext) -> List[dict]:
            calls.append("boom")
            raise RuntimeError("boom failed")

        async def okay(_ctx: ScanContext) -> List[dict]:
            calls.append("okay")
            return []

        checks = [
            Check("test_boom", 1, "failing", boom, module="recon"),
            Check("test_okay", 2, "passing", okay, module="recon"),
        ]
        from scanner.orchestration import run_stage_checks

        from scan import run_with_heartbeat

        progress = FakeProgress()
        task = progress
        completed, failed = await run_with_heartbeat(
            progress, task, "checks",
            lambda tick: run_stage_checks(ctx, checks, progress=None, tick=tick),
        )
        self.assertEqual((completed, failed), (1, 1))
        self.assertEqual(calls, ["boom", "okay"])
        self.assertEqual(ctx.coverage.statuses[1], FAILED)
        self.assertEqual(ctx.coverage.statuses[2], "COVERED")
        self.assertTrue(any(row["check_id"] == "test_boom" for row in ctx.check_executions))

    async def test_cancelled_heartbeat_leaves_no_pending_tasks(self):
        from scan import run_with_heartbeat

        progress = FakeProgress()
        started = asyncio.Event()

        async def worker(tick):
            started.set()
            await asyncio.sleep(30)

        task = asyncio.create_task(
            run_with_heartbeat(progress, object(), "worker", worker)
        )
        await asyncio.wait_for(started.wait(), timeout=2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        pending = [
            pending for pending in asyncio.all_tasks()
            if pending is not asyncio.current_task() and not pending.done()
        ]
        self.assertEqual(pending, [])


class CoverageStatusTests(unittest.TestCase):
    def test_new_statuses_and_denominator_are_present(self):
        coverage = Coverage(load_checklist())
        coverage.note(1, FAILED, "example failure")
        coverage.note(2, NOT_APPLICABLE, "no target")
        summary = coverage.summary()

        self.assertEqual(summary["total"], 143)
        self.assertEqual(summary["denominator"], 143)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["not_applicable"], 1)
        self.assertIn(FAILED, summary["totals"])
        self.assertIn(NOT_APPLICABLE, summary["totals"])
        self.assertEqual(classify_applicability("requires --intrusive"), SKIPPED)
        self.assertEqual(classify_applicability("no endpoints discovered"), NOT_APPLICABLE)


class SubprocessCleanupTests(unittest.TestCase):
    def test_external_tools_use_isolated_process_groups(self):
        spec = ToolSpec("fake", "fake-tool", "install fake")
        registry = ToolRegistry(specs={"fake": spec})
        process = MagicMock()
        process.communicate.return_value = ("ok", "")
        process.returncode = 0

        with patch.object(ToolRegistry, "version", return_value="1.0"), \
                patch("scanner.tools.registry.subprocess.Popen", return_value=process) as popen, \
                patch.object(ToolSpec, "path", return_value="/usr/bin/fake-tool"):
            result = registry.run("fake", ["--version"])

        self.assertTrue(result.ok)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])


class EvidenceVerificationTests(unittest.TestCase):
    def test_manifest_is_rehashed_and_mismatches_are_reported(self):
        sys.path.insert(0, str(ROOT))
        try:
            from scan import verify_evidence_manifest
        finally:
            sys.path.remove(str(ROOT))
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "evidence.bin"
            artifact.write_bytes(b"vapt-evidence")
            digest = hashlib.sha256(b"vapt-evidence").hexdigest()
            manifest = {"artifacts": [{"path": str(artifact), "sha256": digest}]}
            ok = verify_evidence_manifest(manifest)
            self.assertTrue(ok["verified"])
            self.assertEqual(ok["artifact_count"], 1)
            self.assertEqual(ok["mismatches"], [])

            manifest["artifacts"][0]["sha256"] = "0" * 64
            bad = verify_evidence_manifest(manifest)
            self.assertFalse(bad["verified"])
            self.assertEqual(bad["mismatches"], [str(artifact)])


class MasterReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        secret = "MasterSecretValue123"
        self.results: Dict[str, Any] = {
            "scan_id": "master-1",
            "target": TARGET,
            "profile": "all",
            "all_mode": True,
            "start_time": 1_700_000_000,
            "end_time": 1_700_000_010,
            "duration": 10,
            "success": True,
            "scope": {"target": TARGET},
            "engagement": {"name": "master-smoke", "roles": ["owner", "viewer"]},
            "scan_config": {"cookie": f"session={secret}", "intrusive": False},
            "stage_execution": {"success": True, "total": 15, "completed": 15},
            "execution_plan": [],
            "check_executions": [],
            "coverage": {
                "total": 143, "denominator": 143, "covered": 100,
                "failed": 1, "skipped": 2, "not_applicable": 3, "percent": 70.0,
            },
            "tools": [{"name": "nmap", "available": True, "version": "7.95"}],
            "dependencies": {"installed": 8, "missing": 5, "rows": []},
            "evidence_integrity": {"artifact_count": 1, "verified": True},
            "evidence": {"files": [{"path": "a.bin", "sha256": "abc123"}]},
            "findings": [{
                "id": "VAPT-0001",
                "name": "Example",
                "severity": "high",
                "category": "headers_cookies",
                "description": f"Bearer {secret}",
                "api_key": secret,
                "affected_urls": [TARGET],
                "cwe": [{"id": "CWE-79", "name": "XSS"}],
                "owasp": [{"id": "A03:2021", "name": "Injection"}],
                "reproduction": {"steps": ["Observe header"]},
                "remediation": "Set the header",
                "evidence_refs": [],
                "validation_status": "CONFIRMED",
                "reportable": True,
                "confidence": 90,
            }],
        }

    def test_json_report_has_master_fields_and_redacts_secrets(self):
        path = self.root / "report.json"
        write_json_report(self.results, path)
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)

        for key in (
            "executive_summary", "scan_configuration", "modules", "tool_versions",
            "validation_categories", "taxonomy", "affected_assets",
            "evidence_verification", "limitations",
        ):
            self.assertIn(key, data)
        self.assertEqual(data["executive_summary"]["coverage_denominator"], 143)
        self.assertNotIn("MasterSecretValue123", text)
        self.assertEqual(data["findings"][0]["api_key"], "[REDACTED]")

    def test_html_report_has_master_context_and_redacts_secrets(self):
        path = self.root / "report.html"
        write_html_report(self.results, path)
        text = path.read_text(encoding="utf-8")
        self.assertIn("Master Scan Context (v1.6.0)", text)
        self.assertIn("Known limitations", text)
        self.assertIn("Evidence and SHA-256 verification", text)
        self.assertNotIn("MasterSecretValue123", text)

    def test_csv_report_has_additive_columns_and_redacts_secrets(self):
        path = self.root / "report.csv"
        write_csv_report(self.results, path)
        text = path.read_text(encoding="utf-8")
        with path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))

        for column in (
            "executive_summary", "scope", "scan_configuration", "module_stages",
            "tool_versions", "coverage_summary", "validation_categories",
            "severity_owasp_cwe_mapping", "affected_assets",
            "evidence_verification", "limitations",
        ):
            self.assertIn(column, CSV_COLUMNS)
            self.assertIn(column, rows[0])
        self.assertNotIn("MasterSecretValue123", text)


class DependencyInventoryTests(unittest.TestCase):
    def test_testssl_alias_is_reported_as_installed(self):
        def fake_which(binary):
            return "/usr/bin/testssl" if binary in ("testssl.sh", "testssl") else None

        with patch("scanner.dependencies.shutil.which", side_effect=fake_which):
            report = dependency_inventory(master_config())

        row = next(item for item in report["rows"] if item["name"] == "testssl.sh")
        self.assertTrue(row["installed"])
        self.assertEqual(row["status"], "AVAILABLE")


if __name__ == "__main__":
    unittest.main()
