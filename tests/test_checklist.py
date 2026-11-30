"""Tests for the 143-item checklist engine, safety gates and coverage reporting."""

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.checklist import (  # noqa: E402
    COVERED, MANUAL, NEEDS_CONFIG, NEEDS_SOURCE, PARTIAL, PENDING, SKIPPED,
    Coverage, ITEMS, load_checklist,
)
from scanner.checks import Check, all_checks, select_checks  # noqa: E402
from scanner.checks.legacy import attribute  # noqa: E402
from scanner.config import ScanConfig, ScanProfile  # noqa: E402
from scanner.context import ScanContext  # noqa: E402
from scanner.engagement import Engagement  # noqa: E402
from scanner.engine.rate_limiter import RateLimiter  # noqa: E402
from scanner.report.html_report import write_html_report  # noqa: E402
from scanner.tools.registry import ToolRegistry, ToolSpec  # noqa: E402


def make_config(**overrides):
    defaults = dict(
        target="http://127.0.0.1:8765",
        profile=ScanProfile.get("checklist"),
    )
    defaults.update(overrides)
    return ScanConfig(**defaults)


def make_ctx(config=None, engagement=None, **config_overrides):
    if config is None and config_overrides:
        config = make_config(**config_overrides)
    return ScanContext(
        config=config or make_config(),
        rate_limiter=RateLimiter(requests_per_second=1000),
        engagement=engagement,
    )


class ChecklistModelTests(unittest.TestCase):
    def test_all_93_items_defined(self):
        items = load_checklist()
        # Original 93 IDs remain stable; v1.2.0 appends network/NSE items.
        self.assertGreaterEqual(len(items), 93)
        self.assertEqual(sorted(items)[:93], list(range(1, 94)))

    def test_status_and_safety_values_valid(self):
        for item in ITEMS.values():
            self.assertIn(item.status, ("AUTO", "ASSIST", "SOURCE", "MANUAL"))
            self.assertIn(item.safety, ("P", "S", "A", "I", "D"))
            self.assertTrue(item.module)
            self.assertTrue(item.engine)

    def test_manual_items_have_manual_status(self):
        items = load_checklist()
        manual_ids = [i for i, item in items.items() if item.status == "MANUAL"]
        self.assertIn(20, manual_ids)
        self.assertIn(47, manual_ids)
        self.assertIn(59, manual_ids)

    def test_titles_loaded_from_checklist_txt(self):
        items = load_checklist()
        self.assertTrue(items[1].title)
        self.assertNotEqual(items[1].title, "")


class CoverageTests(unittest.TestCase):
    def test_defaults(self):
        cov = Coverage()
        self.assertEqual(cov.statuses[10], PENDING)       # AUTO
        self.assertEqual(cov.statuses[15], NEEDS_CONFIG)  # ASSIST
        self.assertEqual(cov.statuses[70], NEEDS_SOURCE)  # SOURCE
        self.assertEqual(cov.statuses[20], MANUAL)        # MANUAL

    def test_note_never_downgrades(self):
        cov = Coverage()
        cov.note(10, COVERED)
        cov.note(10, PENDING)
        self.assertEqual(cov.statuses[10], COVERED)

    def test_apply_findings(self):
        cov = Coverage()
        cov.apply_findings([
            {"checklist_id": 10, "severity": "medium"},
            {"checklist_id": 11, "partial": True},
            {"checklist_id": 12},
            {"checklist_id": 20, "checklist_id_note": "manual"},
        ])
        self.assertEqual(cov.statuses[10], COVERED)
        self.assertEqual(cov.statuses[11], PARTIAL)
        self.assertEqual(cov.statuses[12], COVERED)
        self.assertEqual(cov.statuses[20], MANUAL)
        self.assertEqual(cov.counts[10], 1)

    def test_summary_shape(self):
        cov = Coverage()
        summary = cov.summary()
        self.assertGreaterEqual(summary["total"], 93)
        self.assertEqual(len(summary["rows"]), summary["total"])
        self.assertIn("percent", summary)
        self.assertIn("totals", summary)


class CheckRegistryTests(unittest.TestCase):
    def test_all_checks_registered(self):
        checks = all_checks()
        ids = [c.id for c in checks]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(checks), 70)

    def test_checklist_ids_valid(self):
        for check in all_checks():
            self.assertIn(check.checklist_id, range(1, len(ITEMS) + 1))

    def test_select_by_module(self):
        checks = select_checks(make_ctx(), modules=["recon"])
        self.assertTrue(checks)
        self.assertTrue(all(c.id.startswith("recon_") for c in checks))

    def test_select_by_id(self):
        checks = select_checks(make_ctx(), only=[10])
        self.assertTrue(checks)
        self.assertTrue(all(c.checklist_id == 10 for c in checks))

    def test_safety_gate_intrusive(self):
        check = Check("test_i", 15, "Intrusive", lambda ctx: asyncio.sleep(0), safety="I")
        ctx = make_ctx()
        ok, reason = check.applicability(ctx)
        self.assertFalse(ok)
        self.assertIn("--intrusive", reason)

        ctx = make_ctx(intrusive=True)
        ok, _ = check.applicability(ctx)
        self.assertTrue(ok)

    def test_safety_gate_execution(self):
        check = Check("test_d", 46, "Dangerous", lambda ctx: asyncio.sleep(0), safety="D")
        ok, reason = check.applicability(make_ctx(intrusive=True))
        self.assertFalse(ok)
        self.assertIn("--allow-execution", reason)
        ok, _ = check.applicability(make_ctx(intrusive=True, allow_execution=True))
        self.assertTrue(ok)

    def test_needs_roles_gate(self):
        check = Check("test_role", 25, "Role check", lambda ctx: asyncio.sleep(0), needs=("roles",))
        ok, reason = check.applicability(make_ctx())
        self.assertFalse(ok)
        self.assertIn("roles", reason)

    def test_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "engagement.yaml"
            path.write_text(
                "engagement:\n"
                "  exclusions: [intrusive]\n"
                "  roles:\n"
                "    admin:\n"
                "      token: secret\n",
                encoding="utf-8",
            )
            engagement = Engagement.load(str(path))
            check = Check("test", 15, "Test", lambda ctx: asyncio.sleep(0), safety="I")
            ctx = make_ctx(intrusive=True, engagement=engagement)
            ctx.engagement = engagement
            ok, reason = check.applicability(ctx)
            self.assertFalse(ok)
            self.assertIn("excluded", reason)


class EngagementTests(unittest.TestCase):
    def test_load_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "engagement.yaml"
            path.write_text(
                "engagement:\n"
                "  name: test\n"
                "  environment: staging\n"
                "  testing_window: '2020-01-01..2020-01-02'\n"
                "  roles:\n"
                "    - name: admin\n"
                "      login: {url: /login, method: POST, fields: {u: admin, p: pass}}\n"
                "    - name: user\n"
                "      token: user-token\n"
                "  workflows:\n"
                "    checkout:\n"
                "      - {url: /cart, method: GET}\n"
                "      - {url: /pay, method: POST, params: {price: 100}}\n"
                "  admin_paths: [/admin]\n",
                encoding="utf-8",
            )
            eng = Engagement.load(str(path))
            self.assertTrue(eng.has_roles)
            self.assertTrue(eng.has_workflows)
            self.assertEqual(eng.environment, "staging")
            self.assertFalse(eng.within_window())
            self.assertIn("admin", eng.roles)
            self.assertEqual(len(eng.workflows["checkout"]), 2)

    def test_invalid_role_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "engagement.yaml"
            path.write_text("engagement:\n  roles:\n    broken: {}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                Engagement.load(str(path))


class ToolRegistryTests(unittest.TestCase):
    def test_missing_tool_reports_hint(self):
        registry = ToolRegistry(specs={
            "fake": ToolSpec("fake", "definitely-not-a-real-binary-xyz", "install fake"),
        })
        self.assertFalse(registry.available("fake"))
        result = registry.run("fake", [])
        self.assertFalse(result.ok)
        self.assertIn("install fake", result.error)

    def test_describe(self):
        from unittest.mock import patch

        with patch("scanner.tools.registry.shutil.which", return_value=None):
            rows = ToolRegistry().describe()
        self.assertTrue(rows)
        self.assertTrue(all("name" in row and "available" in row for row in rows))
        self.assertTrue(all(not row["available"] for row in rows))

    def test_availability_is_mockable_without_external_tools(self):
        from unittest.mock import patch

        registry = ToolRegistry(specs={
            "fake": ToolSpec("fake", "fake-binary", "install fake"),
        })
        with patch("scanner.tools.registry.shutil.which", return_value=None):
            self.assertFalse(registry.available("fake"))
        with patch("scanner.tools.registry.shutil.which", return_value="/tmp/fake-binary"):
            self.assertTrue(registry.available("fake"))

    def test_executable_alias_is_detected(self):
        from unittest.mock import patch

        spec = ToolSpec(
            "fake", "fake.sh", "install fake", aliases=("fake",)
        )
        registry = ToolRegistry(specs={"fake": spec})

        def fake_which(binary):
            return "/usr/bin/fake" if binary == "fake" else None

        with patch("scanner.tools.registry.shutil.which", side_effect=fake_which):
            self.assertTrue(registry.available("fake"))
            self.assertEqual(spec.path(), "/usr/bin/fake")


class LegacyMappingTests(unittest.TestCase):
    def test_attribute_findings(self):
        findings = [
            {"type": "form_xss", "name": "XSS"},
            {"type": "jwt_none_alg", "name": "JWT"},
            {"type": "unknown_type", "name": "Unknown"},
            {"type": "idor", "name": "IDOR", "checklist_id": 30},
        ]
        count = attribute(findings)
        self.assertEqual(count, 2)
        self.assertEqual(findings[0]["checklist_id"], 34)
        self.assertEqual(findings[1]["checklist_id"], 70)
        self.assertTrue(findings[1].get("partial"))
        self.assertNotIn("checklist_id", findings[2])
        self.assertEqual(findings[3]["checklist_id"], 30)


class ReportTests(unittest.TestCase):
    def test_html_report_with_coverage(self):
        cov = Coverage()
        cov.note(10, COVERED)
        cov.note(20, MANUAL, "Manual verification required")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.html"
            write_html_report({
                "target": "http://127.0.0.1:8765",
                "profile": "checklist",
                "start_time": 1_700_000_000,
                "duration": 2.0,
                "recon": {},
                "findings": [],
                "coverage": cov.summary(),
            }, output)
            content = output.read_text(encoding="utf-8")
            self.assertIn(
                f"Checklist Coverage ({cov.summary()['total']} items)",
                content,
            )
            self.assertIn("status-badge COVERED", content)
            self.assertIn("Manual Handoff", content)
            self.assertIn("Manual verification required", content)


if __name__ == "__main__":
    unittest.main()
