"""Offline tests for the beginner CLI guide and safe credential handling."""

from __future__ import annotations

import base64
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from scanner.cli_guide import (
    build_wizard_command, collect_wizard_answers, print_explanation, run_wizard,
)
from scan import apply_goal, build_parser, resolve_auth_inputs

ROOT = Path(__file__).resolve().parents[1]
TARGET = "https://example.com"
SECRET = "session=SUPERSECRET-CLI-GUIDE-VALUE"


def run_cli(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scan.py"), *arguments],
        cwd=str(ROOT), capture_output=True, text=True, timeout=30,
    )


class ShortHelpTests(unittest.TestCase):
    def test_short_help_is_beginner_friendly(self):
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                result = run_cli(flag)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--wizard", result.stdout)
                self.assertIn("--help-all", result.stdout)
                self.assertIn("--cookie-env", result.stdout)
                self.assertNotIn("--dns-dkim-selector", result.stdout)
                self.assertNotIn("--api-max-operations", result.stdout)

    def test_help_all_is_full_reference(self):
        result = run_cli("--help-all")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--dns-dkim-selector", result.stdout)
        self.assertIn("--api-max-operations", result.stdout)
        self.assertIn("--intrusive", result.stdout)

    def test_guide_flags_do_not_require_target(self):
        for flag in ("--list-profiles", "--list-modules", "--examples"):
            with self.subTest(flag=flag):
                result = run_cli(flag)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.strip())

    def test_scan_still_requires_target(self):
        result = run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("--target/-t is required", result.stderr)


class ExplanationTests(unittest.TestCase):
    def test_master_explanation_never_implies_dangerous_flags(self):
        args = build_parser().parse_args([
            "-t", TARGET, "-A", "--cookie-env", "VAPT_SESSION_COOKIE",
        ])
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            print_explanation(args)
        output = buffer.getvalue()
        self.assertIn("master scan", output)
        self.assertIn("no engagement file", output)
        self.assertIn("credentials configured: True", output)

        will_do = output.split("This will:")[1].split("This will NOT:")[0]
        will_not = output.split("This will NOT:")[1].split("Authorization status:")[0]
        for flag in ("--intrusive", "--allow-execution", "--browser-js",
                     "--browser-auth", "--dns-axfr", "--api-disposable-resource"):
            self.assertIn(f"enable {flag}", will_not)
            self.assertNotIn(f"enable {flag}", will_do)


class WizardTests(unittest.TestCase):
    def _in_temp_dir(self):
        """Return (temporary directory, original cwd) for wizard file writes."""
        tmp = tempfile.TemporaryDirectory()
        original = Path.cwd()
        os.chdir(tmp.name)
        return tmp, original

    def test_wizard_never_places_secret_in_argv_or_output(self):
        answers_iter = iter([
            TARGET, "y", "7", "", "", "", "", "", "", "", "", "2", "",
        ])
        tmp, original = self._in_temp_dir()
        try:
            captured = io.StringIO()
            with redirect_stdout(captured):
                answers = collect_wizard_answers(
                    input_fn=lambda _: next(answers_iter),
                    secret_fn=lambda _: SECRET,
                )
            self.assertIsNotNone(answers)
            self.assertEqual(answers["engagement"], "report-engagement.yaml")
            engagement_text = Path("report-engagement.yaml").read_text(encoding="utf-8")
            self.assertNotIn(SECRET, engagement_text)

            argv, env = build_wizard_command(answers)
            self.assertNotIn(SECRET, argv)
            self.assertEqual(env["VAPT_SESSION_COOKIE"], SECRET)
            self.assertIn("--cookie-env", argv)
            self.assertIn("-A", argv)
            self.assertIn("--engagement", argv)

            dangerous = {
                "--intrusive", "--allow-execution", "--browser-js", "--browser-auth",
                "--dns-axfr", "--api-disposable-resource",
            }
            self.assertFalse(dangerous.intersection(argv))

            Path("report-engagement.yaml").unlink()
            ran: list = []
            wizard_iter = iter([
                TARGET, "y", "7", "", "", "", "", "", "", "", "", "2", "",
            ])
            output = io.StringIO()
            with redirect_stdout(output):
                started = run_wizard(
                    lambda child_argv: ran.append(child_argv),
                    input_fn=lambda _: next(wizard_iter),
                    secret_fn=lambda _: SECRET,
                    confirm_fn=lambda _: False,
                )
            self.assertFalse(started)
            self.assertEqual(ran, [])
            preview = output.getvalue()
            self.assertIn("read -r VAPT_SESSION_COOKIE", preview)
            self.assertIn("export VAPT_SESSION_COOKIE", preview)
            self.assertIn("--cookie-env VAPT_SESSION_COOKIE", preview)
            command_lines = [
                line for line in preview.splitlines() if line.startswith("python scan.py ")
            ]
            self.assertEqual(len(command_lines), 1)
            self.assertNotIn("VAPT_SESSION_COOKIE=<hidden>", preview)
            self.assertNotIn(SECRET, preview)
        finally:
            os.chdir(original)
            tmp.cleanup()

    def test_wizard_stops_without_authorization(self):
        answers_iter = iter([TARGET, "n"])
        output = io.StringIO()
        with redirect_stdout(output):
            answers = collect_wizard_answers(
                input_fn=lambda _: next(answers_iter),
                secret_fn=lambda _: SECRET,
            )
        self.assertIsNone(answers)
        self.assertIn("requires explicit authorization", output.getvalue())

    def test_wizard_rejects_file_extension_as_report_prefix(self):
        answers_iter = iter([TARGET, "y", "1", ".html", "1", ""])
        with redirect_stdout(io.StringIO()):
            answers = collect_wizard_answers(
                input_fn=lambda _: next(answers_iter),
                secret_fn=lambda _: SECRET,
            )
        self.assertEqual(answers["prefix"], "report")
        argv, _ = build_wizard_command(answers)
        self.assertIn("-p", argv)
        self.assertIn("report.html", argv)
        self.assertNotIn(".html.html", argv)

    def test_wizard_strips_accidental_engagement_flag(self):
        tmp, original = self._in_temp_dir()
        try:
            existing = Path("existing-engagement.yaml")
            existing.write_text("engagement:\n  name: existing\n", encoding="utf-8")
            answers_iter = iter([
                TARGET, "y", "7", "", "", "2", f"--engagement {existing}", "1", "",
            ])
            output = io.StringIO()
            with redirect_stdout(output):
                answers = collect_wizard_answers(
                    input_fn=lambda _: next(answers_iter),
                    secret_fn=lambda _: SECRET,
                )
            self.assertEqual(answers["engagement"], str(existing))
            self.assertIn("wizard adds --engagement", output.getvalue())
        finally:
            os.chdir(original)
            tmp.cleanup()

    def test_wizard_rejects_missing_engagement_file(self):
        answers_iter = iter([TARGET, "y", "7", "", "", "2", "missing-engagement.yaml"])
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                collect_wizard_answers(
                    input_fn=lambda _: next(answers_iter),
                    secret_fn=lambda _: SECRET,
                )

    def test_wizard_active_modules_require_engagement(self):
        answers_iter = iter([TARGET, "y", "5", "", "", "3"])
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                collect_wizard_answers(
                    input_fn=lambda _: next(answers_iter),
                    secret_fn=lambda _: SECRET,
                )

    def test_wizard_generated_engagement_records_only_authorized_modules(self):
        answers_iter = iter([
            TARGET, "y", "1,2,3", "1", "custom", "", "", "", "", "", "", "1", "",
        ])
        tmp, original = self._in_temp_dir()
        try:
            output = io.StringIO()
            with redirect_stdout(output):
                answers = collect_wizard_answers(
                    input_fn=lambda _: next(answers_iter),
                    secret_fn=lambda _: SECRET,
                )
            document = yaml.safe_load(
                Path("custom-engagement.yaml").read_text(encoding="utf-8")
            )["engagement"]
            self.assertTrue(document["dns_scan_authorization"])
            self.assertFalse(document["network_scan_authorization"])
            self.assertFalse(document["browser_scan_authorization"])
            self.assertFalse(document["api_scan_authorization"])
            self.assertFalse(document["infrastructure_scan_authorization"])
            self.assertEqual(document["scope"]["in_scope"], ["example.com"])
            self.assertIn("..", document["testing_window"])
            self.assertNotIn("credentials", document)
            self.assertIn("will be SKIPPED", output.getvalue())

            argv, _ = build_wizard_command(answers)
            self.assertIn("--dns-domain", argv)
            self.assertIn("--network-target", argv)
            self.assertIn("--engagement", argv)
        finally:
            os.chdir(original)
            tmp.cleanup()


class CredentialHandlingTests(unittest.TestCase):
    def test_environment_credentials_are_resolved_without_argv_secrets(self):
        args = build_parser().parse_args([
            "-t", TARGET, "--cookie-env", "TEST_COOKIE",
            "--basic-auth-env", "TEST_BASIC",
        ])
        environ = {"TEST_COOKIE": SECRET, "TEST_BASIC": "user:password123"}
        with patch.dict("os.environ", environ, clear=False):
            cookie, auth_header = resolve_auth_inputs(args)
        self.assertEqual(cookie, SECRET)
        self.assertTrue(auth_header.startswith("Basic "))
        decoded = base64.b64decode(auth_header.split(" ", 1)[1]).decode()
        self.assertEqual(decoded, "user:password123")
        self.assertNotIn("password123", repr(args))

    def test_auth_header_and_basic_env_are_mutually_exclusive(self):
        args = build_parser().parse_args([
            "-t", TARGET, "--auth-header-env", "TEST_HEADER",
            "--basic-auth-env", "TEST_BASIC",
        ])
        with patch.dict(
            "os.environ", {"TEST_HEADER": "Bearer x", "TEST_BASIC": "u:p"}, clear=False
        ):
            with self.assertRaises(ValueError):
                resolve_auth_inputs(args)

    def test_credential_file_requires_placeholders(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "credentials.yaml"
            path.write_text(
                "credentials:\n  cookie: ${TEST_FILE_COOKIE}\n", encoding="utf-8"
            )
            args = build_parser().parse_args([
                "-t", TARGET, "--credential-file", str(path),
            ])
            with patch.dict(
                "os.environ", {"TEST_FILE_COOKIE": SECRET}, clear=False
            ):
                cookie, auth_header = resolve_auth_inputs(args)
            self.assertEqual(cookie, SECRET)
            self.assertIsNone(auth_header)

            path.write_text(
                "credentials:\n  cookie: session=literal-secret\n", encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                resolve_auth_inputs(args)


class GoalPresetTests(unittest.TestCase):
    def test_goal_presets_reuse_profiles_without_new_permissions(self):
        args = build_parser().parse_args(["-t", TARGET, "--goal", "api"])
        apply_goal(args)
        self.assertEqual(args.profile, "api_advanced")
        self.assertTrue(args.api)
        self.assertFalse(args.intrusive)
        self.assertFalse(args.allow_execution)
        self.assertFalse(args.browser_js)
        self.assertFalse(args.browser_auth)
        self.assertFalse(args.dns_axfr)

        args = build_parser().parse_args(["-t", TARGET, "--goal", "everything-safe"])
        apply_goal(args)
        self.assertTrue(args.all)
        self.assertEqual(args.profile, "full")
        self.assertFalse(args.intrusive)
        self.assertFalse(args.allow_execution)

    def test_network_goal_uses_target_host(self):
        args = build_parser().parse_args(["-t", TARGET, "--goal", "network"])
        apply_goal(args)
        self.assertEqual(args.network_target, ["example.com"])
        self.assertEqual(args.profile, "network")


class EngagementValidationTests(unittest.TestCase):
    def test_missing_engagement_file_has_clean_cli_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing-engagement.yaml"
            result = run_cli(
                "-t", TARGET, "-A", "--dry-run", "--engagement", str(missing)
            )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Engagement file not found", result.stdout)
        self.assertNotIn("Traceback", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_malformed_engagement_file_has_clean_cli_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad-engagement.yaml"
            path.write_text("engagement: [\n", encoding="utf-8")
            result = run_cli(
                "-t", TARGET, "-A", "--dry-run", "--engagement", str(path)
            )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Could not load engagement file", result.stdout)
        self.assertNotIn("Traceback", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_valid_engagement_file_is_used_by_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "engagement.yaml"
            path.write_text("engagement:\n  name: guide-test\n", encoding="utf-8")
            result = run_cli(
                "-t", TARGET, "-A", "--dry-run", "--engagement", str(path)
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Engagement: guide-test", result.stdout)


if __name__ == "__main__":
    unittest.main()
