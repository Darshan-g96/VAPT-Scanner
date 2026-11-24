"""Offline smoke tests for the scanner's core helpers."""

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.config import ScanConfig, ScanProfile, load_scope  # noqa: E402
from scanner.engine.custom_checks.form_fuzz import (  # noqa: E402
    XSS_PAYLOADS,
    looks_like_sql_error,
    looks_like_xss_reflection,
    select_form_inputs,
)
from scanner.engine.custom_checks.jwt import analyze_jwt  # noqa: E402
from scanner.engine.nuclei_wrapper import (  # noqa: E402
    normalize_nuclei_finding,
    resolve_template_paths,
)
from scanner.recon.endpoints import extract_endpoints, find_idor_candidates  # noqa: E402
from scanner.report.html_report import write_html_report  # noqa: E402
from scan import clean_status, run_with_heartbeat  # noqa: E402


class ConfigTests(unittest.TestCase):
    def test_auth_header_forms(self):
        config = ScanConfig(
            target="example.com",
            profile=ScanProfile.get("headers"),
            auth_header="Authorization: Bearer secret",
            cookie="Cookie: session=abc",
        )
        self.assertEqual(config.target, "https://example.com")
        self.assertEqual(config.http_headers(), {
            "Authorization": "Bearer secret",
            "Cookie": "session=abc",
        })

    def test_scope_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.yaml"
            path.write_text(
                "scope:\n"
                "  target: https://example.com\n"
                "  in_scope: ['https://example.com/*']\n"
                "  out_of_scope: ['https://example.com/admin/*']\n"
                "  constraints:\n"
                "    max_requests_per_second: 5\n"
                "  signature: |\n"
                "    -----BEGIN PGP SIGNATURE-----\n"
                "    abc\n"
                "    -----END PGP SIGNATURE-----\n",
                encoding="utf-8",
            )
            rules = load_scope(path, "https://example.com", 5)
            self.assertTrue(rules.signature_present)
            self.assertTrue(rules.allows("https://example.com/login"))
            self.assertFalse(rules.allows("https://example.com/admin/panel"))
            self.assertFalse(rules.allows("https://other.example.org/"))
            with self.assertRaises(ValueError):
                load_scope(path, "https://example.com", 10)


class FindingTests(unittest.TestCase):
    def test_nuclei_severity_comes_from_info(self):
        finding = normalize_nuclei_finding({
            "template-id": "test-template",
            "info": {
                "name": "Test",
                "severity": "high",
                "reference": "https://example.com/advisory",
            },
            "extracted-results": ["value"],
        })
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["references"], ["https://example.com/advisory"])
        self.assertEqual(finding["extracted_results"], ["value"])
        self.assertNotIn("raw", finding)

    def test_jwt_analysis(self):
        import base64

        def b64(value):
            return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

        token = f"{b64({'alg': 'none'})}.{b64({'sub': '1'})}.signature"
        types = {finding["type"] for finding in analyze_jwt(token)}
        self.assertIn("jwt_none_alg", types)
        self.assertIn("jwt_no_expiration", types)

    def test_idor_candidates(self):
        endpoints = extract_endpoints(
            ["https://example.com/user?id=7"],
            [{"action": "https://example.com/account", "method": "POST",
              "inputs": [{"name": "account_id", "value": "2"}]}],
        )
        candidates = find_idor_candidates(endpoints)
        self.assertEqual(len(candidates), 2)
        self.assertEqual(candidates[0]["endpoint"]["parameters"][0]["values"], ["7"])

    def test_template_path_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "http" / "cves").mkdir(parents=True)
            paths, tags = resolve_template_paths(root, ["cves", "tokens"])
            self.assertEqual(paths, [root / "http" / "cves"])
            self.assertEqual(tags, ["token-spray"])


class FormFuzzTests(unittest.TestCase):
    def test_safe_input_selection(self):
        endpoint = {
            "source": "form",
            "method": "GET",
            "parameters": [
                {"name": "q", "input_type": "text", "value": ""},
                {"name": "pass", "input_type": "password", "value": ""},
                {"name": "csrfmiddlewaretoken", "input_type": "hidden", "value": "x"},
                {"name": "page", "input_type": "number", "value": "1"},
                {"name": "extra", "input_type": "text", "value": ""},
            ],
        }
        selected = select_form_inputs(endpoint)
        self.assertEqual([p["name"] for p in selected], ["q", "page"])

    def test_post_forms_need_opt_in(self):
        endpoint = {
            "source": "form", "method": "POST",
            "parameters": [{"name": "q", "input_type": "text", "value": ""}],
        }
        self.assertEqual(select_form_inputs(endpoint), [])
        self.assertEqual(len(select_form_inputs(endpoint, include_post=True)), 1)

    def test_xss_and_sql_detection(self):
        payload = XSS_PAYLOADS[0]
        self.assertTrue(looks_like_xss_reflection(f"<html><body>{payload}</body></html>"))
        self.assertFalse(looks_like_xss_reflection(f"<html>&lt;script&gt;alert(1)&lt;/script&gt;</html>"))
        self.assertEqual(
            looks_like_sql_error("You have an error in your SQL syntax near ''"),
            "you have an error in your sql syntax",
        )
        self.assertIsNone(looks_like_sql_error("All good"))


class StatusTests(unittest.TestCase):
    def test_clean_status_strips_ansi(self):
        self.assertEqual(
            clean_status("\x1b[34m[INF]\x1b[0m  12 requests  \n"),
            "[INF] 12 requests",
        )

    def test_heartbeat_keeps_refreshing(self):
        updates = []

        class FakeProgress:
            def update(self, task_id, **kwargs):
                updates.append(kwargs["description"])

        async def worker(tick):
            await asyncio.sleep(1.2)
            tick(count=3, line="Requests: 10")
            return "done"

        result = asyncio.run(run_with_heartbeat(FakeProgress(), 0, "Nuclei", worker, timeout=5))
        self.assertEqual(result, "done")
        self.assertGreaterEqual(len(updates), 2)
        self.assertTrue(any("limit 5s" in text for text in updates))
        self.assertTrue(any("3 findings" in text for text in updates))


class ReportTests(unittest.TestCase):
    def test_html_report_escapes_inline_script_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.html"
            write_html_report({
                "target": "https://example.com",
                "profile": "headers",
                "start_time": 1_700_000_000,
                "duration": 1.5,
                "recon": {},
                "findings": [{"name": "</script><script>alert(1)</script>", "severity": "high"}],
            }, output)
            content = output.read_text(encoding="utf-8")
            self.assertNotIn("</script><script>alert(1)</script>", content)
            self.assertIn("\\u003c/script\\u003e", content)


if __name__ == "__main__":
    unittest.main()
