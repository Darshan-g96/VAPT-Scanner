"""v1.1.1 reliability and safety regression tests (offline only)."""

import asyncio
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from scanner import __version__
from scanner.checks import CHECKS, run_check, select_checks
from scanner.checks.injection import SSTI_EXECUTION_ARGS, ssti, ssti_execution
from scanner.config import ScanConfig, ScanProfile, ScopeRules
from scanner.context import ScanContext
from scanner.evidence.store import EvidenceStore, utc_now
from scanner.engine.rate_limiter import RateLimiter
from scanner.report.csv_report import write_csv_report
from scanner.report.html_report import write_html_report
from scanner.report.json_report import write_json_report
from scanner.scope import ScopeViolation, install_guard, same_origin
from scanner.tools.registry import SPECS, ToolRegistry, ToolResult, ToolSpec
from scan import build_parser

TARGET = "http://127.0.0.1:8765"


class FakeTools(ToolRegistry):
    """Tool registry that records calls without launching processes."""

    def __init__(self):
        super().__init__({})
        self.calls = []

    def available(self, name: str) -> bool:
        return True

    def run(self, name, args, **kwargs):
        self.calls.append((name, list(args)))
        return ToolResult(name, True, stdout="no vulnerability detected")


def make_ctx(target=TARGET, *, tools=None, scope=None, **overrides):
    config = ScanConfig(target, ScanProfile.get("full"), **overrides)
    if scope is not None:
        config.scope = scope
    return ScanContext(
        config=config,
        rate_limiter=RateLimiter(1000),
        tools=tools or ToolRegistry({}),
    )


class ScopeTests(unittest.IsolatedAsyncioTestCase):
    def test_strict_same_origin(self):
        self.assertTrue(same_origin(TARGET + "/a?b=1", TARGET))
        self.assertFalse(same_origin("https://127.0.0.1:8765/a", TARGET))
        self.assertFalse(same_origin("http://127.0.0.1:8766/a", TARGET))
        self.assertFalse(same_origin("http://evil.example/a", TARGET))
        self.assertFalse(same_origin("javascript:alert(1)", TARGET))

    def test_ctx_allowed_enforces_origin_scope_and_engagement(self):
        ctx = make_ctx(scope=ScopeRules(
            target=TARGET, in_scope=[TARGET + "/*"],
            out_of_scope=[TARGET + "/admin/*"], signature_present=True, source="test",
        ))
        self.assertTrue(ctx.allowed(TARGET + "/login"))
        self.assertFalse(ctx.allowed("https://evil.example/login"))
        self.assertFalse(ctx.allowed(TARGET + "/admin/panel"))
        self.assertFalse(ctx.allowed("file:///etc/passwd"))

        class Engagement:
            def url_allowed(self, url):
                return "/private" not in url

        ctx.engagement = Engagement()
        self.assertFalse(ctx.allowed(TARGET + "/private"))

    async def test_client_rejects_direct_cross_origin_request(self):
        ctx = make_ctx()
        ctx.http_client = lambda **kwargs: install_guard(
            httpx.AsyncClient(
                transport=httpx.MockTransport(lambda r: httpx.Response(200, request=r)),
                follow_redirects=True,
            ),
            ctx.allowed,
        )
        async with ctx.http_client() as client:
            with self.assertRaises(ScopeViolation):
                await client.get("https://evil.example/collect")
            ok = await client.get(TARGET + "/ok")
            self.assertEqual(ok.status_code, 200)

    async def test_client_rejects_cross_origin_redirect_before_following(self):
        requests = []

        def handler(request):
            requests.append(str(request.url))
            if request.url.path == "/redirect":
                return httpx.Response(
                    302, headers={"Location": "https://evil.example/steal"}, request=request
                )
            return httpx.Response(200, text="ok", request=request)

        ctx = make_ctx()
        ctx.http_client = lambda **kwargs: install_guard(
            httpx.AsyncClient(
                transport=httpx.MockTransport(handler),
                follow_redirects=True,
            ),
            ctx.allowed,
        )
        async with ctx.http_client() as client:
            with self.assertRaises(ScopeViolation):
                await client.get(TARGET + "/redirect")
            final = await client.get(TARGET + "/safe")
            self.assertEqual(final.status_code, 200)
        self.assertNotIn("https://evil.example/steal", requests)

    async def test_same_origin_redirect_still_follows(self):
        def handler(request):
            if request.url.path == "/go":
                return httpx.Response(302, headers={"Location": "/done"}, request=request)
            return httpx.Response(200, text="done", request=request)

        ctx = make_ctx()
        ctx.http_client = lambda **kwargs: install_guard(
            httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True),
            ctx.allowed,
        )
        async with ctx.http_client() as client:
            response = await client.get(TARGET + "/go")
        self.assertEqual(str(response.url), TARGET + "/done")


class CrawlerAndJavaScriptTests(unittest.IsolatedAsyncioTestCase):
    def patched_ctx(self, handler):
        ctx = make_ctx()
        self.requests = []

        def counting(request):
            self.requests.append(str(request.url))
            return handler(request)

        ctx.http_client = lambda **kwargs: install_guard(
            httpx.AsyncClient(
                transport=httpx.MockTransport(counting),
                follow_redirects=True,
            ),
            ctx.allowed,
        )
        return ctx

    async def test_crawler_ignores_external_links(self):
        html = (
            '<html><a href="https://evil.example/phish">external</a>'
            '<a href="/local">local</a>'
            '<script src="//cdn.example/tracker.js"></script></html>'
        )
        html_headers = {"content-type": "text/html; charset=utf-8"}

        def handler(request):
            if request.url.path == "/local":
                return httpx.Response(
                    200, text="<html>local</html>", headers=html_headers, request=request
                )
            return httpx.Response(200, text=html, headers=html_headers, request=request)

        ctx = self.patched_ctx(handler)
        urls, forms = await asyncio.wait_for(
            __import__("scanner.recon.crawler", fromlist=["crawl"]).crawl(
                TARGET, 2, 10, ctx.rate_limiter, ctx=ctx
            ),
            timeout=5,
        )
        self.assertEqual(urls, [TARGET, TARGET + "/local"])
        self.assertNotIn("https://evil.example/phish", self.requests)
        self.assertNotIn("https://cdn.example/tracker.js", self.requests)

    async def test_js_analysis_only_fetches_in_scope_scripts(self):
        page = (
            '<html><script src="https://evil.example/steal.js"></script>'
            '<script src="/app.js"></script></html>'
        )

        def handler(request):
            if request.url.path == "/page":
                return httpx.Response(200, text=page, request=request)
            if request.url.path == "/app.js":
                return httpx.Response(200, text="localStorage.setItem('theme','dark')", request=request)
            return httpx.Response(200, text="", request=request)

        ctx = self.patched_ctx(handler)
        ctx.urls = [TARGET + "/page"]
        from scanner.checks.recon import js_analysis
        await asyncio.wait_for(js_analysis(ctx), timeout=5)
        self.assertEqual(ctx.js_urls, [TARGET + "/app.js"])
        self.assertNotIn("https://evil.example/steal.js", self.requests)


class SSTISafetyTests(unittest.IsolatedAsyncioTestCase):
    def make_tools_ctx(self, **flags):
        return make_ctx(tools=FakeTools(), **flags)

    def test_gate_matrix(self):
        safe = CHECKS["injection_ssti"]
        dangerous = CHECKS["injection_ssti_execution"]
        self.assertEqual(SPECS["tplmap"].safety, "D")

        expected = {
            (False, False): (True, False),
            (True, False): (True, False),
            (False, True): (True, False),
            (True, True): (True, True),
        }
        for intrusive, execution in expected:
            with self.subTest(intrusive=intrusive, execution=execution):
                ctx = self.make_tools_ctx(intrusive=intrusive, allow_execution=execution)
                safe_ok, _ = safe.applicability(ctx)
                dangerous_ok, reason = dangerous.applicability(ctx)
                self.assertEqual(safe_ok, expected[(intrusive, execution)][0])
                self.assertEqual(dangerous_ok, expected[(intrusive, execution)][1])
                if not dangerous_ok:
                    self.assertTrue(reason)

    async def test_default_full_profile_never_runs_dangerous_check(self):
        ctx = self.make_tools_ctx()
        called = []

        async def forbidden(_ctx):
            called.append(True)
            return []

        with patch.object(CHECKS["injection_ssti_execution"], "runner", forbidden):
            for check in select_checks(ctx):
                if check.id == "injection_ssti_execution":
                    status = await run_check(ctx, check)
                    self.assertEqual(status, "SKIPPED")
        self.assertEqual(called, [])

    async def test_safe_detection_never_passes_os_shell(self):
        ctx = self.make_tools_ctx()
        await ssti(ctx)
        self.assertTrue(ctx.tools.calls)
        for _name, args in ctx.tools.calls:
            self.assertNotIn(SSTI_EXECUTION_ARGS[0], args)

    async def test_gated_execution_uses_os_shell(self):
        ctx = self.make_tools_ctx(intrusive=True, allow_execution=True)

        class ShellTools(FakeTools):
            def run(self, name, args, **kwargs):
                self.calls.append((name, list(args)))
                return ToolResult(name, True, stdout="command shell opened")

        ctx.tools = ShellTools()
        await ssti_execution(ctx)
        self.assertIn(SSTI_EXECUTION_ARGS[0], ctx.tools.calls[0][1])


class ToolEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.evidence = EvidenceStore(self.root, "tool-evidence")
        self.ctx = ScanContext(
            config=ScanConfig(TARGET, ScanProfile.get("headers")),
            rate_limiter=RateLimiter(1000),
            tools=ToolRegistry({}),
            evidence=self.evidence,
        )

    def write_script(self, name: str, body: str) -> str:
        path = self.root / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def test_stdout_stderr_metadata_artifact_and_redaction(self):
        binary = self.write_script("fake-tool", """#!/bin/sh
if [ "$1" = "--version" ]; then echo "fake-tool 2.0"; exit 0; fi
echo "STDOUT_MARKER line one"
echo "STDERR_MARKER line two" >&2
exit 3
""")
        registry = ToolRegistry(
            specs={"fake": ToolSpec("fake", binary, "install fake", version_flag="--version")},
            context=self.ctx,
        )
        result = registry.run(
            "fake", ["--token", "supersecrettoken123", "--label", "STDOUT_MARKER"]
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.returncode, 3)
        self.assertIn("STDOUT_MARKER", result.stdout)
        self.assertIn("STDERR_MARKER", result.stderr)
        self.assertEqual(result.version, "fake-tool 2.0")
        self.assertTrue(result.started_at)
        self.assertGreaterEqual(result.duration_ms, 0)
        self.assertNotIn("supersecrettoken123", result.redacted_command)
        self.assertIn("[REDACTED]", result.redacted_command)

        ref = result.artifact
        self.assertTrue(ref)
        artifact = Path(ref["path"])
        self.assertTrue(artifact.is_file())
        payload = json.loads(artifact.read_text(encoding="utf-8"))
        self.assertEqual(payload["tool"], "fake")
        self.assertEqual(payload["returncode"], 3)
        self.assertIn("STDERR_MARKER", payload["stderr"])
        self.assertEqual(
            hashlib.sha256(artifact.read_bytes()).hexdigest(), ref["sha256"]
        )
        self.assertEqual(
            payload["stdout_raw_sha256"],
            hashlib.sha256(result.stdout.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(len(self.ctx.tool_runs), 1)
        self.assertEqual(self.ctx.tool_runs[0]["artifact_sha256"], ref["sha256"])

    def test_tool_timeout_is_recorded(self):
        binary = self.write_script("slow-tool", """#!/bin/sh
if [ "$1" = "--version" ]; then echo "slow 1.0"; exit 0; fi
sleep 2
""")
        registry = ToolRegistry(
            specs={"slow": ToolSpec("slow", binary, "install slow", version_flag="--version")},
            context=self.ctx,
        )
        result = registry.run("slow", [], timeout=1)
        self.assertTrue(result.timed_out)
        self.assertIn("timed out", result.error)
        self.assertTrue(result.artifact_path)
        self.assertEqual(self.ctx.tool_runs[0]["timed_out"], True)

    def test_missing_binary_creates_error_evidence(self):
        registry = ToolRegistry(
            specs={"gone": ToolSpec("gone", "definitely-not-a-binary-xyz-987", "install gone")},
            context=self.ctx,
        )
        result = registry.run("gone", [])
        self.assertFalse(result.ok)
        self.assertIn("install gone", result.error)
        self.assertEqual(result.version, "not installed")
        self.assertTrue(result.artifact_path)
        payload = json.loads(Path(result.artifact["path"]).read_text(encoding="utf-8"))
        self.assertIn("install gone", payload["error"])


class ReportTelemetryTests(unittest.TestCase):
    def test_errors_recon_and_evidence_are_consistent_across_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence_root = root / "evidence"
            artifact = evidence_root / "scan-9" / "http" / "00001_GET.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_text('{"request":"GET /x","response":200}', encoding="utf-8")

            finding = {
                "id": "VAPT-0001", "scan_id": "scan-9", "name": "Probe",
                "severity": "high", "validation_status": "CONFIRMED",
                "confidence": 85, "reportable": True,
                "evidence_refs": [{
                    "path": str(artifact),
                    "relative_path": "scan-9/http/00001_GET.json",
                    "file_name": artifact.name, "kind": "http",
                    "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                }],
                "tool_runs": [{"tool": "fake", "artifact": "scan-9/tools/fake_run_00001.json"}],
            }
            results = {
                "scan_id": "scan-9", "target": TARGET, "profile": "full",
                "start_time": 1_700_000_000, "duration": 1.0,
                "evidence_directory": str(evidence_root / "scan-9"),
                "recon": {
                    "urls": [TARGET], "forms": [], "endpoints": [],
                    "dns": {"subdomains": ["api.127.0.0.1.test"]},
                    "tool_outputs": {"fake": "FAKE_TOOL_OUTPUT_MARKER"},
                },
                "errors": [{"module": "injection_xss", "message": "ERROR_MARKER"}],
                "timeouts": [{"module": "check_99", "reason": "TIMEOUT_MARKER"}],
                "skipped": [{"module": "check_8", "reason": "SKIP_REASON_MARKER"}],
                "tool_runs": [{"tool": "fake", "command": "fake --label x", "artifact": "scan-9/tools/fake_run.json"}],
                "findings": [finding],
            }

            out = root / "reports"
            out.mkdir()
            json_path, html_path, csv_path = (
                out / "report.json", out / "report.html", out / "findings.csv"
            )
            write_json_report(results, json_path)
            write_html_report(results, html_path)
            write_csv_report(results, csv_path)

            data = json.loads(json_path.read_text(encoding="utf-8"))
            for key in ("recon", "errors", "timeouts", "skipped", "tool_runs"):
                self.assertIn(key, data)
            self.assertIn("ERROR_MARKER", json.dumps(data))
            self.assertTrue(data["findings"][0]["evidence_refs"][0]["href"])

            html = html_path.read_text(encoding="utf-8")
            for marker in (
                "Execution Diagnostics", "ERROR_MARKER", "TIMEOUT_MARKER",
                "SKIP_REASON_MARKER", "FAKE_TOOL_OUTPUT_MARKER",
                'href="../evidence/scan-9/http/00001_GET.json"',
            ):
                self.assertIn(marker, html)

            csv_text = csv_path.read_text(encoding="utf-8")
            self.assertIn("recon_url_count", csv_text)
            self.assertIn("dns_subdomain_count", csv_text)
            self.assertIn("timeout_count", csv_text)
            self.assertIn("VAPT-0001", csv_text)


class VersionAndCliTests(unittest.TestCase):
    def test_version_metadata(self):
        self.assertEqual(__version__, "1.6.0")
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        self.assertIn('version = "1.6.0"', pyproject.read_text(encoding="utf-8"))

    def test_cli_keeps_existing_options(self):
        args = build_parser().parse_args([
            "-t", TARGET, "-p", "full", "--intrusive", "--allow-execution",
            "--output", "report.html", "--csv", "findings.csv",
        ])
        self.assertTrue(args.intrusive)
        self.assertTrue(args.allow_execution)
        self.assertEqual(args.output, "report.html")
        self.assertEqual(args.csv_report, "findings.csv")


if __name__ == "__main__":
    unittest.main()
