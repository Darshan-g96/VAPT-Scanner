"""v1.3.0 browser automation tests — offline only, mocked Playwright/Katana."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.browser import playwright_runner as runner
from scanner.browser.endpoints import (
    endpoints_from_events, parse_katana_output, summarize,
)
from scanner.browser.evidence import (
    redact_events, version_provenance, write_browser_artifact,
)
from scanner.browser.models import BrowserEvent, DomProof
from scanner.browser.katana import katana_scope_allows
from scanner.browser.scope import (
    browser_allowed, dedupe_events, filter_observations, third_party_urls,
)
from scanner.checks import CHECKS, load_modules, run_check
from scanner.checklist import SKIPPED
from scanner.config import BrowserConfig, ScanConfig, ScanProfile, ScopeRules
from scanner.context import ScanContext
from scanner.engagement import Engagement
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.store import EvidenceStore
from scanner.tools.registry import ToolResult
from scanner.validation import enrich_findings
from scanner.validation.status import CONFIRMED, NEEDS_MANUAL_VERIFICATION
from scanner.validation.validators import validate

TARGET = "http://127.0.0.1:8765"
THIRD_PARTY = "http://thirdparty.test/page"

_BINARY_VERSION_PATCHER = None


def setUpModule():
    """Keep version provenance offline: never execute Katana during tests."""
    global _BINARY_VERSION_PATCHER
    _BINARY_VERSION_PATCHER = patch(
        "scanner.browser.evidence._binary_version", return_value="not installed"
    )
    _BINARY_VERSION_PATCHER.start()


def tearDownModule():
    if _BINARY_VERSION_PATCHER is not None:
        _BINARY_VERSION_PATCHER.stop()


def make_engagement(*, authorized=True, js=False, role=None,
                    in_scope=None, out_of_scope=None):
    raw = {
        "name": "browser-test",
        "browser_scan_authorization": authorized,
        "browser_js_execution_authorization": js,
        "scope": {
            "in_scope": in_scope if in_scope is not None else ["127.0.0.1:8765"],
            "out_of_scope": out_of_scope if out_of_scope is not None else [
                "thirdparty.test", "dev.example.com",
            ],
        },
    }
    roles = {}
    if role:
        raw["browser"] = {"role": role}
        roles = {
            role: {
                "token": "sensitive-token-value",
                "session_header": "X-Session",
            }
        }
        raw["roles"] = roles
    return Engagement(raw=raw, name="browser-test", roles=roles)


def make_ctx(*, authorized=True, js=False, role=None, scope=True, evidence=True,
             browser=True, katana=True, authenticated=False,
             target=TARGET, in_scope=None, out_of_scope=None):
    profile = ScanProfile.get("browser")
    config = ScanConfig(
        target, profile,
        browser=BrowserConfig(
            enabled=browser, timeout=5, max_urls=5, max_depth=1,
            js_wait_ms=0, js_execution=js, katana=katana,
            authenticated=authenticated,
        ),
    )
    if scope:
        config.scope = ScopeRules(
            target=target,
            in_scope=in_scope if in_scope is not None else ["127.0.0.1:8765"],
            out_of_scope=out_of_scope if out_of_scope is not None else [
                "thirdparty.test", "dev.example.com",
            ],
        )
    store = EvidenceStore(Path(tempfile.mkdtemp()), "browser-test") if evidence else None
    ctx = ScanContext(
        config=config, rate_limiter=RateLimiter(1000),
        engagement=make_engagement(
            authorized=authorized, js=js, role=role,
            in_scope=in_scope, out_of_scope=out_of_scope,
        ),
        evidence=store, scan_id="browser-scan",
    )
    ctx.urls = [TARGET + "/app", TARGET + "/api"]
    return ctx


# ---------------------------------------------------------------------------
# Fake Playwright implementation (no browser, no network)
# ---------------------------------------------------------------------------

class FakeRequest:
    def __init__(self, url, method="GET", resource_type="document"):
        self.url, self.method, self.resource_type = url, method, resource_type


class FakeRoute:
    def __init__(self, request):
        self.request = request
        self.action = ""

    async def continue_(self):
        self.action = "continue"

    async def abort(self):
        self.action = "abort"


class FakeResponse:
    def __init__(self, url, status=200, body=""):
        self.url, self.status, self.body = url, status, body

    async def text(self):
        return self.body


class FakeWebSocket:
    def __init__(self, url):
        self.url = url


class FakeConsole:
    def __init__(self, text):
        self.text = text


class FakePage:
    def __init__(self, context, dom_origin=False):
        self.context = context
        self.handlers = {}
        self.goto_calls = []
        self.executed = False
        self.dom_origin = dom_origin
        self.links = [TARGET + "/app", THIRD_PARTY]
        self.routes = []
        self.probe_body = ""

    def on(self, name, handler):
        self.handlers.setdefault(name, []).append(handler)

    def emit(self, name, value):
        for handler in self.handlers.get(name, []):
            handler(value)

    async def goto(self, url, **kwargs):
        self.goto_calls.append(url)
        route = FakeRoute(FakeRequest(url))
        if self.context.route_handler:
            await self.context.route_handler(route)
        self.routes.append(route.action)
        if route.action == "abort":
            return
        self.emit("request", FakeRequest(url))
        self.emit("response", FakeResponse(url, body=self.probe_body))
        return FakeResponse(url, body=self.probe_body)

    async def wait_for_timeout(self, ms):
        return None

    async def eval_on_selector_all(self, selector, expression):
        if selector == "script":
            return ["var q = location.search; el.innerHTML = q;"] if self.dom_origin else []
        return list(self.links)

    async def evaluate(self, expression, argument=None):
        text = str(expression)
        if "__vapt_sink_hits" in text:
            return ["innerHTML"] if (self.executed and self.dom_origin) else []
        if "document.scripts" in text:
            return ["var q = location.search; el.innerHTML = q;"] if self.dom_origin else []
        return self.executed

    async def content(self):
        return "<html><body>marker</body></html>"


class FakeContext:
    def __init__(self, dom_origin=False):
        self.route_handler = None
        self.page = FakePage(self, dom_origin=dom_origin)

    async def route(self, pattern, handler):
        self.route_handler = handler

    async def new_page(self):
        return self.page

    async def close(self):
        return None


class FakeBrowser:
    version = "Chromium-Test-120"

    def __init__(self, dom_origin=False):
        self.context = FakeContext(dom_origin=dom_origin)

    async def new_context(self, **kwargs):
        self.context.kwargs = kwargs
        return self.context

    async def close(self):
        return None


class FakeChromium:
    def __init__(self, dom_origin=False):
        self.browser = FakeBrowser(dom_origin=dom_origin)

    async def launch(self, **kwargs):
        self.launch_kwargs = kwargs
        return self.browser


class FakePlaywright:
    def __init__(self, dom_origin=False):
        self.chromium = FakeChromium(dom_origin=dom_origin)


class FakeLauncher:
    def __init__(self, dom_origin=False):
        self.instance = FakePlaywright(dom_origin=dom_origin)

    async def __aenter__(self):
        return self.instance

    async def __aexit__(self, *args):
        return False


def fake_launcher(executed=False, dom_origin=False, probe_body=""):
    launcher = FakeLauncher(dom_origin=dom_origin)
    page = launcher.instance.chromium.browser.context.page
    page.executed = executed
    page.probe_body = probe_body
    return lambda: launcher


# ---------------------------------------------------------------------------
# Pure logic tests
# ---------------------------------------------------------------------------

class ScopeAndEndpointTests(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()

    def test_browser_scope_allows_seed_and_blocks_third_party(self):
        self.assertTrue(browser_allowed(TARGET + "/app", self.ctx))
        self.assertFalse(browser_allowed(THIRD_PARTY, self.ctx))
        self.assertTrue(browser_allowed("wss://127.0.0.1:8765/socket", self.ctx))
        self.assertFalse(browser_allowed("", self.ctx))

    def test_explicit_allowlisted_sibling_host_and_bare_exclusion(self):
        ctx = make_ctx(
            target="http://example.com",
            in_scope=["example.com", "*.example.com"],
            out_of_scope=["dev.example.com"],
        )
        self.assertTrue(browser_allowed("http://api.example.com/public", ctx))
        self.assertFalse(browser_allowed("http://dev.example.com/secret", ctx))
        self.assertFalse(browser_allowed("http://thirdparty.test/page", ctx))

        ctx.engagement.exclusions.append("thirdparty.test")
        from scanner.browser.katana import katana_scope_args
        args = katana_scope_args(ctx)
        self.assertIn("-cos", args)
        self.assertIn("thirdparty", " ".join(args))

    def test_endpoint_classification(self):
        events = [
            BrowserEvent("request", TARGET + "/users?id=7", method="GET", resource_type="xhr"),
            BrowserEvent("request", TARGET + "/graphql", method="POST",
                         resource_type="fetch", detail='{"operationName":"GetUser"}'),
            BrowserEvent("websocket", "wss://127.0.0.1:8765/ws", method="WS"),
            BrowserEvent("request", TARGET + "/orders", method="POST", resource_type="document"),
            BrowserEvent("request", THIRD_PARTY, method="GET", resource_type="script",
                         in_scope=False),
        ]
        endpoints = endpoints_from_events(events, self.ctx)
        kinds = {item.kind for item in endpoints}
        self.assertEqual(kinds, {"xhr", "graphql", "websocket", "rest"})
        self.assertTrue(all(item.in_scope for item in endpoints))
        self.assertNotIn(THIRD_PARTY, [item.url for item in endpoints])
        graphql = next(item for item in endpoints if item.kind == "graphql")
        self.assertIn("operationName", graphql.parameters)
        self.assertEqual(summarize(endpoints)["websocket"], 1)

    def test_katana_json_lines_and_scope(self):
        output = "\n".join([
            json.dumps({"url": TARGET + "/a?x=1", "method": "GET", "tag": "link"}),
            json.dumps({"url": THIRD_PARTY, "method": "GET", "tag": "link"}),
            json.dumps({"url": TARGET + "/graphql", "method": "POST",
                        "source": "body", "request": {"method": "POST"}}),
            "not json but url " + TARGET + "/plain",
            TARGET + "/plain",
        ])
        parsed = parse_katana_output(output)
        scoped = filter_observations(parsed, self.ctx)
        urls = [item.url for item in scoped]
        self.assertIn(TARGET + "/a?x=1", urls)
        self.assertIn(TARGET + "/graphql", urls)
        self.assertNotIn(THIRD_PARTY, urls)
        graphql = next(item for item in scoped if item.kind == "graphql")
        self.assertEqual(graphql.method, "POST")

    def test_katana_version_never_leaks_truncated_banner(self):
        from scanner.browser.katana import _normalize_version
        self.assertEqual(_normalize_version("[INF] Current version: v1.6.1"), "v1.6.1")
        self.assertEqual(_normalize_version("katana 1.0-test"), "1.0")
        self.assertEqual(_normalize_version("__ __ / /_____ _/ /____ ____ ___ _"), "")

    def test_real_katana_16_jsonl_shape(self):
        from scanner.browser.evidence import clean_version

        banner = (
            r"__ __ / /_____ _/ /____ ____ ___ _ "
            r"[INF] Current version: v1.6.1\nprojectdiscovery.io"
        )
        self.assertEqual(clean_version(banner), "v1.6.1")
        line = json.dumps({
            "timestamp": "2026-11-25T00:00:00+00:00",
            "request": {
                "method": "GET",
                "endpoint": TARGET + "/api/user?id=4",
                "tag": "a",
                "raw": "GET /api/user?id=4 HTTP/1.1\r\nCookie: session=secret-token",
            },
            "response": {"body": "<html>secret-body</html>"},
        })
        parsed = parse_katana_output(line)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].url, TARGET + "/api/user?id=4")
        self.assertEqual(parsed[0].method, "GET")
        self.assertEqual(parsed[0].source, "a")
        self.assertEqual(parsed[0].parameters, ["id"])
        self.assertNotIn("secret-token", repr(parsed[0].to_dict()))
        self.assertNotIn("secret-body", repr(parsed[0].to_dict()))

    def test_dedupe_and_third_party_reporting(self):
        events = [
            BrowserEvent("request", THIRD_PARTY, in_scope=False),
            BrowserEvent("request", THIRD_PARTY, in_scope=False),
        ]
        self.assertEqual(len(dedupe_events(events)), 1)
        self.assertEqual(third_party_urls(events, self.ctx), ["thirdparty.test"])

    def test_payload_injection_and_marker(self):
        injected = runner.inject_payload(TARGET + "/?q=old&z=1", "<svg onload=x=1>")
        self.assertIn("q=%3Csvg", injected)
        self.assertIn("z=1", injected)
        probe, name, value = runner._proof_url(TARGET + "/?q=old")
        self.assertTrue(name.startswith("__vapt_xss_"))
        self.assertIn("onload", probe)
        self.assertNotEqual(name, value)

    def test_auth_headers_require_explicit_opt_in(self):
        ctx = make_ctx(role="viewer", authenticated=False)
        headers = runner.auth_headers(ctx, ctx.engagement.browser_role)
        self.assertNotIn("X-Session", headers)
        self.assertNotIn("Authorization", headers)

    def test_auth_headers_include_role_session(self):
        ctx = make_ctx(role="viewer", authenticated=True)
        headers = runner.auth_headers(ctx, ctx.engagement.browser_role)
        self.assertEqual(headers["X-Session"], "sensitive-token-value")
        self.assertEqual(
            sum(1 for value in headers.values() if value == "sensitive-token-value"), 1
        )
        self.assertNotIn("Cookie", headers)

    def test_auth_headers_support_all_role_formats(self):
        from scanner.engagement import Engagement

        formats = (
            ({"token": "raw-token"}, "Authorization", "Bearer raw-token"),
            ({"token": "Bearer already"}, "Authorization", "Bearer already"),
            ({"session_header": "X-API-Key", "token": "key123"}, "X-API-Key", "key123"),
            ({"session_header": "Cookie: sid=embedded"}, "Cookie", "sid=embedded"),
            ({"headers": {"X-Custom": "custom-value"}}, "X-Custom", "custom-value"),
            ({"cookie": "sid=cookie-value"}, "Cookie", "sid=cookie-value"),
        )
        for role, header, expected in formats:
            with self.subTest(role=role):
                ctx = make_ctx(authenticated=True)
                ctx.engagement = Engagement(raw={"roles": {"viewer": role}}, roles={"viewer": role})
                headers = runner.auth_headers(ctx, dict(role))
                self.assertEqual(headers[header], expected)


class EvidenceTests(unittest.TestCase):
    def test_redaction_of_browser_events(self):
        secret = "Bearer abcdefghijklmnopqrstuvwxyz"
        events = [{"kind": "console", "detail": f"Authorization: {secret}"}]
        redacted = redact_events(events)
        self.assertNotIn(secret, json.dumps(redacted))
        self.assertIn("[REDACTED]", json.dumps(redacted))

    def test_artifact_is_real_and_hashed(self):
        ctx = make_ctx()
        relative = write_browser_artifact(ctx, "test", {"events": [{"url": TARGET}]})
        path = ctx.evidence.base / relative
        self.assertTrue(path.is_file())
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(payload["events"][0]["url"], TARGET)

    def test_version_provenance_fields(self):
        ctx = make_ctx()
        versions = version_provenance("Chromium-Test", ctx.config)
        self.assertIn("playwright", versions)
        self.assertEqual(versions["browser"], "Chromium-Test")


# ---------------------------------------------------------------------------
# Runner tests (mocked Playwright)
# ---------------------------------------------------------------------------

class RunnerTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_playwright_is_reported_not_passed(self):
        with patch.object(runner, "_async_playwright", return_value=None):
            session = await runner.run_browser_session(make_ctx(), [TARGET])
        self.assertFalse(session["available"])
        self.assertIn("pip install playwright", session["reason"])

    async def test_scope_route_guard_blocks_third_party(self):
        ctx = make_ctx()
        launcher = fake_launcher(False)
        with patch.object(runner, "_async_playwright", return_value=launcher):
            session = await runner.run_browser_session(ctx, [TARGET, THIRD_PARTY])
        self.assertTrue(session["available"])
        self.assertIn(TARGET, session["visited"])
        self.assertNotIn(THIRD_PARTY, session["visited"])
        self.assertIn("thirdparty.test", session["third_party"])
        page = launcher().instance.chromium.browser.context.page
        route = FakeRoute(FakeRequest(THIRD_PARTY))
        await page.context.route_handler(route)
        self.assertEqual(route.action, "abort")
        allowed_route = FakeRoute(FakeRequest(TARGET + "/safe"))
        await page.context.route_handler(allowed_route)
        self.assertEqual(allowed_route.action, "continue")

    async def test_authenticated_headers_reach_browser_context(self):
        ctx = make_ctx(role="viewer", authenticated=True)
        launcher = fake_launcher(False)
        with patch.object(runner, "_async_playwright", return_value=launcher):
            await runner.run_browser_session(
                ctx, [TARGET], role=ctx.engagement.browser_role
            )
        kwargs = launcher().instance.chromium.browser.context.kwargs
        self.assertEqual(
            kwargs["extra_http_headers"].get("X-Session"), "sensitive-token-value"
        )

    async def test_browser_xss_needs_actual_execution_and_dom_proof(self):
        ctx = make_ctx()
        with patch.object(
            runner, "_async_playwright",
            return_value=fake_launcher(True, dom_origin=True),
        ):
            session = await runner.run_browser_session(ctx, [TARGET + "/?q=1"], xss=True)
        proof = session["proof"]
        self.assertTrue(proof["confirmed"])
        self.assertTrue(proof["executed"])
        self.assertIn("onload", proof["payload"])
        self.assertEqual(proof["origin"], "dom")
        self.assertTrue(proof["source_to_sink"])
        self.assertIn("innerHTML", proof["sink_hits"])
        self.assertEqual(session["versions"]["browser"], "Chromium-Test-120")

        with patch.object(
            runner, "_async_playwright",
            return_value=fake_launcher(True, dom_origin=False),
        ):
            session = await runner.run_browser_session(ctx, [TARGET + "/?q=1"], xss=True)
        self.assertTrue(session["proof"]["confirmed"])
        self.assertFalse(session["proof"]["source_to_sink"])
        self.assertEqual(session["proof"]["origin"], "browser-reflected-or-unknown")

        with patch.object(runner, "_async_playwright", return_value=fake_launcher(False)):
            session = await runner.run_browser_session(ctx, [TARGET + "/?q=1"], xss=True)
        self.assertFalse(session["proof"]["confirmed"])

    async def test_dom_origin_uses_raw_response_and_client_side_sources(self):
        ctx = make_ctx()
        with patch.object(runner.secrets, "token_hex", return_value="abcdef"), \
             patch.object(
                 runner, "_async_playwright",
                 return_value=fake_launcher(True, dom_origin=True),
             ):
            session = await runner.run_browser_session(ctx, [TARGET + "/?q=1"], xss=True)
        proof = session["proof"]
        self.assertTrue(proof["source_to_sink"])
        self.assertFalse(proof["server_reflected"])
        self.assertIn("innerHTML", proof["sink_hits"])

        # The same client-side sink is NOT DOM-origin when the marker was
        # already present in the server's raw HTML response.
        reflected_body = "__vapt_xss_abcdef"
        with patch.object(runner.secrets, "token_hex", return_value="abcdef"), \
             patch.object(
                 runner, "_async_playwright",
                 return_value=fake_launcher(
                     True, dom_origin=True, probe_body=reflected_body,
                 ),
             ):
            session = await runner.run_browser_session(ctx, [TARGET + "/?q=1"], xss=True)
        proof = session["proof"]
        self.assertTrue(proof["server_reflected"])
        self.assertFalse(proof["source_to_sink"])
        self.assertEqual(proof["origin"], "browser-reflected-or-unknown")


# ---------------------------------------------------------------------------
# Check + validation integration tests
# ---------------------------------------------------------------------------

class FakeTools:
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
        output = self.outputs[name]
        result = ToolResult(name, True, stdout=output, returncode=0, version=self.version(name))
        if context is not None and context.evidence is not None:
            ref = context.evidence.write_tool_run(
                name, command=[name, *args], started_at="2026-01-01T00:00:00+00:00",
                finished_at="2026-01-01T00:00:01+00:00", duration_ms=1000,
                returncode=0, timed_out=False, version=result.version,
                stdout=output, stderr="",
            )
            if ref:
                result.artifact = ref
                context.tool_artifacts.append(ref["relative_path"])
                context.record_tool_run({"tool": name, "artifact": ref["relative_path"]})
        return result


def sample_session(*, proof=False, dom_origin=True):
    return {
        "available": True,
        "reason": "",
        "visited": [TARGET + "/app", TARGET + "/api"],
        "events": [
            BrowserEvent("request", TARGET + "/api/users?id=3", method="GET",
                         resource_type="xhr").to_dict(),
            BrowserEvent("request", TARGET + "/graphql", method="POST",
                         resource_type="fetch", detail='{"operationName":"Viewer"}').to_dict(),
            BrowserEvent("websocket", "wss://127.0.0.1:8765/ws", method="WS").to_dict(),
            BrowserEvent("request", THIRD_PARTY, method="GET",
                         resource_type="script", in_scope=False).to_dict(),
        ],
        "proof": {
            "confirmed": proof, "executed": proof,
            "url": TARGET + "/?q=%3Csvg%20onload%3Dx%3D1%3E",
            "marker_name": "__vapt_xss_abc123", "marker_value": "vapt-abc123",
            "payload": '<svg onload="window.__vapt_xss_abc123=1">',
            "dom_excerpt": "<html>ok</html>", "console": [], "browser_version": "Chromium-Test",
            "origin": "dom" if (proof and dom_origin) else (
                "browser-reflected-or-unknown" if proof else "unconfirmed"
            ),
            "source": "location.search" if (proof and dom_origin) else "",
            "sink": "innerHTML" if (proof and dom_origin) else "",
            "sink_hits": ["innerHTML"] if (proof and dom_origin) else [],
            "source_to_sink": bool(proof and dom_origin),
            "server_reflected": False,
            "scripts_examined": 1 if (proof and dom_origin) else 0,
        } if proof else None,
        "versions": {"playwright": "1.40-test", "browser": "Chromium-Test",
                     "browser_executable": "/usr/bin/chromium", "katana": "1.0-test"},
        "third_party": ["thirdparty.test"],
        "errors": [],
    }


async def fake_session(ctx, seeds=None, *, xss=False, role=None, crawl=True):
    return sample_session(proof=xss)


class CheckIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        load_modules()

    async def test_gate_matrix(self):
        for check_id in ("browser_crawl", "browser_endpoint_discovery"):
            ctx = make_ctx(authorized=False)
            self.assertFalse(CHECKS[check_id].applicability(ctx)[0])
            ctx = make_ctx(authorized=True, browser=False)
            self.assertFalse(CHECKS[check_id].applicability(ctx)[0])
            ctx = make_ctx(authorized=True, browser=True, katana=False)
            self.assertTrue(CHECKS[check_id].applicability(ctx)[0])

        ctx = make_ctx(authorized=True, browser=True, katana=False)
        self.assertFalse(CHECKS["katana_crawl"].applicability(ctx)[0])
        ctx = make_ctx(authorized=True, browser=False, katana=True)
        self.assertTrue(CHECKS["katana_crawl"].applicability(ctx)[0])
        self.assertFalse(CHECKS["browser_crawl"].applicability(ctx)[0])

        ctx = make_ctx(authorized=True, js=False)
        self.assertFalse(CHECKS["browser_dom_xss"].applicability(ctx)[0])
        ctx = make_ctx(authorized=True, js=True, browser=False, katana=False)
        self.assertTrue(CHECKS["browser_dom_xss"].applicability(ctx)[0])
        self.assertFalse(CHECKS["browser_crawl"].applicability(ctx)[0])

    async def test_crawl_and_endpoint_checks(self):
        ctx = make_ctx()
        with patch("scanner.checks.browser.playwright_available", return_value=True), \
             patch("scanner.checks.browser.run_browser_session", side_effect=fake_session):
            for check_id in ("browser_crawl", "browser_endpoint_discovery"):
                status = await run_check(ctx, CHECKS[check_id])
                self.assertNotEqual(status, SKIPPED)
        self.assertIn("browser_endpoints", ctx.recon)
        self.assertIn("browser_versions", ctx.recon)
        kinds = {item["kind"] for item in ctx.recon["browser_endpoints"]}
        self.assertEqual(kinds, {"xhr", "graphql", "websocket"})
        self.assertNotIn(THIRD_PARTY, [item["url"] for item in ctx.recon["browser_endpoints"]])
        self.assertIn("thirdparty.test", ctx.recon["browser_third_party"])
        self.assertTrue(ctx.findings)
        for finding in ctx.findings:
            self.assertEqual(finding["category"], "browser")
            self.assertTrue(finding["evidence_refs"])

    async def test_katana_check_is_complementary_and_scoped(self):
        ctx = make_ctx()
        ctx.tools = FakeTools(outputs={"katana": "\n".join([
            json.dumps({"url": TARGET + "/from-katana", "method": "GET", "tag": "link"}),
            json.dumps({"url": THIRD_PARTY, "method": "GET", "tag": "link"}),
        ])})
        status = await run_check(ctx, CHECKS["katana_crawl"])
        self.assertNotEqual(status, SKIPPED)
        self.assertIn("katana", ctx.recon)
        urls = [item["url"] for item in ctx.recon["katana"]["endpoints"]]
        self.assertIn(TARGET + "/from-katana", urls)
        self.assertNotIn(THIRD_PARTY, urls)
        self.assertTrue(ctx.tool_runs)
        self.assertTrue(ctx.findings[0]["evidence_refs"])
        self.assertIn("-jsonl", ctx.tools.calls[0][1])
        self.assertIn("thirdparty.test", ctx.recon["browser_third_party"])
        self.assertEqual(ctx.recon["katana"]["versions"]["katana"], "1.0")

    async def test_katana_falls_back_to_legacy_json_flag(self):
        from scanner.browser.katana import run_katana

        class LegacyTools(FakeTools):
            def run(self, name, args, timeout=None, context=None, input_text=None):
                self.calls.append((name, list(args)))
                if "-jsonl" in args:
                    return ToolResult(
                        name, False, stdout="", returncode=2,
                        error="flag provided but not defined: -jsonl",
                        version="katana 1.0-test",
                    )
                output = json.dumps({
                    "url": TARGET + "/legacy", "method": "GET", "tag": "a"
                })
                result = ToolResult(name, True, stdout=output, returncode=0,
                                    version="katana 1.0-test")
                if context is not None and context.evidence is not None:
                    ref = context.evidence.write_blob("tools", "legacy", output)
                    result.artifact = ref
                return result

        ctx = make_ctx()
        ctx.tools = LegacyTools()
        result = await run_katana(ctx, [TARGET])
        self.assertEqual(len(ctx.tools.calls), 2)
        self.assertIn("-u", ctx.tools.calls[0][1])
        self.assertIn("-jsonl", ctx.tools.calls[0][1])
        self.assertIn("-json", ctx.tools.calls[1][1])
        self.assertEqual([item["url"] for item in result["endpoints"]],
                         [TARGET + "/legacy"])

    async def test_katana_scope_flags_block_excluded_hosts_during_crawl(self):
        from scanner.browser.katana import katana_scope_args, run_katana

        ctx = make_ctx(
            target="http://example.com",
            in_scope=["example.com", "*.example.com"],
            out_of_scope=["dev.example.com", "thirdparty.test"],
        )
        ctx.tools = FakeTools(outputs={"katana": json.dumps({
            "url": "http://example.com/ok", "method": "GET", "tag": "a",
        })})
        await run_katana(ctx, ["http://example.com"])
        args = ctx.tools.calls[0][1]
        self.assertIn("-fs", args)
        self.assertIn("-cs", args)
        self.assertIn("-cos", args)
        self.assertIn(r"dev\.example\.com", " ".join(args))

        candidates = [
            "http://example.com/ok",
            "http://api.example.com/public",
            "http://dev.example.com/secret",
            "https://dev.example.com/admin",
            "http://thirdparty.test/page",
            "http://example.com/redirect?to=http://dev.example.com/secret",
        ]
        requested = [url for url in candidates if katana_scope_allows(url, args)]
        self.assertEqual(requested, ["http://example.com/ok", "http://api.example.com/public"])

    async def test_excluded_hosts_receive_zero_testable_requests(self):
        from scanner.browser.katana import run_katana

        ctx = make_ctx(
            target="http://example.com",
            in_scope=["example.com", "*.example.com"],
            out_of_scope=["dev.example.com", "thirdparty.test"],
        )
        ctx.engagement.exclusions.append("bare-excluded.test")
        lines = [
            {"url": "http://example.com/ok", "method": "GET"},
            {"url": "http://api.example.com/public", "method": "GET"},
            {"url": "http://dev.example.com/secret", "method": "GET"},
            {"url": "http://thirdparty.test/page", "method": "GET"},
            {"url": "http://bare-excluded.test/admin", "method": "GET"},
            {"url": "http://example.com/r?to=http://dev.example.com/x", "method": "GET"},
        ]
        ctx.tools = FakeTools(outputs={
            "katana": "\n".join(json.dumps(row) for row in lines),
        })
        result = await run_katana(ctx, ["http://example.com"])
        urls = [item["url"] for item in result["endpoints"]]
        self.assertEqual(urls, [
            "http://example.com/ok", "http://api.example.com/public",
        ])
        for host in ("dev.example.com", "thirdparty.test", "bare-excluded.test"):
            self.assertFalse(any(host in url for url in urls))
            self.assertNotIn(host, " ".join(urls))

    async def test_dom_xss_confirmed_only_with_browser_proof(self):
        ctx = make_ctx(js=True)
        with patch("scanner.checks.browser.playwright_available", return_value=True), \
             patch("scanner.checks.browser.run_browser_session", side_effect=fake_session):
            await run_check(ctx, CHECKS["browser_dom_xss"])
        findings = [f for f in ctx.findings if f["type"] == "dom_xss"]
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["browser_execution_proof"])
        self.assertTrue(findings[0]["evidence_refs"])

        ctx2 = make_ctx(js=True)
        with patch("scanner.checks.browser.playwright_available", return_value=True), \
             patch("scanner.checks.browser.run_browser_session",
                   side_effect=lambda c, seeds=None, *, xss=False, role=None, crawl=True:
                   sample_session(proof=False)):
            await run_check(ctx2, CHECKS["browser_dom_xss"])
        self.assertFalse([f for f in ctx2.findings if f["type"] == "dom_xss"])
        self.assertIn(109, ctx2.notes)

    async def test_execution_without_dom_origin_is_browser_confirmed_xss(self):
        ctx = make_ctx(js=True)

        async def reflected_session(c, seeds=None, *, xss=False, role=None, crawl=True):
            return sample_session(proof=True, dom_origin=False)

        with patch("scanner.checks.browser.playwright_available", return_value=True), \
             patch("scanner.checks.browser.run_browser_session",
                   side_effect=reflected_session):
            await run_check(ctx, CHECKS["browser_dom_xss"])
        findings = [f for f in ctx.findings if f["type"] == "browser_confirmed_xss"]
        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0]["dom_origin_confirmed"])
        self.assertEqual(findings[0]["xss_origin"], "browser-reflected-or-unknown")

        enriched = enrich_findings(ctx.findings, ctx, ctx.scan_id, ctx.config)
        xss = next(f for f in enriched if f["type"] == "browser_confirmed_xss")
        self.assertEqual(xss["validation_status"], CONFIRMED)

    async def test_missing_tools_are_skipped_not_passed(self):
        ctx = make_ctx()
        with patch("scanner.checks.browser.playwright_available", return_value=False):
            status = await run_check(ctx, CHECKS["browser_crawl"])
        self.assertEqual(status, SKIPPED)
        self.assertEqual(
            ctx.coverage.statuses[106], "SKIPPED"
        )
        self.assertFalse(ctx.findings)
        self.assertTrue(ctx.skipped)
        self.assertIn("pip install playwright", ctx.skipped[0]["reason"])

    async def test_redaction_on_disk_and_enrichment(self):
        ctx = make_ctx(js=True)
        secret = "Bearer abcdefghijklmnopqrstuvwxyz"
        session = sample_session(proof=True)
        session["events"].append(
            BrowserEvent("console", "", detail=f"Authorization: {secret}").to_dict()
        )

        async def with_secret(c, seeds=None, *, xss=False, role=None, crawl=True):
            return session

        with patch("scanner.checks.browser.playwright_available", return_value=True), \
             patch("scanner.checks.browser.run_browser_session", side_effect=with_secret):
            await run_check(ctx, CHECKS["browser_dom_xss"])
        enriched = enrich_findings(ctx.findings, ctx, ctx.scan_id, ctx.config)
        xss = next(f for f in enriched if f["type"] == "dom_xss")
        self.assertEqual(xss["validation_status"], CONFIRMED)
        self.assertEqual(xss["category"], "xss")
        refs = [ref["relative_path"] for ref in xss["evidence_refs"]]
        self.assertTrue(refs)
        for relative in refs:
            path = ctx.evidence.base / relative
            self.assertTrue(path.is_file())
            self.assertNotIn(secret, path.read_text(encoding="utf-8"))


class ValidationTests(unittest.TestCase):
    def test_dom_xss_requires_source_to_sink_proof(self):
        strong = {
            "type": "dom_xss", "category": "xss", "severity": "high",
            "browser_execution_proof": True, "execution_marker": "__vapt_xss_1",
            "dom_origin_confirmed": True,
            "technical_proof": "location.search reached innerHTML", "url": TARGET,
        }
        result = validate(strong, "xss", None, None, {}, True)
        self.assertEqual(result["validation_status"], CONFIRMED)

        no_dom_origin = dict(strong)
        no_dom_origin.pop("dom_origin_confirmed")
        result = validate(no_dom_origin, "xss", None, None, {}, True)
        self.assertEqual(result["validation_status"], NEEDS_MANUAL_VERIFICATION)

        weak = dict(strong)
        weak.pop("browser_execution_proof")
        weak.pop("execution_marker")
        result = validate(weak, "xss", None, None, {}, True)
        self.assertEqual(result["validation_status"], NEEDS_MANUAL_VERIFICATION)

    def test_browser_execution_confirms_xss_without_dom_origin(self):
        finding = {
            "type": "browser_confirmed_xss", "category": "xss", "severity": "high",
            "browser_execution_proof": True, "execution_marker": "__vapt_xss_2",
            "dom_origin_confirmed": False, "technical_proof": "marker executed",
            "url": TARGET,
        }
        result = validate(finding, "xss", None, None, {}, True)
        self.assertEqual(result["validation_status"], CONFIRMED)

    def test_browser_category_never_auto_confirms(self):
        finding = {"type": "browser_recon", "category": "browser", "severity": "info"}
        result = validate(finding, "browser", None, None, {}, True)
        self.assertNotEqual(result["validation_status"], CONFIRMED)


class CliAndModelTests(unittest.TestCase):
    def test_cli_browser_flags(self):
        from scan import build_parser
        args = build_parser().parse_args([
            "-t", TARGET, "-p", "browser", "--browser", "--browser-timeout", "20",
            "--browser-max-urls", "12", "--browser-max-depth", "3",
            "--browser-js", "--browser-auth", "--browser-executable", "/usr/bin/chromium",
            "--katana", "--katana-headless", "--katana-timeout", "60",
        ])
        self.assertEqual(args.profile, "browser")
        self.assertTrue(args.browser)
        self.assertEqual(args.browser_timeout, 20)
        self.assertEqual(args.browser_max_urls, 12)
        self.assertTrue(args.browser_js)
        self.assertTrue(args.browser_auth)
        self.assertTrue(args.katana)
        self.assertTrue(args.katana_headless)
        self.assertEqual(args.katana_timeout, 60)

    def test_activation_flags_are_independent(self):
        from scan import build_browser_config, build_parser

        cases = (
            (["--browser"], (True, False, False, False)),
            (["--katana"], (False, True, False, False)),
            (["--browser-js"], (False, False, True, False)),
            (["--browser-auth"], (False, False, False, True)),
            (["--browser-executable", "/usr/bin/chromium"], (False, False, False, False)),
            (["--katana-headless", "--katana-timeout", "42"], (False, False, False, False)),
        )
        for flags, expected in cases:
            with self.subTest(flags=flags):
                args = build_parser().parse_args(["-t", TARGET, "-p", "browser", *flags])
                config = build_browser_config(args)
                self.assertEqual(
                    (config.enabled, config.katana, config.js_execution, config.authenticated),
                    expected,
                )

    def test_dry_run_reports_effective_activation(self):
        import io
        import scan
        from rich.console import Console

        output = io.StringIO()
        argv = ["scan.py", "-t", TARGET, "-p", "browser", "--dry-run",
                "--browser-auth", "--browser-executable", "/usr/bin/chromium"]
        with patch.object(sys, "argv", argv), \
             patch.object(scan, "console", Console(file=output, width=200)):
            scan.main()
        text = output.getvalue()
        self.assertIn("Playwright crawl: False", text)
        self.assertIn("DOM XSS JS execution: False", text)
        self.assertIn("Browser authenticated: True", text)
        self.assertIn("Katana crawl: False", text)

    def test_checklist_ids_are_additive(self):
        from scanner.checklist import ITEMS
        self.assertEqual(sorted(ITEMS)[:105], list(range(1, 106)))
        for item_id in range(106, 110):
            self.assertIn(item_id, ITEMS)

    def test_browser_check_timeout_covers_katana_timeout(self):
        from scan import check_timeout_for
        from scanner.checks import CHECKS, load_modules
        load_modules()
        config = ScanConfig(TARGET, ScanProfile.get("browser"))
        config.browser.katana = True
        config.browser.katana_timeout = 180
        self.assertEqual(check_timeout_for(CHECKS["katana_crawl"], config), 190)
        web = next(check for check in CHECKS.values() if check.module != "browser")
        self.assertEqual(check_timeout_for(web, config), config.check_timeout)

    def test_models_round_trip(self):
        event = BrowserEvent("request", TARGET, method="GET")
        self.assertEqual(BrowserEvent(**event.to_dict()).url, TARGET)
        proof = DomProof(confirmed=True, url=TARGET)
        self.assertTrue(DomProof(**proof.to_dict()).confirmed)


if __name__ == "__main__":
    unittest.main()
