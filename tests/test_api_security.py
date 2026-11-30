"""v1.4.0 advanced API security tests — fully offline with mocks/fixtures."""

import asyncio
import json
import sys
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.api.discovery import parse_graphql_introspection, parse_openapi  # noqa: E402
from scanner.checklist import Coverage, load_checklist  # noqa: E402
from scanner.checks import CHECKS, all_checks, load_modules, select_checks  # noqa: E402
from scanner.checks import api as api_checks  # noqa: E402
from scanner.config import ApiSecurityConfig, ScopeRules, ScanConfig, ScanProfile  # noqa: E402
from scanner.context import ScanContext  # noqa: E402
from scanner.engagement import Engagement  # noqa: E402
from scanner.evidence.store import EvidenceStore  # noqa: E402
from scanner.report.csv_report import write_csv_report  # noqa: E402
from scanner.report.html_report import write_html_report  # noqa: E402
from scanner.tools.registry import ToolResult  # noqa: E402
from scanner.validation import enrich_findings  # noqa: E402
from scan import build_api_config, build_parser, check_timeout_for  # noqa: E402

TARGET = "http://127.0.0.1:8765"
OWNER_MARKER = "OWNER-TEST-RESOURCE-42"


class NoWaitLimiter:
    async def acquire_async(self):
        return None


class FakeResponse:
    def __init__(self, status_code=200, text="", payload=None):
        self.status_code = int(status_code)
        self._text = str(text or "")
        self._payload = payload

    @property
    def text(self):
        return self._text

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON body")
        return self._payload


class FakeClient:
    def __init__(self, ctx, handler):
        self.ctx = ctx
        self.handler = handler

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def request(self, method, url, *, headers=None, json=None, params=None, timeout=None):
        self.ctx.requests.append({
            "method": method, "url": url, "headers": dict(headers or {}),
            "json": json, "params": dict(params or {}), "timeout": timeout,
        })
        return self.handler(method, url, dict(headers or {}), json, dict(params or {}))


class FakeTools:
    def __init__(self, ctx, *, names=("schemathesis", "zap"), stdout="api_key=SUPERSECRETVALUE123\n"):
        self.ctx = ctx
        self.names = set(names)
        self.stdout = stdout
        self.calls = []
        ref = ctx.evidence.write_tool_run(
            "schemathesis", command=["run"], started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:01+00:00", duration_ms=1000,
            returncode=0, timed_out=False, version="test", stdout=stdout, stderr="",
        )
        self.artifact = ref

    def available(self, name):
        return name in self.names

    def missing_hint(self, name):
        return f"install {name}"

    def run(self, name, args, *, timeout=None):
        self.calls.append({"name": name, "args": list(args), "timeout": timeout})
        return ToolResult(
            tool=name, ok=True, stdout=self.stdout, returncode=0,
            command=list(args), artifact=dict(self.artifact or {}),
        )


def install_handler(ctx, handler):
    ctx.requests = []
    ctx.http_client = lambda **kwargs: FakeClient(ctx, handler)


def role_name(headers):
    auth = str(headers.get("Authorization", "") or "")
    if "owner-token" in auth:
        return "owner"
    if "viewer-token" in auth:
        return "viewer"
    return "anonymous"


def make_ctx(root, *, marker=OWNER_MARKER, resource="/api/items/1", graphql="/graphql",
             with_workflow=True, with_admin=True, authorized=True):
    window = f"{date.today() - timedelta(days=1)}..{date.today() + timedelta(days=1)}"
    api = ApiSecurityConfig(
        enabled=True,
        spec_paths=[],
        api_prefixes=["/api/"],
        graphql_endpoints=[graphql] if graphql else [],
        disposable_resource=resource,
        resource_marker=marker,
        restricted_property="role",
        max_operations=25,
        timeout=10,
        tool_timeout=30,
        rate_limit_samples=3,
    )
    config = ScanConfig(
        target=TARGET, profile=ScanProfile.get("api_advanced"),
        check_timeout=30, intrusive=False, api=api,
    )
    config.scope = ScopeRules(
        target=TARGET, in_scope=[TARGET + "/*"], out_of_scope=[],
        source="test-scope",
    )
    raw = {
        "api_scan_authorization": authorized,
        "scope": {"in_scope": [TARGET + "/*"]},
        "testing_window": window,
    }
    engagement = Engagement(
        raw=raw, testing_window=window,
        roles={
            "owner": {"token": "owner-token"},
            "viewer": {"token": "viewer-token"},
        },
        workflows={"checkout": [
            {"url": resource, "method": "GET"},
        ]} if with_workflow else {},
        admin_paths=[TARGET + "/admin/reports"] if with_admin else [],
    )
    evidence = EvidenceStore(Path(root) / "evidence", "api-unit")
    ctx = ScanContext(
        config=config, rate_limiter=NoWaitLimiter(), engagement=engagement,
        evidence=evidence, scan_id="api-unit",
    )
    ctx.endpoints = [
        {"url": TARGET + "/api/items", "method": "GET", "parameters": ["id"], "source": "crawl"},
    ]
    return ctx


def enrich(ctx, findings):
    return enrich_findings(list(findings), ctx, "api-unit", ctx.config)


def run(coro):
    return asyncio.run(coro)


class RegistryAndGateTests(unittest.TestCase):
    def test_v140_registry_is_additive(self):
        items = load_checklist()
        self.assertEqual(sorted(items), list(range(1, 144)))
        for item_id in range(110, 124):
            self.assertIn(item_id, items)
            self.assertEqual(items[item_id].module, "api")
        load_modules()
        for item_id in range(110, 124):
            self.assertTrue(any(check.checklist_id == item_id for check in CHECKS.values()))
        self.assertGreaterEqual(len(all_checks()), 103 + 14)

    def test_legacy_api_profile_and_cli_are_preserved(self):
        legacy = ScanProfile.get("api")
        advanced = ScanProfile.get("api_advanced")
        self.assertTrue(legacy.run_nuclei)
        self.assertEqual(legacy.checklist_modules, [])
        self.assertFalse(advanced.run_nuclei)
        self.assertEqual(advanced.checklist_modules, ["api"])
        parser = build_parser()
        args = parser.parse_args([
            "-t", TARGET, "-p", "api_advanced", "--api", "--api-spec", "openapi.json",
            "--graphql-endpoint", "/graphql", "--schemathesis", "--zap",
            "--api-disposable-resource", "/api/items/1",
        ])
        self.assertEqual(args.profile, "api_advanced")
        self.assertTrue(args.api)
        cfg = build_api_config(args)
        self.assertTrue(cfg.enabled)
        self.assertEqual(cfg.spec_paths, ["openapi.json"])
        self.assertTrue(cfg.schemathesis and cfg.zap)

    def test_api_timeout_extends_outer_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            check = CHECKS["api_schemathesis"]
            self.assertGreaterEqual(check_timeout_for(check, ctx.config), 40)
            normal = CHECKS["api_bola"]
            self.assertGreaterEqual(check_timeout_for(normal, ctx.config), 20)

    def test_multi_user_gate_requires_authorization_window_scope_and_two_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, authorized=False)
            ok, reason = CHECKS["api_bola"].applicability(ctx)
            self.assertFalse(ok)
            self.assertIn("api_scan_authorization", reason)
            ctx = make_ctx(tmp)
            ok, reason = CHECKS["api_bola"].applicability(ctx)
            self.assertTrue(ok, reason)
            ctx.engagement.roles.pop("viewer")
            ok, reason = CHECKS["api_bola"].applicability(ctx)
            self.assertFalse(ok)
            self.assertIn("two configured test accounts", reason)

    def test_intrusive_api_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            ok, reason = CHECKS["api_mass_assignment"].applicability(ctx)
            self.assertFalse(ok)
            self.assertIn("--intrusive", reason)
            ctx.config.intrusive = True
            ok, reason = CHECKS["api_mass_assignment"].applicability(ctx)
            self.assertTrue(ok, reason)

    def test_api_profile_selects_only_api_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            checks = select_checks(ctx, modules=["api"])
            self.assertEqual(len(checks), 14)
            self.assertTrue(all(check.module == "api" for check in checks))


class OpenApiTests(unittest.TestCase):
    def test_openapi_parsing_and_redacted_artifact(self):
        document = {
            "openapi": "3.0.3",
            "info": {"title": "Orders API", "version": "1.0"},
            "servers": [{"url": TARGET}],
            "components": {"securitySchemes": {"bearerAuth": {"type": "http"}}},
            "paths": {
                "/api/items/{id}": {
                    "get": {
                        "operationId": "getItem",
                        "parameters": [{"name": "id", "in": "path"}],
                        "description": "Bearer SUPERSECRETVALUE123",
                    }
                }
            },
        }
        operations, metadata = parse_openapi(document, TARGET, max_operations=25)
        self.assertEqual(len(operations), 1)
        self.assertEqual(operations[0]["method"], "GET")
        self.assertEqual(operations[0]["body_properties"], [])
        self.assertEqual(metadata["security_schemes"], ["bearerAuth"])
        with tempfile.TemporaryDirectory() as tmp:
            spec = Path(tmp) / "openapi.json"
            spec.write_text(json.dumps(document), encoding="utf-8")
            ctx = make_ctx(tmp)
            ctx.config.api.spec_paths = [str(spec)]
            findings = run(api_checks.api_spec_review(ctx))
            self.assertTrue(findings)
            self.assertTrue(any(f["severity"] == "info" for f in findings))
            artifact_paths = [
                Path(ref["path"])
                for finding in findings
                for ref in finding.get("evidence_refs", [])
                if "spec_openapi" in ref.get("relative_path", "")
            ]
            self.assertTrue(artifact_paths)
            raw = artifact_paths[0].read_text(encoding="utf-8")
            self.assertNotIn("SUPERSECRETVALUE123", raw)

    def test_out_of_scope_spec_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            with self.assertRaises(ValueError):
                run(api_checks.load_spec_document(ctx, "http://evil.example/openapi.json"))
            self.assertEqual(ctx.requests if hasattr(ctx, "requests") else [], [])


class AuthorizationTests(unittest.TestCase):
    def _bola_handler(self, *, leak=True):
        def handler(method, url, headers, json_body, params):
            name = role_name(headers)
            body = OWNER_MARKER if (leak and name in ("owner", "viewer")) else f"private-{name}"
            return FakeResponse(200 if name in ("owner", "viewer") else 401, body)
        return handler

    def test_bola_confirmed_requires_second_user_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, self._bola_handler(leak=True))
            findings = enrich(ctx, run(api_checks.api_bola(ctx)))
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual(finding["type"], "bola")
            self.assertEqual(finding["validation_status"], "CONFIRMED")
            self.assertTrue(finding["object_marker_confirmed"])
            self.assertGreaterEqual(len(finding["evidence_refs"]), 2)
            self.assertIn("API1:2023", " ".join(finding["owasp_api"]))

    def test_bola_status_change_alone_is_not_confirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, self._bola_handler(leak=False))
            findings = enrich(ctx, run(api_checks.api_bola(ctx)))
            self.assertEqual(findings[0]["validation_status"], "NEEDS_MANUAL_VERIFICATION")
            self.assertFalse(findings[0]["object_marker_confirmed"])

    def test_bfla_content_change_confirms_but_status_alone_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, self._bola_handler(leak=True))
            findings = enrich(ctx, run(api_checks.api_bfla(ctx)))
            self.assertEqual(findings[0]["validation_status"], "CONFIRMED")
            ctx2 = make_ctx(tmp)
            install_handler(ctx2, self._bola_handler(leak=False))
            findings2 = enrich(ctx2, run(api_checks.api_bfla(ctx2)))
            self.assertEqual(findings2[0]["validation_status"], "NEEDS_MANUAL_VERIFICATION")

    def test_mass_assignment_requires_verified_persisted_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            ctx.config.intrusive = True
            seen = {"state": False}

            def handler(method, url, headers, json_body, params):
                if method == "PATCH" and json_body and json_body.get("role") == OWNER_MARKER:
                    seen["state"] = True
                    return FakeResponse(204, "")
                if seen["state"]:
                    return FakeResponse(200, OWNER_MARKER)
                return FakeResponse(200, "owner")

            install_handler(ctx, handler)
            findings = enrich(ctx, run(api_checks.api_mass_assignment(ctx)))
            self.assertEqual(findings[0]["validation_status"], "CONFIRMED")
            self.assertTrue(findings[0]["state_verified"])
            self.assertEqual(findings[0]["category"], "api_property_authorization")

    def test_api_auth_coverage_does_not_confirm_from_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)

            def handler(method, url, headers, json_body, params):
                return FakeResponse(200, "protected-resource" if role_name(headers) == "owner" else "blocked")

            install_handler(ctx, handler)
            findings = enrich(ctx, run(api_checks.api_auth_coverage(ctx)))
            self.assertTrue(findings)
            self.assertTrue(all(f["validation_status"] == "NEEDS_MANUAL_VERIFICATION" for f in findings))
            self.assertTrue(all(not f["content_verified"] for f in findings))


class InjectionRateAndGraphQlTests(unittest.TestCase):
    def test_safe_injection_confirmed_only_in_active_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)

            def handler(method, url, headers, json_body, params):
                marker = ""
                if params:
                    marker = next(iter(params.values()))
                elif json_body:
                    marker = next(iter(json_body.values()))
                return FakeResponse(200, f"<div>{marker}</div><script>window.ok=1</script>")

            install_handler(ctx, handler)
            findings = enrich(ctx, run(api_checks.api_injection(ctx)))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["validation_status"], "CONFIRMED")
            self.assertTrue(findings[0]["active_context_confirmed"])
            for request in ctx.requests:
                self.assertNotIn(";", str(request["json"]))
                self.assertNotIn("$((", str(request["json"]))

    def test_rate_limit_observation_is_never_confirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, lambda *args: FakeResponse(200, "ok"))
            findings = enrich(ctx, run(api_checks.api_rate_limit(ctx)))
            self.assertEqual(findings[0]["validation_status"], "INCONCLUSIVE")
            self.assertEqual(len(ctx.requests), 3)

    def test_graphql_introspection_requires_schema_content(self):
        schema = {
            "data": {"__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {"name": "Query", "fields": [{"name": "items", "args": []}]},
                    {"name": "Item", "fields": [{"name": "id", "args": []}]},
                ],
            }}
        }
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, lambda *args: FakeResponse(200, json.dumps(schema), schema))
            findings = enrich(ctx, run(api_checks.api_graphql_introspection(ctx)))
            self.assertEqual(findings[0]["validation_status"], "CONFIRMED")
            self.assertTrue(findings[0]["schema_content_confirmed"])
            ctx2 = make_ctx(tmp)
            install_handler(ctx2, lambda *args: FakeResponse(200, "{}", {}))
            findings2 = enrich(ctx2, run(api_checks.api_graphql_introspection(ctx2)))
            self.assertEqual(findings2[0]["validation_status"], "NEEDS_MANUAL_VERIFICATION")

    def test_graphql_complexity_probes_are_bounded_and_never_confirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, lambda *args: FakeResponse(200, "{}", {"data": {"__typename": "Query"}}))
            findings = enrich(ctx, run(api_checks.api_graphql_complexity(ctx)))
            self.assertEqual(findings[0]["validation_status"], "INCONCLUSIVE")
            self.assertEqual(len(ctx.requests), 3)
            bodies = [str(request["json"]) for request in ctx.requests]
            self.assertTrue(all(len(body) < 300 for body in bodies))

    def test_out_of_scope_graphql_endpoint_is_not_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, graphql="http://evil.example/graphql")
            install_handler(ctx, lambda *args: FakeResponse(200, "{}", {}))
            findings = run(api_checks.api_graphql_introspection(ctx))
            self.assertEqual(findings, [])
            self.assertEqual(ctx.requests, [])


class OptionalToolAndReportTests(unittest.TestCase):
    def test_optional_tools_are_manual_only_and_redact_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, runner in (
                ("schemathesis", api_checks.api_schemathesis),
                ("zap", api_checks.api_zap),
            ):
                ctx = make_ctx(tmp)
                ctx.config.api.spec_paths = [str(Path(tmp) / "openapi.json")]
                ctx.tools = FakeTools(ctx, names=(name,))
                findings = enrich(ctx, run(runner(ctx)))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["validation_status"], "NEEDS_MANUAL_VERIFICATION")
                self.assertEqual(findings[0]["tool"], name)
                self.assertTrue(findings[0]["evidence_refs"])
                artifact = Path(findings[0]["evidence_refs"][0]["path"])
                self.assertNotIn("SUPERSECRETVALUE123", artifact.read_text(encoding="utf-8"))

    def test_missing_optional_tool_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            ctx.config.api.spec_paths = [str(Path(tmp) / "openapi.json")]
            ctx.tools = FakeTools(ctx, names=())
            ok, reason = CHECKS["api_schemathesis"].applicability(ctx)
            self.assertFalse(ok)
            self.assertIn("schemathesis", reason)

    def test_evidence_artifacts_redact_role_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)

            def handler(method, url, headers, json_body, params):
                return FakeResponse(200, "Bearer SUPERSECRETVALUE123 " + OWNER_MARKER)

            install_handler(ctx, handler)
            findings = run(api_checks.api_bola(ctx))
            for finding in findings:
                for ref in finding["evidence_refs"]:
                    raw = Path(ref["path"]).read_text(encoding="utf-8")
                    self.assertNotIn("SUPERSECRETVALUE123", raw)
                    self.assertNotIn("owner-token", raw)
                    self.assertNotIn("viewer-token", raw)

    def test_reports_expose_api_mapping_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp)
            install_handler(ctx, self._handler())
            finding = enrich(ctx, run(api_checks.api_rate_limit(ctx)))[0]
            results = {
                "target": TARGET, "profile": "api_advanced", "start_time": 1,
                "duration": 1, "findings": [finding], "coverage": Coverage().summary(),
            }
            csv_path = Path(tmp) / "findings.csv"
            html_path = Path(tmp) / "report.html"
            write_csv_report(results, csv_path)
            write_html_report(results, html_path)
            csv_text = csv_path.read_text(encoding="utf-8")
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("owasp_api", csv_text)
            self.assertIn("API4:2023", csv_text)
            self.assertIn("OWASP API Top 10 2023", html_text)
            self.assertIn("Checklist Coverage (143 items)", html_text)

    @staticmethod
    def _handler():
        return lambda *args: FakeResponse(200, "ok")


if __name__ == "__main__":
    unittest.main()
