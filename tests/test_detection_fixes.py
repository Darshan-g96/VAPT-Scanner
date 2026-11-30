"""Phase 3 tests: scope gates and evidence-backed detection comparisons."""

import tempfile
import unittest
from pathlib import Path

import httpx

from scanner.config import ScanConfig, ScanProfile, ScopeRules
from scanner.context import ScanContext
from scanner.engine.custom_checks.form_fuzz import check_forms
from scanner.engine.custom_checks.headers import check_exposed_files, check_headers
from scanner.engine.custom_checks.idor import check_idor
from scanner.engine.custom_checks.jwt import check_jwt
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.store import EvidenceStore

TARGET = "http://127.0.0.1:8765"


class DetectionFixTests(unittest.IsolatedAsyncioTestCase):
    def make_ctx(self, handler, allowed_urls=None):
        config = ScanConfig(TARGET, ScanProfile.get("quick"))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        evidence = EvidenceStore(Path(tmp.name), "detection-test")
        ctx = ScanContext(
            config=config, rate_limiter=RateLimiter(1000), evidence=evidence
        )
        if allowed_urls is not None:
            config.scope = ScopeRules(
                target=TARGET, in_scope=list(allowed_urls), out_of_scope=[],
                signature_present=True, source="test",
            )
        self.requests = []

        def counting(request):
            self.requests.append(str(request.url))
            return handler(request)

        ctx.http_client = lambda **kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(counting)
        )
        return ctx

    async def test_custom_checks_honor_scope_before_request(self):
        ctx = self.make_ctx(
            lambda request: httpx.Response(200, text="ok"),
            allowed_urls=["http://allowed.example"],
        )
        headers = await check_headers(TARGET, ctx.rate_limiter, ctx=ctx)
        jwt = await check_jwt(TARGET, ctx.rate_limiter, ctx=ctx)
        endpoint = {
            "url": TARGET + "/user?id=1", "method": "GET",
            "parameters": [{"name": "id", "value": "1"}], "source": "link",
        }
        idor = await check_idor([endpoint], ctx.rate_limiter, ctx=ctx)
        form = await check_forms([dict(endpoint, source="form")], ctx.rate_limiter, ctx=ctx)

        self.assertEqual(self.requests, [])
        for rows in (headers, jwt, idor, form):
            self.assertTrue(rows)
            self.assertTrue(all(row["type"] == "error" for row in rows))
            self.assertTrue(all("scope" in row["description"].lower() for row in rows))

    async def test_exposed_file_requires_content_signature(self):
        def handler(request):
            path = request.url.path
            if request.method == "HEAD":
                return httpx.Response(200)
            if path.endswith(".env"):
                return httpx.Response(200, text="APP_KEY=abcdefghijklmnop")
            return httpx.Response(200, text="<html>generic application page</html>")

        ctx = self.make_ctx(handler)
        async with ctx.http_client() as client:
            rows = await check_exposed_files(
                client, TARGET, ctx.rate_limiter, ctx=ctx
            )
        env = [row for row in rows if row["url"].endswith(".env")]
        others = [row for row in rows if not row["url"].endswith(".env")]
        self.assertEqual(len(env), 1)
        self.assertTrue(env[0]["content_verified"])
        self.assertIn("file-specific signature", env[0]["evidence"])
        self.assertTrue(others)
        self.assertTrue(all(row["partial"] for row in others))
        self.assertTrue(all(not row["content_verified"] for row in others))

    async def test_idor_uses_fingerprint_not_length_only(self):
        def handler(request):
            value = request.url.params.get("id", "")
            if value == "2":
                return httpx.Response(200, text="<html>User B private record</html>")
            return httpx.Response(
                200,
                text="<html>id=123456789 User A (same volatile page)</html>",
            )

        ctx = self.make_ctx(handler)
        endpoint = {
            "url": TARGET + "/user", "method": "GET",
            "parameters": [{"name": "id", "value": "1"}],
        }
        async with ctx.http_client() as client:
            rows = await check_idor([endpoint], ctx.rate_limiter, ctx=ctx)
        # Only the genuinely different body is reported; volatile digit length
        # changes in the other responses normalize to the same fingerprint.
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["test_value"], "2")
        self.assertIn("fingerprint", rows[0]["evidence"])
        self.assertTrue(rows[0]["baseline_comparison"]["compared"])
        self.assertIn("curl -i", rows[0]["curl_command"])


if __name__ == "__main__":
    unittest.main()
