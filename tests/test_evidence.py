"""Phase 1 tests: redaction, fingerprinting and evidence persistence."""

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from scanner.config import ScanConfig, ScanProfile
from scanner.context import ScanContext
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence import (
    EvidenceStore, FingerprintIndex, ResponseSnapshot, normalize_body,
    redact_headers, redact_mapping, redact_text, response_fingerprint,
)
from scanner.evidence.http_capture import install_capture, prime_404_baselines


class RedactionTests(unittest.TestCase):
    def test_redacts_bearer_and_jwt(self):
        text = "Authorization: Bearer abcdefghijklmnop token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
        result = redact_text(text)
        self.assertNotIn("abcdefghijklmnop", result)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", result)
        self.assertIn("[REDACTED]", result)

    def test_redacts_header_mapping(self):
        result = redact_headers({"Authorization": "Bearer secretvalue", "Server": "nginx"})
        self.assertEqual(result["Authorization"], "[REDACTED]")
        self.assertEqual(result["Server"], "nginx")

    def test_recursive_redaction(self):
        data = {"nested": [{"api_key": "supersecret", "safe": "ok"}]}
        result = redact_mapping(data)
        self.assertEqual(result["nested"][0]["api_key"], "[REDACTED]")
        self.assertEqual(result["nested"][0]["safe"], "ok")


class FingerprintTests(unittest.TestCase):
    def test_normalize_body_removes_volatile_values(self):
        a = "session=9f8a7b6c5d4e3f2a ts=1712345678904  id=550e8400-e29b-41d4-a716-446655440000"
        b = "session=abcdefabcdefabcdef ts=1712345678999  id=00000000-0000-0000-0000-000000000000"
        self.assertEqual(normalize_body(a), normalize_body(b))

    def test_fingerprint_stable(self):
        self.assertEqual(response_fingerprint(200, "hello", ["A", "B"]),
                         response_fingerprint(200, "hello", ["B", "A"]))

    def test_waf_detection(self):
        snap = ResponseSnapshot(
            url="http://127.0.0.1:8765/?q='", method="GET", status_code=403,
            response_headers={"cf-ray": "abc", "content-type": "text/html"},
            body="<h1>Access denied</h1>",
        )
        index = FingerprintIndex()
        self.assertIsNotNone(index.is_waf_block(snap))

    def test_soft_404_baseline(self):
        index = FingerprintIndex()
        baseline = ResponseSnapshot(
            url="http://127.0.0.1:8765/__vapt_missing_abc123__", method="GET",
            status_code=200, body="<html><title>404 - Not Found</title></html>",
        )
        index.add_baseline("404", baseline)
        candidate = ResponseSnapshot(
            url="http://127.0.0.1:8765/.env", method="GET", status_code=200,
            body="<html><title>404 - Not Found</title><p>Try again</p></html>",
        )
        self.assertIsNotNone(index.is_soft_404(candidate))

    def test_custom_404_with_http_200(self):
        index = FingerprintIndex()
        snap = ResponseSnapshot(
            url="http://127.0.0.1:8765/.env", method="GET", status_code=200,
            body="<!doctype html><title>Page Not Found</title>",
        )
        self.assertIsNotNone(index.is_soft_404(snap))

    def test_head_response_is_not_generic_fallback(self):
        index = FingerprintIndex()
        first = ResponseSnapshot(
            url="http://127.0.0.1:8765/.env", method="HEAD", status_code=200,
        )
        second = ResponseSnapshot(
            url="http://127.0.0.1:8765/backup.zip", method="HEAD", status_code=200,
        )
        index.add(first)
        index.add(second)
        self.assertIsNone(index.is_soft_404(first))

    def test_auth_redirect(self):
        snap = ResponseSnapshot(
            url="http://127.0.0.1:8765/admin", method="GET", status_code=302,
            response_headers={"location": "/login?next=/admin"},
        )
        self.assertIsNotNone(FingerprintIndex().is_auth_redirect(snap))


class HttpCaptureTests(unittest.IsolatedAsyncioTestCase):
    async def test_response_hook_captures_streaming_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = ScanConfig("http://127.0.0.1:8765", ScanProfile.get("quick"))
            evidence = EvidenceStore(Path(tmp), "capture-test")
            ctx = ScanContext(
                config=config, rate_limiter=RateLimiter(100), evidence=evidence
            )

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200, text="<html>captured body</html>",
                    headers={"server": "test"},
                )

            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                install_capture(client, ctx)
                await client.get("http://127.0.0.1:8765/")

            self.assertEqual(len(ctx.exchanges), 1)
            self.assertEqual(len(ctx.fingerprints.snapshots), 1)
            self.assertTrue(ctx.exchanges[0].snapshot.timestamp)
            self.assertIn("captured body", ctx.exchanges[0].snapshot.body)
            self.assertTrue((Path(evidence.directory) / "http" / "00001_GET.json").is_file())

    async def test_404_baseline_skips_normal_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = ScanConfig("http://127.0.0.1:8765", ScanProfile.get("quick"))
            evidence = EvidenceStore(Path(tmp), "baseline-test")
            ctx = ScanContext(
                config=config, rate_limiter=RateLimiter(100), evidence=evidence
            )

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text="<html>normal application page</html>")

            def fake_client(**kwargs):
                client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
                return install_capture(client, ctx)

            ctx.http_client = fake_client
            added = await prime_404_baselines(ctx)
            self.assertEqual(added, 0)
            self.assertEqual(ctx.fingerprints.baselines.get("404", []), [])


class EvidenceStoreTests(unittest.TestCase):
    def test_artifacts_exist_and_are_indexed(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp), "127.0.0.1-1")
            snap = ResponseSnapshot(
                url="http://127.0.0.1:8765/", method="GET", status_code=200,
                response_headers={"server": "test"}, body="<html>ok</html>",
                request_headers={"Authorization": "Bearer verysecret"},
            )
            exchange = store.write_exchange(snap)
            self.assertIsNotNone(exchange)
            refs = store.write_finding(
                "VAPT-0001", {"id": "VAPT-0001", "name": "test", "secret": "Bearer abcdefgh"},
                referenced=[exchange.artifact],
            )
            self.assertTrue(refs)
            manifest = store.manifest()
            self.assertEqual(manifest["artifact_count"], len(refs))
            for ref in refs:
                self.assertTrue(Path(ref["path"]).is_file(), ref["path"])
                self.assertEqual(len(ref["sha256"]), 64)
            written = json.loads(Path(refs[0]["path"]).read_text())
            self.assertEqual(written["secret"], "[REDACTED]")
            self.assertIsNotNone(store.finalize())
            self.assertTrue(store.manifest_path.is_file())

    def test_from_httpx_response(self):
        request = httpx.Request("POST", "http://127.0.0.1:8765/login",
                                headers={"Authorization": "Bearer abcd1234efgh"})
        response = httpx.Response(200, text="<html>done</html>", request=request,
                                  headers={"server": "test"})
        snap = ResponseSnapshot.from_httpx(response, elapsed_ms=12.5)
        self.assertEqual(snap.method, "POST")
        self.assertEqual(snap.status_code, 200)
        self.assertEqual(snap.request_headers["authorization"], "[REDACTED]")
        self.assertGreater(snap.size, 0)


if __name__ == "__main__":
    unittest.main()
