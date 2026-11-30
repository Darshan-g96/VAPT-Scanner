"""Phase 2 tests: validation, confidence, taxonomy, CVSS and correlation."""

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from scanner.config import ScanConfig, ScanProfile
from scanner.context import ScanContext
from scanner.engine.rate_limiter import RateLimiter
from scanner.evidence.http_capture import install_capture
from scanner.evidence.store import EvidenceStore
from scanner.validation import enrich_findings
from scanner.validation.confidence import score_confidence
from scanner.validation.cvss import base_score, build_cvss
from scanner.validation.reproduction import build_reproduction
from scanner.validation.status import (
    CONFIRMED, FALSE_POSITIVE, INCONCLUSIVE, NEEDS_MANUAL_VERIFICATION,
    NOT_TESTED, VALID_STATUSES, normalize_status,
)
from scanner.validation.taxonomy import taxonomy_for

TARGET = "http://127.0.0.1:8765"


def finding(ftype, url=TARGET + "/", **extra):
    row = {"type": ftype, "name": ftype, "severity": "high", "url": url,
           "description": ftype, "evidence": ""}
    row.update(extra)
    return row


class ValidationEngineTests(unittest.IsolatedAsyncioTestCase):
    async def enrich(self, findings, routes=None, min_confidence=0, tool_outputs=None):
        """Run findings through the real enrichment stage with mocked HTTP."""
        routes = routes or {}
        with tempfile.TemporaryDirectory() as tmp:
            config = ScanConfig(TARGET, ScanProfile.get("quick"),
                                min_confidence=min_confidence)
            store = EvidenceStore(Path(tmp), "validation-test")
            ctx = ScanContext(config=config, rate_limiter=RateLimiter(100),
                              evidence=store)

            def handler(request):
                path = request.url.path
                status, headers, body = routes.get(
                    path, (404, {}, "not found")
                )
                return httpx.Response(status, headers=headers, text=body)

            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                install_capture(client, ctx)
                for path in routes:
                    await client.get(TARGET + path)

            for tool, output in (tool_outputs or {}).items():
                ctx.record_tool_output(tool, output)

            enriched = enrich_findings(findings, ctx, "scan-validation", config)
            refs = [ref for row in enriched for ref in row.get("evidence_refs", [])]
            written = {}
            for row in enriched:
                artifact = Path(store.directory) / "findings" / f"{row['id']}.json"
                if artifact.is_file():
                    written[row["id"]] = json.loads(artifact.read_text())
            return enriched, refs, written

    async def test_every_finding_has_one_valid_status_and_identity(self):
        rows = [
            finding("missing_header"),
            finding("sqli"),
            finding("recon_info", severity="info"),
            finding("manual_hint", type_override="manual_hint"),
        ]
        enriched, refs, written = await self.enrich(rows)
        self.assertEqual(len(enriched), 4)
        ids = [row["id"] for row in enriched]
        self.assertEqual(len(ids), len(set(ids)))
        for row in enriched:
            self.assertIn(row["validation_status"], VALID_STATUSES)
            self.assertEqual(row["scan_id"], "scan-validation")
            self.assertTrue(row["detected_at"])
            self.assertTrue(row["detection_id"])
            self.assertIsInstance(row["evidence_refs"], list)
            self.assertIn("reproduction", row)
            self.assertIn("taxonomy", row)
            self.assertIn("cvss", row)
            self.assertIn("confidence", row)
            self.assertEqual(written[row["id"]]["validation_status"],
                             row["validation_status"])
        self.assertTrue(refs)

    async def test_missing_evidence_is_not_false_positive_or_confirmed(self):
        enriched, _, _ = await self.enrich([finding("idor_candidate")])
        row = enriched[0]
        self.assertEqual(row["validation_status"], NEEDS_MANUAL_VERIFICATION)
        self.assertNotEqual(row["validation_status"], FALSE_POSITIVE)
        self.assertTrue(row["missing_evidence"])
        self.assertIn("captured request/response", row["missing_evidence"])

    async def test_http_200_alone_never_confirms(self):
        routes = {
            "/.env": (200, {}, "just a regular page"),
            "/admin": (200, {}, "dashboard"),
            "/slow": (200, {}, "done"),
        }
        rows = [
            finding("exposed_file", TARGET + "/.env"),
            finding("forced_browsing", TARGET + "/admin"),
            finding("no_rate_limit", TARGET + "/slow"),
        ]
        enriched, _, _ = await self.enrich(rows, routes)
        statuses = [row["validation_status"] for row in enriched]
        self.assertEqual(statuses, [
            NEEDS_MANUAL_VERIFICATION, NEEDS_MANUAL_VERIFICATION, INCONCLUSIVE,
        ])
        self.assertNotIn(CONFIRMED, statuses)

    async def test_waf_block_is_false_positive(self):
        routes = {"/sqli": (403, {"cf-ray": "abc123"}, "blocked by WAF")}
        enriched, _, _ = await self.enrich(
            [finding("sqli", TARGET + "/sqli", payload="' OR 1=1--")], routes
        )
        row = enriched[0]
        self.assertEqual(row["validation_status"], FALSE_POSITIVE)
        self.assertTrue(row["contradictions"])

    async def test_custom_404_with_http_200_is_false_positive(self):
        routes = {"/.env": (200, {}, "<title>404 - Not Found</title>")}
        enriched, _, _ = await self.enrich(
            [finding("exposed_file", TARGET + "/.env")], routes
        )
        self.assertEqual(enriched[0]["validation_status"], FALSE_POSITIVE)

    async def test_auth_redirect_is_false_positive_for_access_control(self):
        routes = {"/admin": (302, {"location": "/login?next=/admin"}, "")}
        enriched, _, _ = await self.enrich(
            [finding("forced_browsing", TARGET + "/admin")], routes
        )
        self.assertEqual(enriched[0]["validation_status"], FALSE_POSITIVE)

    async def test_missing_header_on_success_is_confirmed(self):
        routes = {"/": (200, {}, "<html>ok</html>")}
        enriched, _, _ = await self.enrich(
            [finding("missing_header", detail="X-Frame-Options absent")], routes
        )
        row = enriched[0]
        self.assertEqual(row["validation_status"], CONFIRMED)
        self.assertTrue(row["technical_proof"])
        self.assertTrue(row["root_cause"])
        self.assertTrue(row["remediation"])

    async def test_baseline_plus_sql_error_is_confirmed(self):
        routes = {"/search": (200, {}, "ok")}
        rows = [finding(
            "sqli", TARGET + "/search", payload="' OR 1=1--",
            evidence="Baseline status 200 then test status 500 with SQL syntax error near '",
        )]
        enriched, _, _ = await self.enrich(rows, routes)
        row = enriched[0]
        self.assertEqual(row["validation_status"], CONFIRMED)
        self.assertTrue(row["baseline_comparison"]["compared"])
        self.assertTrue(row["baseline_comparison"]["changed"])

    async def test_exact_xss_payload_in_active_context_is_confirmed(self):
        payload = "<script>alert(1)</script>"
        routes = {"/x": (200, {}, f"<div>{payload}</div>")}
        enriched, _, _ = await self.enrich(
            [finding("xss", TARGET + "/x", payload=payload)], routes
        )
        self.assertEqual(enriched[0]["validation_status"], CONFIRMED)

    async def test_corroborating_tool_artifact_is_confirmed(self):
        routes = {"/vuln": (200, {}, "ok")}
        rows = [finding("sqli", TARGET + "/vuln", tool="nuclei",
                        evidence="template-id: generic-sql")]
        enriched, refs, _ = await self.enrich(
            rows, routes,
            tool_outputs={"nuclei": "template-id: generic-sql\n[wrn] is vulnerable"},
        )
        row = enriched[0]
        self.assertEqual(row["validation_status"], CONFIRMED)
        self.assertTrue(any(ref["kind"] == "tool" for ref in row["evidence_refs"]))

    async def test_informational_finding_is_not_tested(self):
        enriched, _, _ = await self.enrich([finding("recon_info", severity="info")])
        self.assertEqual(enriched[0]["validation_status"], NOT_TESTED)
        self.assertEqual(enriched[0]["cvss"]["base_score"], 0.0)

    async def test_evidence_refs_are_real_files_with_hashes(self):
        routes = {"/": (200, {}, "<html>ok</html>")}
        enriched, refs, _ = await self.enrich(
            [finding("missing_header", detail="X-Frame-Options absent")], routes
        )
        self.assertTrue(refs)
        self.assertTrue(enriched[0]["evidence_available"])
        kinds = {ref["kind"] for ref in refs}
        self.assertIn("finding", kinds)
        self.assertIn("http", kinds)
        for ref in refs:
            self.assertTrue(ref["path"])
            self.assertEqual(len(ref["sha256"]), 64)

    async def test_duplicates_preserve_urls_and_source_ids(self):
        routes = {"/": (200, {}, "<html>ok</html>")}
        rows = [
            finding("missing_header", TARGET + "/?a=1", detection_id="SRC-1",
                    evidence="header absent"),
            finding("missing_header", TARGET + "/?b=2", detection_id="SRC-2",
                    evidence="header absent"),
        ]
        enriched, _, _ = await self.enrich(rows, routes)
        primary = next(row for row in enriched if not row["duplicate_of"])
        duplicate = next(row for row in enriched if row["duplicate_of"])
        self.assertEqual(primary["duplicate_count"], 1)
        self.assertEqual(len(primary["affected_urls"]), 2)
        self.assertIn("SRC-1", primary["original_detection_ids"])
        self.assertIn("SRC-2", primary["original_detection_ids"])
        self.assertEqual(duplicate["duplicate_of"], primary["id"])

    async def test_min_confidence_marks_reportable(self):
        routes = {"/": (200, {}, "<html>ok</html>")}
        row = finding("missing_header", detail="X-Frame-Options absent")
        low, _, _ = await self.enrich([dict(row)], routes)
        high, _, _ = await self.enrich([dict(row)], routes, min_confidence=99)
        self.assertTrue(low[0]["reportable"])
        self.assertFalse(high[0]["reportable"])

    async def test_no_invented_cve_or_references_and_taxonomy_present(self):
        routes = {"/": (200, {}, "<html>ok</html>")}
        enriched, _, _ = await self.enrich([
            finding("jwt_none_alg", detail="alg none"),
            finding("missing_header", detail="X-Frame-Options absent"),
        ], routes)
        for row in enriched:
            self.assertIn("cwe", row["taxonomy"])
            self.assertIn("owasp", row["taxonomy"])
            self.assertIn("wstg", row["taxonomy"])
            for group in row["taxonomy"].values():
                for ref in group:
                    self.assertTrue(ref["url"].startswith("https://"))
            self.assertNotIn("CVE-", json.dumps(row))

    async def test_reproduction_is_safe_and_redacted(self):
        routes = {"/login": (200, {}, "ok")}
        secret = "Bearer abcdefghijklmnop"
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
        rows = [finding(
            "weak_login", TARGET + f"/login?token={jwt}",
            method="POST", parameter="password", payload=secret,
            classification="A",
        )]
        enriched, _, _ = await self.enrich(rows, routes)
        row = enriched[0]
        repro = row["reproduction"]
        blob = json.dumps(repro)
        self.assertNotIn(secret, blob)
        self.assertNotIn(jwt, blob)
        for key in ("steps", "curl", "burp", "expected", "actual", "cleanup"):
            self.assertTrue(repro.get(key), key)
        self.assertIn("-X POST", repro["curl"])
        self.assertIn("authorized", " ".join(repro["safety_notes"]).lower())


class UnitRuleTests(unittest.TestCase):
    def test_status_normalization(self):
        self.assertEqual(normalize_status(" confirmed "), CONFIRMED)
        self.assertEqual(normalize_status("needs-manual-verification"),
                         NEEDS_MANUAL_VERIFICATION)
        self.assertEqual(normalize_status("bogus"), NEEDS_MANUAL_VERIFICATION)
        self.assertEqual(len(VALID_STATUSES), 5)

    def test_confidence_is_deterministic_and_severity_independent(self):
        strong = {
            "tool": "nuclei", "evidence_refs": [{"path": "x"}],
            "technical_proof": "proof", "payload": "x",
            "baseline_comparison": {"compared": True},
            "reproduction": {"steps": ["step"]}, "detected_at": "now",
            "auth_context": "none", "category": "xss", "severity": "low",
        }
        weak = {"category": "misconfiguration", "severity": "high"}
        first, _ = score_confidence(strong, None, 2, ["nuclei_1.json"])
        second, _ = score_confidence(strong, None, 2, ["nuclei_1.json"])
        low, _ = score_confidence(weak, None, 0, [])
        self.assertEqual(first, second)
        self.assertGreater(first, low)
        self.assertLessEqual(first, 100)
        self.assertLessEqual(low, 100)

    def test_cvss_vectors_and_provisional_flag(self):
        no_impact = {name: "N" for name in (
            "VC", "VI", "VA", "SC", "SI", "SA",
        )}
        self.assertEqual(base_score(no_impact), 0.0)
        confirmed = build_cvss({"auth_context": "none"}, "injection_sqli", CONFIRMED)
        manual = build_cvss({"auth_context": "none"}, "injection_sqli",
                            NEEDS_MANUAL_VERIFICATION)
        self.assertFalse(confirmed["provisional"])
        self.assertTrue(manual["provisional"])
        self.assertEqual(confirmed["base_score"], manual["base_score"])
        self.assertTrue(confirmed["vector"].startswith("CVSS:4.0/"))
        self.assertEqual(len(confirmed["vector"].split("/")), 16)
        self.assertIn(confirmed["qualitative"],
                      {"None", "Low", "Medium", "High", "Critical"})
        self.assertIn("first.org", confirmed["reference"])

    def test_taxonomy_is_curated_and_copy_safe(self):
        first = taxonomy_for("jwt_auth")
        first["cwe"].clear()
        second = taxonomy_for("jwt_auth")
        self.assertTrue(second["cwe"])
        self.assertTrue(any("CWE-287" in ref["name"] for ref in second["cwe"]))
        self.assertTrue(second["owasp"])
        self.assertTrue(second["wstg"])
        self.assertTrue(second["cheat_sheets"])

    def test_post_reproduction_data_is_redacted(self):
        repro = build_reproduction({
            "type": "weak_login", "name": "Weak login", "url": TARGET + "/login",
            "method": "POST", "parameter": "password",
            "payload": "Bearer abcdefghijklmnop", "severity": "high",
        })
        self.assertNotIn("abcdefghijklmnop", repro["curl"])
        self.assertIn("[REDACTED]", repro["curl"])


if __name__ == "__main__":
    unittest.main()
