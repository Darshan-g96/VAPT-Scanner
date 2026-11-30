"""Phase 4 tests: consistent JSON, CSV and audit-ready HTML reporting."""

import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scan import build_parser
from scanner.report.csv_report import write_csv_report
from scanner.report.html_report import write_html_report
from scanner.report.json_report import write_json_report


def sample_results(evidence_dir: Path) -> dict:
    artifact = evidence_dir / "scan-1" / "http" / "00001_GET.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text('{"request": "GET /x", "response": 200}', encoding="utf-8")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()

    def base_finding(identifier, status, confidence, **overrides):
        row = {
            "id": identifier,
            "scan_id": "scan-1",
            "detection_id": f"SRC-{identifier}",
            "type": "xss",
            "name": "Reflected XSS" if identifier == "VAPT-0001" else "Duplicate XSS",
            "severity": "high",
            "category": "xss",
            "url": "http://127.0.0.1:8765/x?q=1",
            "description": "Reflected payload in HTML response, with commas and\na newline.",
            "evidence": "Exact payload reflected in an active script context.",
            "validation_status": status,
            "confidence": confidence,
            "confidence_reasons": ["captured response", "exact payload"],
            "auth_context": "none",
            "detected_at": "2026-11-25T00:00:00+00:00",
            "updated_at": "2026-11-25T00:01:00+00:00",
            "technical_proof": "Payload appeared verbatim in the response body.",
            "technical_impact": "Script execution in a victim browser.",
            "root_cause": "Untrusted input is written to HTML without encoding.",
            "remediation": "Apply context-aware output encoding.",
            "baseline_comparison": {"compared": True, "changed": True},
            "contradictions": [],
            "missing_evidence": [],
            "cvss": {
                "base_score": 6.1, "qualitative": "Medium", "provisional": False,
                "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
            },
            "taxonomy": {
                "cwe": [{"name": "CWE-79", "url": "https://cwe.mitre.org/data/definitions/79.html"}],
                "owasp": [{"name": "A03:2021 Injection", "url": "https://owasp.org/Top10/A03_2021-Injection/"}],
                "wstg": [{"name": "WSTG 08", "url": "https://owasp.org"}],
                "cheat_sheets": [],
                "vendor": [],
            },
            "reproduction": {
                "steps": ["Open the URL", "Observe the reflected payload"],
                "curl": "curl -i 'http://127.0.0.1:8765/x?q=1'",
                "burp": "Send the captured request in Burp Repeater.",
                "expected": "Payload is encoded.",
                "actual": "Payload is reflected as executable markup.",
                "cleanup": "Close the disposable browser session.",
                "safety_notes": ["Authorized target only."],
            },
            "retest": {"required_for_closure": False},
            "evidence_refs": [{
                "path": str(artifact),
                "relative_path": "scan-1/http/00001_GET.json",
                "file_name": artifact.name,
                "kind": "http",
                "sha256": digest,
                "bytes": artifact.stat().st_size,
            }],
            "evidence_location": "scan-1/findings/VAPT-0001.json",
            "evidence_available": True,
            "reportable": True,
            "fingerprint": "fp-1",
            "affected_urls": ["http://127.0.0.1:8765/x?q=1"],
            "original_detection_ids": ["SRC-VAPT-0001", "SRC-VAPT-0002"],
            "payloads": ["<b>x</b>"],
            "duplicate_of": None,
            "duplicate_count": 1,
            "related_findings": [],
        }
        row.update(overrides)
        return row

    primary = base_finding("VAPT-0001", "CONFIRMED", 88)
    duplicate = base_finding(
        "VAPT-0002", "CONFIRMED", 72, name="Duplicate XSS",
        duplicate_of="VAPT-0001", duplicate_count=0, related_findings=["VAPT-0001"],
    )
    manual = base_finding(
        "VAPT-0003", "not-a-real-status", 20, type="idor_candidate",
        name="</script><script>alert(1)</script>", severity="medium",
        category="access_control", fingerprint="fp-2", duplicate_of=None,
        duplicate_count=0, related_findings=[], affected_urls=[],
        payloads=["=formula"], reproduction={
            "steps": ["Replay the request"], "curl": "curl -i http://127.0.0.1:8765/x",
            "expected": "Denied", "actual": "Unclear", "cleanup": "Close session",
        },
    )
    return {
        "scan_id": "scan-1",
        "target": "http://127.0.0.1:8765",
        "profile": "quick",
        "start_time": 1_700_000_000,
        "duration": 2.5,
        "recon": {"urls": ["http://127.0.0.1:8765/"], "forms": [], "endpoints": [],
                  "tech_stack": ["Python"]},
        "evidence_directory": str(evidence_dir / "scan-1"),
        "findings": [primary, duplicate, manual],
    }


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.evidence_dir = root / "evidence"
        self.out = root / "reports"
        self.results = sample_results(self.evidence_dir)

    def test_json_report_is_consistent_and_does_not_mutate_results(self):
        before = json.dumps(self.results, sort_keys=True, default=str)
        path = self.out / "report.json"
        write_json_report(self.results, path)

        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(json.dumps(self.results, sort_keys=True, default=str), before)
        self.assertEqual(data["report_schema"], "vapt-audit/1.0")
        self.assertEqual(data["validation"]["statuses"]["CONFIRMED"], 2)
        self.assertEqual(data["validation"]["statuses"]["NEEDS_MANUAL_VERIFICATION"], 1)
        self.assertEqual(data["validation"]["reportable"], 3)

        for finding in data["findings"]:
            self.assertIn(finding["validation_status"], {
                "CONFIRMED", "FALSE_POSITIVE", "NEEDS_MANUAL_VERIFICATION",
                "INCONCLUSIVE", "NOT_TESTED",
            })
            self.assertEqual(finding["scan_id"], "scan-1")
            self.assertTrue(finding["evidence_refs"])
            self.assertTrue(finding["evidence_refs"][0]["href"].startswith("../evidence/"))

        group = data["audit"]["duplicate_groups"][0]
        self.assertEqual(group["primary_id"], "VAPT-0001")
        self.assertEqual(group["finding_ids"], ["VAPT-0001", "VAPT-0002"])

    def test_csv_report_has_stable_audit_columns_and_safe_values(self):
        path = self.out / "findings.csv"
        write_csv_report(self.results, path)

        with path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["finding_id"], "VAPT-0001")
        self.assertEqual(rows[0]["validation_status"], "CONFIRMED")
        self.assertEqual(rows[0]["cvss_vector"], self.results["findings"][0]["cvss"]["vector"])
        self.assertIn("CWE-79", rows[0]["cwe"])
        self.assertIn("Payload appeared verbatim", rows[0]["technical_proof"])
        self.assertIn("Exact payload reflected", rows[0]["scanner_evidence"])
        self.assertEqual(len(rows[0]["evidence_sha256"]), 64)
        self.assertEqual(rows[1]["duplicate_of"], "VAPT-0001")
        self.assertEqual(rows[2]["validation_status"], "NEEDS_MANUAL_VERIFICATION")
        self.assertIn("=formula", rows[2]["payloads"])
        self.assertIn("with commas and\na newline", rows[0]["description"])

    def test_html_report_has_filters_confidence_evidence_and_grouping(self):
        path = self.out / "report.html"
        write_html_report(self.results, path)
        content = path.read_text(encoding="utf-8")

        for marker in (
            'id="status-filter"', 'id="confidence-filter"',
            'id="reportable-only"', 'Evidence-Based Validation',
            'class="confidence-fill Strong"', 'Copy cURL',
            'Expected behavior', 'Cleanup', 'Duplicate group: VAPT-0001',
            'href="../evidence/scan-1/http/00001_GET.json"',
            'data-status="NEEDS_MANUAL_VERIFICATION"',
        ):
            self.assertIn(marker, content)

        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertIn("\\u003c/script\\u003e", content)
        self.assertIn("&lt;/script&gt;", content)

    def test_cli_accepts_csv_and_html_output(self):
        args = build_parser().parse_args([
            "-t", "http://127.0.0.1:8765", "-o", "report.html", "--csv", "findings.csv",
        ])
        self.assertEqual(args.csv_report, "findings.csv")
        self.assertEqual(args.output, "report.html")


if __name__ == "__main__":
    unittest.main()
