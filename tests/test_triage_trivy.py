"""Unit tests for scripts/triage_trivy.py."""

from __future__ import annotations

import csv
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import triage_trivy  # noqa: E402

SAMPLE_JSON = REPO_ROOT / "tests" / "sample_trivy_report.json"


class TestTriageTrivy(unittest.TestCase):
    def test_parse_and_cvss_extraction(self) -> None:
        findings = triage_trivy.parse_trivy_report(SAMPLE_JSON)
        # 5 raw entries in sample JSON (including 1 duplicate)
        self.assertEqual(len(findings), 5)

        openssl = next(f for f in findings if f.vuln_id == "CVE-2024-5535")
        self.assertEqual(openssl.cvss_score, 9.1)
        self.assertEqual(openssl.priority, "P0 (24-48h)")

        unfixable = next(f for f in findings if f.vuln_id == "CVE-2024-0001")
        self.assertIsNone(unfixable.cvss_score)
        self.assertEqual(unfixable.priority, "P2 (Mitigate/Accept)")

        express = next(f for f in findings if f.vuln_id == "CVE-2024-29041")
        self.assertEqual(express.cvss_score, 7.5)
        self.assertEqual(express.priority, "P1 (7 days)")

    def test_deduplicate_and_filter_default_severities(self) -> None:
        raw = triage_trivy.parse_trivy_report(SAMPLE_JSON)
        triaged = triage_trivy.deduplicate_and_filter(
            raw, severities=["CRITICAL", "HIGH"], fixable_only=False
        )
        # Duplicate CVE-2024-5535 removed; MEDIUM excluded
        self.assertEqual(
            [f.vuln_id for f in triaged],
            ["CVE-2024-5535", "CVE-2024-29041", "CVE-2024-0001"],
        )

    def test_fixable_only_filter(self) -> None:
        raw = triage_trivy.parse_trivy_report(SAMPLE_JSON)
        triaged = triage_trivy.deduplicate_and_filter(
            raw, severities=["CRITICAL", "HIGH"], fixable_only=True
        )
        self.assertEqual([f.vuln_id for f in triaged], ["CVE-2024-5535", "CVE-2024-29041"])

    def test_markdown_and_csv_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            md_path = Path(tmpdir) / "triage.md"
            csv_path = Path(tmpdir) / "triage.csv"

            rc = triage_trivy.main(
                [
                    "--input",
                    str(SAMPLE_JSON),
                    "--severities",
                    "CRITICAL",
                    "HIGH",
                    "--md-out",
                    str(md_path),
                    "--csv-out",
                    str(csv_path),
                ]
            )
            self.assertEqual(rc, 0)

            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("Trivy Vulnerability Triage Report", md_text)
            self.assertIn("CVE-2024-5535", md_text)
            self.assertIn("P0 (24-48h)", md_text)
            self.assertNotIn("CVE-2024-4067", md_text)

            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0]["vuln_id"], "CVE-2024-5535")
            self.assertEqual(rows[0]["cvss_score"], "9.1")

    def test_fail_on_gate_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            md_path = Path(tmpdir) / "triage.md"
            # Should fail with code 2 when CRITICAL exists
            rc_fail = triage_trivy.main(
                [
                    "--input",
                    str(SAMPLE_JSON),
                    "--severities",
                    "CRITICAL",
                    "--fail-on",
                    "CRITICAL",
                    "--md-out",
                    str(md_path),
                ]
            )
            self.assertEqual(rc_fail, 2)

            # Should pass with code 0 when only MEDIUM is checked against HIGH threshold
            rc_pass = triage_trivy.main(
                [
                    "--input",
                    str(SAMPLE_JSON),
                    "--severities",
                    "MEDIUM",
                    "--fail-on",
                    "HIGH",
                    "--md-out",
                    str(md_path),
                ]
            )
            self.assertEqual(rc_pass, 0)

    def test_missing_and_invalid_json_handling(self) -> None:
        with self.assertRaises(FileNotFoundError):
            triage_trivy.parse_trivy_report(Path("does_not_exist_12345.json"))

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_json = Path(tmpdir) / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            rc = triage_trivy.main(["--input", str(bad_json)])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
