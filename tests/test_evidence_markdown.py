# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.evidence_markdown.render_evidence_record_markdown."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from evidence_markdown import (  # noqa: E402
    EVIDENCE_RECORD_MARKDOWN_SCHEMA,
    render_evidence_record_markdown,
)


class EvidenceRecordMarkdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.evidence = json.loads(
            (ROOT / "examples" / "evidence.json").read_text(encoding="utf-8")
        )

    def test_renders_deterministic_observed_and_access_denied(self) -> None:
        res = render_evidence_record_markdown(self.evidence)
        self.assertEqual(res, render_evidence_record_markdown(self.evidence))
        self.assertEqual(res["schema"], EVIDENCE_RECORD_MARKDOWN_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["evidence_id"], self.evidence["id"])
        self.assertEqual(res["outcome"], "observed")
        self.assertTrue(res["evidence_digest"].startswith("sha256:"))
        self.assertTrue(res["markdown_digest"].startswith("sha256:"))
        self.assertIn("# URG Evidence Record", res["markdown"])
        self.assertIn("`decimal:12.5`", res["markdown"])
        self.assertIn("`production_gate`: `HOLD`", res["markdown"])
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        denied = {**self.evidence, "outcome": "access_denied", "value": None}
        denied_res = render_evidence_record_markdown(denied)
        self.assertEqual(denied_res["outcome"], "access_denied")
        self.assertIn("`-`", denied_res["markdown"])

    def test_rejects_invalid_payload_and_schema(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_evidence_payload"):
            render_evidence_record_markdown(["bad"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            render_evidence_record_markdown({"schema": "other"})

    def test_rejects_hygiene_violations(self) -> None:
        for unsafe, code in (
            ("/h" + "ome/alice/secret", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, code):
                render_evidence_record_markdown({**self.evidence, "frame": unsafe})


if __name__ == "__main__":
    unittest.main()
