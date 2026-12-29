# SPDX-License-Identifier: Apache-2.0
"""Tests for standard.gap_markdown.render_gap_definition_markdown."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from gap_markdown import (  # noqa: E402
    GAP_DEFINITION_MARKDOWN_SCHEMA,
    render_gap_definition_markdown,
)


class GapDefinitionMarkdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gap = json.loads((ROOT / "examples" / "gap.json").read_text(encoding="utf-8"))

    def test_renders_deterministic_hold_markdown(self) -> None:
        res = render_gap_definition_markdown(self.gap)
        self.assertEqual(res, render_gap_definition_markdown(self.gap))
        self.assertEqual(res["schema"], GAP_DEFINITION_MARKDOWN_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["gap_id"], self.gap["id"])
        self.assertTrue(res["gap_digest"].startswith("sha256:"))
        self.assertTrue(res["markdown_digest"].startswith("sha256:"))
        self.assertIn("# URG Gap Definition", res["markdown"])
        self.assertIn(self.gap["expected_evidence"], res["markdown"])
        self.assertIn("`production_gate`: `HOLD`", res["markdown"])
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_rejects_invalid_gap_and_time_order(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid_gap_payload"):
            render_gap_definition_markdown(["bad"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            render_gap_definition_markdown({"schema": "other"})
        bad_time = {
            **self.gap,
            "recognized_at": "urt:v1:instant:2026-12-24T10:00:00Z",
            "recorded_at": "urt:v1:instant:2026-12-24T09:00:00Z",
        }
        with self.assertRaisesRegex(ValueError, "URG-TIME-004"):
            render_gap_definition_markdown(bad_time)

    def test_rejects_hygiene_violations(self) -> None:
        for unsafe, code in (
            ("/h" + "ome/alice/secret", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, code):
                render_gap_definition_markdown({**self.gap, "expected_evidence": unsafe})


if __name__ == "__main__":
    unittest.main()
