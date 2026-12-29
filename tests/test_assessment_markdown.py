# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone standard/assessment_markdown.py."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

import assessment_markdown
import reference as urg


def _load_example(name: str) -> dict:
    return json.loads((ROOT / "examples" / f"{name}.json").read_text(encoding="utf-8"))


class AssessmentMarkdownTests(unittest.TestCase):
    def test_live_assessment_renders_deterministically_and_fails_closed(self) -> None:
        gap = _load_example("gap")
        obs = _load_example("evidence")
        assessment = urg.assess(
            gap,
            [obs],
            as_of="urt:v1:instant:2026-12-24T11:30:00Z",
            accepted_sources=[obs["source"]],
        )
        rendered = assessment_markdown.render_gap_assessment_markdown(assessment)
        self.assertEqual(rendered, assessment_markdown.render_gap_assessment_markdown(assessment))
        self.assertEqual(rendered["schema"], assessment_markdown.ASSESSMENT_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["state"], "resolved")
        self.assertTrue(rendered["assessment_digest"].startswith("sha256:"))
        self.assertTrue(rendered["markdown_digest"].startswith("sha256:"))
        self.assertIn("# URG Gap Assessment", rendered["markdown"])
        self.assertIn("## Evidence", rendered["markdown"])
        self.assertIn("## Denied", rendered["markdown"])
        self.assertIn("## Ignored", rendered["markdown"])
        self.assertIn("`production_gate`: `HOLD`", rendered["markdown"])
        self.assertIs(rendered["authority"], False)
        self.assertIs(rendered["auto_import"], False)
        self.assertIs(rendered["execution_allowed"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")

        escaped = assessment_markdown.render_gap_assessment_markdown(
            {**assessment, "ignored": [{"id": "obs|1", "reason": "bad\naxis"}]}
        )
        self.assertIn(r"| `obs\|1` | `bad axis` |", escaped["markdown"])

        for bad, pattern in (
            ({"schema": "wrong/v1"}, "invalid_assessment_schema"),
            ({**assessment, "authority": True}, "hold_invariants_violated"),
            ({**assessment, "production_gate": "GO"}, "hold_invariants_violated"),
            ({**assessment, "state": "closed"}, "invalid_assessment_state"),
            ({**assessment, "gap_digest": "bad"}, "invalid_assessment_gap_digest"),
            ({**assessment, "evidence": ["/h" + "ome/alice/urg"]}, "host_path_leak"),
            ({**assessment, "denied": ["s" + "k-" + ("A" * 24)]}, "secret_pattern_detected"),
            ({**assessment, "denied": ["4111" + (" 1111" * 3)]}, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, pattern):
                assessment_markdown.render_gap_assessment_markdown(bad)


if __name__ == "__main__":
    unittest.main()
