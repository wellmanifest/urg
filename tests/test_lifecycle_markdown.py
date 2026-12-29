# SPDX-License-Identifier: Apache-2.0
"""Tests for standalone standard/lifecycle_markdown.py."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

import lifecycle
import lifecycle_markdown
import reference as urg

T = "urt:v1:instant:2026-12-24T{}Z"


def _load_example(name: str) -> dict:
    return json.loads((ROOT / "examples" / f"{name}.json").read_text(encoding="utf-8"))


class LifecycleMarkdownTests(unittest.TestCase):
    def test_live_lifecycle_summary_renders_deterministically_and_fails_closed(self) -> None:
        gap = _load_example("gap")
        obs = _load_example("evidence")
        sensor = obs["source"]
        actor = "urn:example:actor:writer"
        verifier = "urn:example:actor:reviewer"
        a_res = urg.assess(gap, [obs], as_of=T.format("11:30:00"), accepted_sources=[sensor])
        events = [
            {
                "id": "urn:example:tx:1",
                "gap": gap["id"],
                "event": "opened",
                "recorded_at": T.format("09:05:00"),
                "as_of": T.format("09:05:00"),
                "source_revision": "git:1",
                "actor": actor,
                "verifier": verifier,
                "assessment_digest": None,
            },
            {
                "id": "urn:example:tx:2",
                "gap": gap["id"],
                "event": "resolved",
                "recorded_at": T.format("11:35:00"),
                "as_of": T.format("11:30:00"),
                "source_revision": "git:2",
                "actor": actor,
                "verifier": verifier,
                "assessment_digest": urg.digest(a_res),
            },
        ]
        summary = lifecycle.verify_lifecycle_history(
            [gap], [obs], events, accepted_sources=[sensor]
        )
        rendered = lifecycle_markdown.render_lifecycle_summary_markdown(summary)
        self.assertEqual(rendered, lifecycle_markdown.render_lifecycle_summary_markdown(summary))
        self.assertEqual(rendered["schema"], lifecycle_markdown.LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["current_state"], "resolved")
        self.assertTrue(rendered["summary_digest"].startswith("sha256:"))
        self.assertTrue(rendered["markdown_digest"].startswith("sha256:"))
        self.assertIn("# URG Gap Lifecycle Summary", rendered["markdown"])
        self.assertIn("## Transitions", rendered["markdown"])
        self.assertIn("`production_gate`: `HOLD`", rendered["markdown"])
        self.assertIs(rendered["authority"], False)
        self.assertIs(rendered["auto_import"], False)
        self.assertIs(rendered["execution_allowed"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")

        escaped = lifecycle_markdown.render_lifecycle_summary_markdown(
            {**summary, "latest_source_revision": "rev|1\n2"}
        )
        self.assertIn(r"`rev\|1 2`", escaped["markdown"])

        for bad, pattern in (
            ({"schema": "wrong/v1"}, "invalid_lifecycle_summary_schema"),
            ({**summary, "grants_authority": True}, "hold_invariants_violated"),
            ({**summary, "production_gate": "GO"}, "hold_invariants_violated"),
            ({**summary, "current_state": "closed"}, "invalid_lifecycle_state"),
            ({**summary, "deduped_count": True}, "invalid_count_deduped_count"),
            ({**summary, "latest_source_revision": "/h" + "ome/alice/urg"}, "host_path_leak"),
            ({**summary, "latest_source_revision": "s" + "k-" + ("A" * 24)}, "secret_pattern_detected"),
            ({**summary, "latest_source_revision": "4111" + (" 1111" * 3)}, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, pattern):
                lifecycle_markdown.render_lifecycle_summary_markdown(bad)


if __name__ == "__main__":
    unittest.main()
