# SPDX-License-Identifier: Apache-2.0
"""Unit tests for read-only Planfile 43-gap prioritization evaluator (Atlas r6.57)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from planfile_gap_priority import (
    PLANFILE_GAP_PRIORITY_MARKDOWN_SCHEMA,
    PLANFILE_GAP_PRIORITY_SCHEMA,
    prioritize_planfile_text_gaps,
    render_planfile_gap_priority_markdown,
)

AS_OF = "2026-12-29T14:00:00Z"


def _gap(
    task_id: str,
    idx: int,
    *,
    repo: str = "semcod/planfile",
    source_ref: str | None = None,
    live_state_verified: bool = True,
    blanket_import_requested: bool = False,
    local_test_only: bool = False,
    claims_live_acceptance: bool = False,
) -> dict[str, object]:
    return {
        "task_id": task_id,
        "repo": repo,
        "criterion_id": f"{task_id}#ac-{idx:02d}",
        "live_state_verified": live_state_verified,
        "source_ref": source_ref,
        "blanket_import_requested": blanket_import_requested,
        "local_test_only": local_test_only,
        "claims_live_acceptance": claims_live_acceptance,
    }


def _assert_hold(test: unittest.TestCase, result: dict[str, object]) -> None:
    test.assertEqual(result["schema"], PLANFILE_GAP_PRIORITY_SCHEMA)
    test.assertEqual(result["criteria_promoted"], 0)
    test.assertEqual(result["authority"], "advisory_only")
    test.assertIs(result["grants_execution_authority"], False)
    test.assertIs(result["blanket_import_allowed"], False)
    test.assertIs(result["auto_import"], False)
    test.assertIs(result["acceptance_granted"], False)
    test.assertEqual(result["production_gate"], "HOLD")
    test.assertTrue(str(result["report_digest"]).startswith("sha256:"))


class PlanfileGapPriorityTests(unittest.TestCase):
    def test_r657_43_gap_ranking_matches_top_four_missing_source_clusters(self) -> None:
        # Matches Atlas r6.57 CURRENT-PLAN.md item 2: 43 remaining, 28 in 4 missing-ref clusters.
        gaps: list[dict[str, object]] = []
        gaps.extend(_gap("re-01", i) for i in range(1, 13))
        gaps.extend(_gap("re-03", i) for i in range(1, 9))
        gaps.extend(_gap("hi-01", i) for i in range(1, 9))
        # Total missing so far = 12 + 8 + 8 = 28; add 4 with source_ref for benchmark-binding-01
        # Wait: keep exact 43 total with 28 missing-source_ref? Use 4 missing in bm-01 + 11 sourced.
        gaps.extend(_gap("benchmark-binding-01", i, source_ref=f"urn:src:bm-{i}") for i in range(1, 5))
        gaps.extend(_gap("other-sourced", i, source_ref=f"urn:src:ot-{i}") for i in range(1, 12))
        self.assertEqual(len(gaps), 43)

        result = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=gaps,
            superseded_lists=["r655-45", "r656-44"],
            canonical_unknown_criteria_count=564,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["status"], "READY_FOR_PROPOSAL")
        self.assertEqual(result["total_gaps"], 43)
        self.assertEqual(result["missing_source_ref_gaps"], 28)
        self.assertEqual(result["canonical_unknown_criteria_count"], 564)
        self.assertEqual(
            [c["task_id"] for c in result["priority_clusters"][:3]],
            ["re-01", "hi-01", "re-03"],
        )
        self.assertEqual(result["priority_clusters"][0]["missing_source_ref_count"], 12)
        _assert_hold(self, result)

        replay = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=gaps,
            superseded_lists=["r655-45", "r656-44"],
            canonical_unknown_criteria_count=564,
        )
        self.assertEqual(result["report_digest"], replay["report_digest"])

    def test_stale_list_revision_rejected(self) -> None:
        result = prioritize_planfile_text_gaps(
            list_revision="r655-45",
            live_verified_at=AS_OF,
            gaps=[_gap("re-01", 1)],
            superseded_lists=["r655-45", "r656-44"],
        )
        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("stale_gap_list_rejected", result["findings"])
        _assert_hold(self, result)

    def test_blanket_import_and_unverified_live_state_rejected(self) -> None:
        result = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=[
                _gap("re-01", 1, blanket_import_requested=True),
                _gap("re-03", 1, live_state_verified=False),
            ],
        )
        self.assertFalse(result["valid"])
        self.assertIn("blanket_import_forbidden", result["findings"])
        self.assertIn("live_state_unverified", result["findings"])
        self.assertEqual(result["unverified_live_state_count"], 1)
        _assert_hold(self, result)

    def test_local_test_claiming_live_acceptance_fails_closed(self) -> None:
        result = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=[_gap("re-01", 1, local_test_only=True, claims_live_acceptance=True)],
        )
        self.assertFalse(result["valid"])
        self.assertIn("local_test_not_live_acceptance", result["findings"])
        self.assertEqual(result["local_test_only_count"], 1)
        _assert_hold(self, result)

    def test_duplicate_identical_deduplicates_and_conflict_fails_closed(self) -> None:
        ok = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=[_gap("re-01", 1), _gap("re-01", 1)],
        )
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["total_gaps"], 1)
        self.assertEqual(ok["deduplicated_count"], 1)

        bad = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=[_gap("re-01", 1, source_ref=None), _gap("re-01", 1, source_ref="urn:other")],
        )
        self.assertFalse(bad["valid"])
        self.assertIn("duplicate_gap_conflict", bad["findings"])
        _assert_hold(self, bad)

    def test_empty_gaps_returns_none_ratio(self) -> None:
        result = prioritize_planfile_text_gaps(
            list_revision="r657-empty",
            live_verified_at=AS_OF,
            gaps=[],
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["total_gaps"], 0)
        self.assertIsNone(result["missing_source_ref_ratio"])
        _assert_hold(self, result)

    def test_secret_and_host_path_leak_fail_closed(self) -> None:
        synthetic_secret = "s" + "k-" + ("z" * 24)
        host_path = "/" + "home" + "/alice/planfile.yaml"
        result = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=[_gap("re-01", 1, source_ref=f"{host_path}:{synthetic_secret}")],
        )
        self.assertFalse(result["valid"])
        self.assertIn("secret_pattern_detected", result["findings"])
        self.assertIn("host_path_leak", result["findings"])
        _assert_hold(self, result)

    def test_four_cluster_sort_order_with_tiebreak(self) -> None:
        gaps = (
            [_gap("hi-01", i) for i in range(1, 5)]
            + [_gap("re-03", i) for i in range(1, 5)]
            + [_gap("benchmark-binding-01", i) for i in range(1, 3)]
            + [_gap("re-01", i) for i in range(1, 7)]
        )
        result = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=gaps,
        )
        self.assertTrue(result["valid"])
        self.assertEqual(
            [c["task_id"] for c in result["priority_clusters"]],
            ["re-01", "hi-01", "re-03", "benchmark-binding-01"],
        )
        _assert_hold(self, result)

    def test_render_markdown_deterministic_and_non_authoritative(self) -> None:
        gaps = (
            [_gap("re-01", i) for i in range(1, 13)]
            + [_gap("re-03", i) for i in range(1, 9)]
            + [_gap("hi-01", i) for i in range(1, 9)]
            + [_gap("benchmark-binding-01", i, source_ref=f"urn:src:bm-{i}") for i in range(1, 5)]
            + [_gap("other-sourced", i, source_ref=f"urn:src:ot-{i}") for i in range(1, 12)]
        )
        self.assertEqual(len(gaps), 43)
        report = prioritize_planfile_text_gaps(
            list_revision="r657-43",
            live_verified_at=AS_OF,
            gaps=gaps,
            superseded_lists=["r655-45", "r656-44"],
            canonical_unknown_criteria_count=564,
        )
        rendered = render_planfile_gap_priority_markdown(report)
        replay = render_planfile_gap_priority_markdown(report)
        self.assertEqual(rendered, replay)
        self.assertEqual(rendered["schema"], PLANFILE_GAP_PRIORITY_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["status"], "READY_FOR_PROPOSAL")
        self.assertEqual(rendered["report_digest"], report["report_digest"])
        self.assertTrue(str(rendered["markdown_digest"]).startswith("sha256:"))
        self.assertEqual(rendered["criteria_promoted"], 0)
        self.assertEqual(rendered["authority"], "advisory_only")
        self.assertIs(rendered["grants_execution_authority"], False)
        self.assertIs(rendered["blanket_import_allowed"], False)
        self.assertIs(rendered["auto_import"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")
        md = rendered["markdown"]
        self.assertIn("# Planfile Gap Priority", md)
        self.assertIn("## Priority Clusters", md)
        self.assertIn("## Findings", md)
        self.assertIn("| `re-01` | semcod/planfile | `12` | `12` | `0` |", md)

    def test_render_markdown_empty_hold_and_cell_escaping(self) -> None:
        empty = prioritize_planfile_text_gaps(
            list_revision="r657-empty",
            live_verified_at=AS_OF,
            gaps=[],
        )
        rendered_empty = render_planfile_gap_priority_markdown(empty)
        self.assertIn("_none_", rendered_empty["markdown"])

        hold_report = prioritize_planfile_text_gaps(
            list_revision="r655-45",
            live_verified_at=AS_OF,
            gaps=[_gap("re-01|evil\nline", 1)],
            superseded_lists=["r655-45"],
        )
        rendered_hold = render_planfile_gap_priority_markdown(hold_report)
        self.assertEqual(rendered_hold["status"], "HOLD")
        self.assertIn("stale_gap_list_rejected", rendered_hold["markdown"])
        self.assertIn(r"re-01\|evil line", rendered_hold["markdown"])

    def test_render_markdown_fails_closed_on_invalid_or_unsafe_payload(self) -> None:
        valid_report = prioritize_planfile_text_gaps(
            list_revision="r657-empty",
            live_verified_at=AS_OF,
            gaps=[],
        )
        for bad in (
            None,
            {"schema": "invalid"},
            {**valid_report, "list_revision": "s" + "k-" + ("z" * 24)},
            {**valid_report, "list_revision": "/" + "home" + "/alice/planfile.yaml"},
        ):
            with self.assertRaises(ValueError):
                render_planfile_gap_priority_markdown(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
