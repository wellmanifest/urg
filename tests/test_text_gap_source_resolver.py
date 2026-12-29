# SPDX-License-Identifier: Apache-2.0
"""Tests for standard/text_gap_source_resolver.py."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from text_gap_source_resolver import (
    TEXT_GAP_SOURCE_RESOLUTION_MARKDOWN_SCHEMA,
    TEXT_GAP_SOURCE_RESOLVER_SCHEMA,
    render_text_gap_source_resolution_markdown,
    resolve_text_gap_sources,
)


def _gap(idx: int, text: str = "Exact criterion text.", **overrides: object) -> dict:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    item: dict = {
        "repo": "example/pkg",
        "task_ref": f"example/pkg/task-{idx}",
        "card_id": f"PLF-{idx:03d}",
        "card_status": "done",
        "criterion_id": f"example/pkg/task-{idx}#c:{digest[:16]}",
        "version": 1,
        "candidate_text": text,
        "criterion_sha256": digest,
        "source_ref": f"example/pkg/docs/evidence/PR-{idx}.json",
        "source_file_exists": True,
        "source_file_contains_criterion": True,
    }
    item.update(overrides)
    return item


class TextGapSourceResolverTests(unittest.TestCase):
    def test_all_six_classifications_and_done_card_preservation(self) -> None:
        g_no_ref = _gap(1, "Text one.", card_status="open", source_ref=None)
        g_missing = _gap(2, "Text two.", source_file_exists=False, source_file_contains_criterion=False)
        g_lacks = _gap(3, "Text three.", source_file_exists=True, source_file_contains_criterion=False)
        g_alt = _gap(
            4,
            "Text four.",
            source_file_exists=True,
            source_file_contains_criterion=False,
            alternative_source_ref="example/pkg/docs/evidence/PR-alt.json",
            alternative_source_verified=True,
        )
        g_match = _gap(5, "Text five.")
        res = resolve_text_gap_sources([g_no_ref, g_missing, g_lacks, g_alt, g_match])
        self.assertEqual(res["schema"], TEXT_GAP_SOURCE_RESOLVER_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertEqual(res["counts"]["no_source_ref"], 1)
        self.assertEqual(res["counts"]["missing_source_file"], 1)
        self.assertEqual(res["counts"]["file_lacks_criterion_id"], 1)
        self.assertEqual(res["counts"]["alternative_verified_source"], 1)
        self.assertEqual(res["counts"]["verified_source_match"], 1)
        self.assertEqual(res["counts"]["done_cards_preserved"], 4)
        self.assertEqual(res["counts"]["open_cards"], 1)
        self.assertEqual(res["counts"]["promoted_criteria"], 0)
        self.assertIs(res["auto_reopen_done_cards"], False)
        self.assertIs(res["blanket_import_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_resolved_advisory_when_all_sources_verified(self) -> None:
        g1 = _gap(1, "Alpha.")
        g2 = _gap(
            2,
            "Beta.",
            source_ref=None,
            alternative_source_ref="example/pkg/docs/evidence/PR-2.json",
            alternative_source_verified=True,
        )
        res = resolve_text_gap_sources([g1, g2])
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "RESOLVED_ADVISORY")
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["promotes_criteria"], 0)

    def test_text_digest_mismatch_and_duplicate_id_hold(self) -> None:
        bad_digest = _gap(1, "Tampered.", criterion_sha256="f" * 64)
        res_bad = resolve_text_gap_sources([bad_digest])
        self.assertFalse(res_bad["valid"])
        self.assertEqual(res_bad["status"], "HOLD")
        self.assertEqual(res_bad["counts"]["hold_invalid_entry"], 1)
        self.assertIn("candidate_text_digest_mismatch", res_bad["findings"])

        dup = _gap(2, "Same.")
        res_dup = resolve_text_gap_sources([dup, dict(dup)])
        self.assertFalse(res_dup["valid"])
        self.assertEqual(res_dup["status"], "HOLD")
        self.assertIn("duplicate_criterion_id", res_dup["findings"])

    def test_security_scans_and_non_luhn_id_allowed(self) -> None:
        secret_val = "s" + "k-" + ("A" * 24)
        host_val = "/h" + "ome/alice/notes"
        pan_val = "4111" + (" 1111" * 3)
        non_luhn = "12345678901234"

        for bad_ref, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            res = resolve_text_gap_sources([_gap(1, "Safe.", source_ref=bad_ref)])
            self.assertFalse(res["valid"])
            self.assertEqual(res["status"], "HOLD")
            self.assertIn(expected, res["findings"])

        ok = resolve_text_gap_sources([_gap(1, "Safe.", card_id=f"PLF-{non_luhn}")])
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["status"], "RESOLVED_ADVISORY")

    def test_empty_and_determinism(self) -> None:
        empty = resolve_text_gap_sources([])
        self.assertFalse(empty["valid"])
        self.assertEqual(empty["status"], "HOLD")
        self.assertIn("empty_or_invalid_gaps", empty["findings"])

        g = _gap(1, "Stable.")
        r1 = resolve_text_gap_sources([g])
        r2 = resolve_text_gap_sources([g])
        self.assertEqual(r1["report_digest"], r2["report_digest"])

    def test_render_markdown_deterministic_and_non_authority(self) -> None:
        report = resolve_text_gap_sources(
            [
                _gap(1, "Alpha.", card_status="open", source_ref=None),
                _gap(
                    2,
                    "Beta.",
                    source_ref=None,
                    alternative_source_ref="example/pkg/docs/evidence/PR-2.json",
                    alternative_source_verified=True,
                ),
            ]
        )
        r1 = render_text_gap_source_resolution_markdown(report)
        r2 = render_text_gap_source_resolution_markdown(report)
        self.assertEqual(r1["schema"], TEXT_GAP_SOURCE_RESOLUTION_MARKDOWN_SCHEMA)
        self.assertTrue(r1["valid"])
        self.assertEqual(r1["status"], "HOLD")
        self.assertEqual(r1["report_digest"], report["report_digest"])
        self.assertEqual(r1["markdown_digest"], r2["markdown_digest"])
        self.assertEqual(r1["markdown"], r2["markdown"])
        self.assertIn("# Text-Gap Source Resolution", r1["markdown"])
        self.assertIn("## Cards", r1["markdown"])
        self.assertIn("## Gap Entries", r1["markdown"])
        self.assertIn("## Findings", r1["markdown"])
        self.assertIn(report["report_digest"], r1["markdown"])
        self.assertIn("`production_gate`: `HOLD`", r1["markdown"])
        self.assertEqual(r1["authority"], "advisory_only")
        self.assertIs(r1["grants_execution_authority"], False)
        self.assertIs(r1["auto_reopen_done_cards"], False)
        self.assertIs(r1["blanket_import_allowed"], False)
        self.assertIs(r1["auto_import"], False)
        self.assertIs(r1["acceptance_granted"], False)
        self.assertEqual(r1["production_gate"], "HOLD")
        self.assertEqual(r1["promotes_criteria"], 0)

    def test_render_markdown_single_pass_escaping_and_fail_closed(self) -> None:
        report = resolve_text_gap_sources([_gap(1, "Gamma.")])
        custom = dict(report)
        custom["entries"] = [
            {
                **report["entries"][0],
                "source_ref": "docs/a|b\nc.json",
                "findings": ["note|one", "note\ntwo"],
            }
        ]
        rendered = render_text_gap_source_resolution_markdown(custom)["markdown"]
        self.assertIn(r"docs/a\|b c.json", rendered)
        self.assertIn(r"note\|one, note two", rendered)
        self.assertNotIn(r"\\|", rendered)

        for bad_schema in ({}, {"schema": "wrong"}):
            with self.assertRaises(ValueError):
                render_text_gap_source_resolution_markdown(bad_schema)

        secret_val = "s" + "k-" + ("B" * 24)
        host_val = "/h" + "ome/bob/file"
        pan_val = "4111" + (" 1111" * 3)
        for bad_val, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            bad_report = dict(report, findings=[bad_val])
            with self.assertRaisesRegex(ValueError, expected):
                render_text_gap_source_resolution_markdown(bad_report)


if __name__ == "__main__":
    unittest.main()
