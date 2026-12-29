# SPDX-License-Identifier: Apache-2.0
"""Tests for standard/external_source_index_verifier.py (Atlas r6.60 item 2)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from external_source_index_verifier import (
    EXTERNAL_SOURCE_INDEX_MARKDOWN_SCHEMA,
    EXTERNAL_SOURCE_INDEX_SCHEMA,
    render_external_source_index_verification_markdown,
    verify_against_external_source_index,
)

SHA_1 = "1" * 64
SHA_2 = "2" * 64
SHA_3 = "3" * 64
SHA_BAD = "f" * 64


def _clean_fixture() -> tuple[dict[str, object], dict[str, dict[str, object]]]:
    report: dict[str, object] = {
        "task_audits": [
            {
                "task_ref": "o/r/t-1",
                "evidence_ref": "o/r/docs/e1.json",
                "file_status": "VALID_JSON_BOUND",
                "file_sha256": SHA_1,
            },
            {
                "task_ref": "o/r/t-2",
                "evidence_ref": "o/r/docs/e2.json",
                "file_status": "VALID_JSON_BOUND",
                "file_sha256": SHA_2,
            },
            {
                "task_ref": "o/r/t-3",
                "evidence_ref": "o/r/docs/e3.json",
                "file_status": "VALID_JSON_BOUND",
                "file_sha256": SHA_3,
            },
            {
                "task_ref": "o/r/t-4",
                "evidence_ref": "o/r/docs/e4.json",
                "file_status": "ABSENT_FILE",
                "file_sha256": None,
            },
        ],
        "evaluations": [
            {"criterion_id": "c-1", "task_ref": "o/r/t-1", "version": 1, "status": "EVIDENCE_BOUND"},
            {"criterion_id": "c-2", "task_ref": "o/r/t-2", "version": 2, "status": "EVIDENCE_BOUND"},
            {"criterion_id": "c-3", "task_ref": "o/r/t-3", "version": 1, "status": "EVIDENCE_BOUND"},
            {"criterion_id": "c-4", "task_ref": "o/r/t-4", "version": 1, "status": "UNKNOWN"},
            {"criterion_id": "c-5", "task_ref": "o/r/t-4", "version": 1, "status": "UNKNOWN"},
        ],
    }
    index: dict[str, dict[str, object]] = {
        "c-1": {
            "task_ref": "o/r/t-1",
            "version": 1,
            "evidence_ref": "o/r/docs/e1.json",
            "file_sha256": f"sha256:{SHA_1}",
            "independent_verifier_verified": True,
        },
        "c-2": {
            "task_ref": "o/r/t-2",
            "version": 2,
            "evidence_ref": "o/r/docs/e2.json",
            "file_sha256": SHA_2,
            "independent_verifier_verified": True,
        },
        "c-3": {
            "task_ref": "o/r/t-3",
            "version": 1,
            "evidence_ref": "o/r/docs/e3.json",
            "file_sha256": SHA_3,
            "independent_verifier_verified": True,
        },
    }
    return report, index


class ExternalSourceIndexVerifierTests(unittest.TestCase):
    def test_clean_baseline_verifies_three_bound_zero_accepted(self) -> None:
        report, index = _clean_fixture()
        res = verify_against_external_source_index(
            audit_reports=[report],
            external_source_index=index,
            expected_unique_criteria=5,
        )
        self.assertEqual(res["schema"], EXTERNAL_SOURCE_INDEX_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "VERIFIED")
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["demotions"], [])
        self.assertEqual(
            res["counts"],
            {
                "unique_criteria": 5,
                "evidence_bound": 3,
                "unknown": 2,
                "conflict": 0,
                "accepted": 0,
                "demoted_count": 0,
                "extra_task_only_rows": 0,
                "cross_source_duplicates": 0,
            },
        )
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["self_authenticating_accepted"], False)
        self.assertIs(res["task_level_promotion_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_all_twelve_damaged_variant_classes_fail_closed(self) -> None:
        # 1. missing_criterion_version
        r, idx = _clean_fixture()
        r["evaluations"][0]["version"] = None
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("missing_criterion_version", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 2. criterion_version_mismatch
        r, idx = _clean_fixture()
        r["evaluations"][0]["version"] = 9
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("criterion_version_mismatch", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 3. missing_evidence_ref
        r, idx = _clean_fixture()
        r["task_audits"][0]["evidence_ref"] = None
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("missing_evidence_ref", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 4. evidence_ref_mismatch
        r, idx = _clean_fixture()
        r["task_audits"][0]["evidence_ref"] = "o/r/docs/other.json"
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("evidence_ref_mismatch", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 5. missing_file_digest
        r, idx = _clean_fixture()
        r["task_audits"][0]["file_sha256"] = None
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("missing_file_digest", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 6. file_digest_mismatch
        r, idx = _clean_fixture()
        r["task_audits"][0]["file_sha256"] = SHA_BAD
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("file_digest_mismatch", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 7. absent_in_source_index
        r, idx = _clean_fixture()
        del idx["c-1"]
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("absent_in_source_index", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 8. duplicate_criterion_id
        r, idx = _clean_fixture()
        r["evaluations"].append(dict(r["evaluations"][0]))
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("duplicate_criterion_id", out["findings"])

        # 9. cross_source_duplicate
        r1, idx = _clean_fixture()
        r2 = copy.deepcopy(r1)
        out = verify_against_external_source_index(
            audit_reports=[r1, r2], external_source_index=idx
        )
        self.assertFalse(out["valid"])
        self.assertIn("cross_source_duplicate", out["findings"])
        self.assertGreater(out["counts"]["cross_source_duplicates"], 0)

        # 10. extra_task_only_row
        r, idx = _clean_fixture()
        r["task_audits"].append(
            {
                "task_ref": "o/r/t-extra",
                "evidence_ref": "o/r/docs/extra.json",
                "file_status": "ABSENT_FILE",
                "file_sha256": None,
            }
        )
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("extra_task_only_row", out["findings"])
        self.assertEqual(out["counts"]["extra_task_only_rows"], 1)

        # 11. task_level_promotion_conflict
        r, idx = _clean_fixture()
        r["task_audits"][3]["file_status"] = "VALID_JSON_BOUND"
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("task_level_promotion_conflict", out["findings"])

        # 12a. self_authenticating_metadata_rejected
        r, idx = _clean_fixture()
        idx["c-1"]["independent_verifier_verified"] = False
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("self_authenticating_metadata_rejected", out["findings"])
        self.assertEqual(out["counts"]["evidence_bound"], 2)

        # 12b. unauthorized_acceptance_status
        r, idx = _clean_fixture()
        r["evaluations"][0]["status"] = "ACCEPTED"
        out = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(out["valid"])
        self.assertIn("unauthorized_acceptance_status", out["findings"])
        self.assertEqual(out["counts"]["accepted"], 0)
        self.assertEqual(out["counts"]["evidence_bound"], 2)

    def test_tampered_second_window_records_three_exact_demotions(self) -> None:
        baseline_report, index = _clean_fixture()
        tampered_report = copy.deepcopy(baseline_report)
        for ta in tampered_report["task_audits"][:3]:
            ta["file_sha256"] = SHA_BAD

        res = verify_against_external_source_index(
            audit_reports=[tampered_report],
            external_source_index=index,
            baseline_evaluations=baseline_report["evaluations"],
        )
        self.assertFalse(res["valid"])
        self.assertEqual(res["status"], "HOLD")
        self.assertEqual(res["counts"]["evidence_bound"], 0)
        self.assertEqual(res["counts"]["unknown"], 5)
        self.assertEqual(res["counts"]["accepted"], 0)
        self.assertEqual(res["counts"]["demoted_count"], 3)
        self.assertEqual([d["criterion_id"] for d in res["demotions"]], ["c-1", "c-2", "c-3"])
        self.assertTrue(all(d["to_status"] == "UNKNOWN" for d in res["demotions"]))

    def test_rejects_secret_host_path_and_luhn_pan_allows_non_luhn_id(self) -> None:
        fake_tok = "gh" + "p_" + ("A1b2" * 6)
        fake_host = "/h" + "ome/alice/project/file.json"
        luhn_pan = "4111" + (" 1111" * 3)
        r, idx = _clean_fixture()
        r["note"] = f"{fake_tok} {fake_host} {luhn_pan}"
        bad = verify_against_external_source_index(audit_reports=[r], external_source_index=idx)
        self.assertFalse(bad["valid"])
        self.assertIn("secret_pattern_detected", bad["findings"])
        self.assertIn("host_path_leak", bad["findings"])
        self.assertIn("payment_card_pan_forbidden", bad["findings"])

        r_ok, idx_ok = _clean_fixture()
        r_ok["note"] = "2026-1229-1506-57"
        ok = verify_against_external_source_index(
            audit_reports=[r_ok], external_source_index=idx_ok
        )
        self.assertTrue(ok["valid"], ok["findings"])

    def test_render_markdown_demotions_escaping_and_fail_closed(self) -> None:
        r, idx = _clean_fixture()
        report = verify_against_external_source_index(
            audit_reports=[r],
            external_source_index=idx,
            baseline_evaluations=[
                {"criterion_id": "c-1", "status": "EVIDENCE_BOUND"},
            ],
        )
        custom = dict(report)
        custom["demotions"] = [
            {
                "criterion_id": "c-1|a\nb",
                "from_status": "EVIDENCE_BOUND",
                "to_status": "UNKNOWN",
                "reasons": ["file|missing", "pin\ndrift"],
            }
        ]
        m1 = render_external_source_index_verification_markdown(custom)
        m2 = render_external_source_index_verification_markdown(custom)
        self.assertEqual(m1["schema"], EXTERNAL_SOURCE_INDEX_MARKDOWN_SCHEMA)
        self.assertTrue(m1["valid"])
        self.assertEqual(m1["markdown_digest"], m2["markdown_digest"])
        self.assertEqual(m1["markdown"], m2["markdown"])
        self.assertIn("# External Source-Index Verification", m1["markdown"])
        self.assertIn("## Verified Evaluations", m1["markdown"])
        self.assertIn("## Demotions", m1["markdown"])
        self.assertIn("## Findings", m1["markdown"])
        self.assertIn(r"c-1\|a b", m1["markdown"])
        self.assertIn(r"file\|missing, pin drift", m1["markdown"])
        self.assertNotIn(r"\\|", m1["markdown"])
        self.assertEqual(m1["authority"], "advisory_only")
        self.assertIs(m1["grants_execution_authority"], False)
        self.assertIs(m1["self_authenticating_accepted"], False)
        self.assertIs(m1["task_level_promotion_allowed"], False)
        self.assertIs(m1["auto_import"], False)
        self.assertIs(m1["acceptance_granted"], False)
        self.assertEqual(m1["production_gate"], "HOLD")

        for bad_schema in ({}, {"schema": "wrong"}):
            with self.assertRaises(ValueError):
                render_external_source_index_verification_markdown(bad_schema)

        secret_val = "s" + "k-" + ("E" * 24)
        host_val = "/h" + "ome/eve/file"
        pan_val = "4111" + (" 1111" * 3)
        for bad_val, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, expected):
                render_external_source_index_verification_markdown(
                    dict(report, findings=[bad_val])
                )


if __name__ == "__main__":
    unittest.main()
