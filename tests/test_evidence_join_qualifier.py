# SPDX-License-Identifier: Apache-2.0
"""Tests for standard/evidence_join_qualifier.py (Atlas r6.58 item 2)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from criterion_evidence import audit_criterion_evidence_files
from evidence_join_qualifier import (
    EVIDENCE_JOIN_MARKDOWN_SCHEMA,
    EVIDENCE_JOIN_QUALIFIER_SCHEMA,
    qualify_evaluations_task_audit_join,
    render_evidence_join_qualification_markdown,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


def _base_report() -> dict[str, object]:
    return {
        "priority_scope": "atlas:r6.58:owner-p0",
        "task_audits": [
            {
                "task_ref": "owner/repo/t-01",
                "evidence_ref": "owner/repo/docs/evidence/t-01.json",
                "file_status": "VALID_JSON_BOUND",
                "file_sha256": SHA_A,
                "criteria_count": 1,
            },
            {
                "task_ref": "owner/repo/t-02",
                "evidence_ref": "owner/repo/docs/evidence/t-02.json",
                "file_status": "ABSENT_FILE",
                "file_sha256": None,
                "criteria_count": 1,
            },
        ],
        "evaluations": [
            {
                "criterion_id": "owner/repo/t-01#c1",
                "task_ref": "owner/repo/t-01",
                "review_label": "P01",
                "version": 2,
                "status": "EVIDENCE_BOUND",
                "gap_codes": [],
            },
            {
                "criterion_id": "owner/repo/t-02#c1",
                "task_ref": "owner/repo/t-02",
                "review_label": "P01",
                "version": 1,
                "status": "UNKNOWN",
                "gap_codes": ["GAP-CRIT-ABSENT-FILE"],
            },
        ],
    }


class EvidenceJoinQualifierTests(unittest.TestCase):
    def test_happy_path_exact_join_and_hold_envelope(self) -> None:
        res = qualify_evaluations_task_audit_join(
            audit_report=_base_report(),
            expected_scope="atlas:r6.58:owner-p0",
            expected_criterion_versions={
                "owner/repo/t-01#c1": 2,
                "owner/repo/t-02#c1": 1,
            },
            expected_file_digests={"owner/repo/t-01": f"sha256:{SHA_A}"},
            expected_unique_criteria=2,
        )
        self.assertEqual(res["schema"], EVIDENCE_JOIN_QUALIFIER_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["source_scope"], "atlas:r6.58:owner-p0")
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["extra_task_only_refs"], [])
        self.assertEqual(
            res["counts"],
            {
                "unique_criteria": 2,
                "evidence_bound": 1,
                "unknown": 1,
                "conflict": 0,
                "accepted": 0,
                "task_audits": 2,
                "extra_task_only_rows": 0,
            },
        )
        self.assertEqual(res["joined_rows"][0]["file_sha256"], f"sha256:{SHA_A}")
        self.assertRegex(res["report_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["task_level_promotion_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_end_to_end_integration_with_audit_criterion_evidence_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev_rel = "owner/repo/docs/evidence/t-01.json"
            ev_path = root / ev_rel
            ev_path.parent.mkdir(parents=True)
            ev_payload = {
                "criterion_id": "owner/repo/t-01#c1",
                "criterion_version": 1,
                "evidence_ref": ev_rel,
                "producer_actor": "agent:writer",
                "verifier_actor": "app/independent-validator",
                "source_commit": "1" * 40,
                "observed_at": "2026-12-29T12:00:00Z",
            }
            ev_bytes = json.dumps(ev_payload).encode("utf-8")
            ev_path.write_bytes(ev_bytes)
            ev_sha = hashlib.sha256(ev_bytes).hexdigest()

            audit = audit_criterion_evidence_files(
                priority_scope="atlas:r6.58:e2e",
                as_of="2026-12-29T12:05:00Z",
                criteria=[
                    {
                        "criterion_id": "owner/repo/t-01#c1",
                        "task_ref": "owner/repo/t-01",
                        "review_label": "P01",
                        "version": 1,
                        "description": "Synthetic criterion bound to JSON evidence.",
                    },
                    {
                        "criterion_id": "owner/repo/t-02#c1",
                        "task_ref": "owner/repo/t-02",
                        "review_label": "P01",
                        "version": 1,
                        "description": "Synthetic criterion with missing file.",
                    },
                ],
                task_evidence_refs={
                    "owner/repo/t-01": ev_rel,
                    "owner/repo/t-02": "owner/repo/docs/evidence/missing.json",
                },
                workspace_root=root,
            )
            res = qualify_evaluations_task_audit_join(
                audit_report=audit,
                expected_scope="atlas:r6.58:e2e",
                expected_criterion_versions={
                    "owner/repo/t-01#c1": 1,
                    "owner/repo/t-02#c1": 1,
                },
                expected_file_digests={"owner/repo/t-01": ev_sha},
                expected_unique_criteria=2,
            )
            self.assertTrue(res["valid"], res["findings"])
            self.assertEqual(res["status"], "QUALIFIED")
            self.assertEqual(res["counts"]["accepted"], 0)
            self.assertNotIn(tmp, json.dumps(res))
            self.assertEqual(res["production_gate"], "HOLD")

    def test_rejects_extra_task_only_row_and_count_mismatch(self) -> None:
        report = _base_report()
        report["task_audits"].append(
            {
                "task_ref": "owner/repo/t-extra",
                "evidence_ref": "owner/repo/docs/evidence/extra.json",
                "file_status": "ABSENT_FILE",
                "file_sha256": None,
                "criteria_count": 0,
            }
        )
        res = qualify_evaluations_task_audit_join(
            audit_report=report,
            expected_unique_criteria=3,
        )
        self.assertFalse(res["valid"])
        self.assertIn("extra_task_only_row", res["findings"])
        self.assertIn("unexpected_criterion_count", res["findings"])
        self.assertEqual(res["extra_task_only_refs"], ["owner/repo/t-extra"])

    def test_rejects_version_and_digest_mismatches_and_missing_bound_digest(self) -> None:
        report = _base_report()
        report["task_audits"][0]["file_sha256"] = None
        res = qualify_evaluations_task_audit_join(
            audit_report=report,
            expected_criterion_versions={
                "owner/repo/t-01#c1": 9,
                "owner/repo/t-02#c1": 1,
            },
            expected_file_digests={"owner/repo/t-01": SHA_B},
        )
        self.assertFalse(res["valid"])
        self.assertIn("criterion_version_mismatch", res["findings"])
        self.assertIn("bound_criterion_missing_file_digest", res["findings"])
        self.assertIn("file_digest_mismatch", res["findings"])

    def test_rejects_task_level_promotion_conflict_and_unauthorized_accepted(self) -> None:
        report = _base_report()
        report["task_audits"][1]["file_status"] = "VALID_JSON_BOUND"
        report["evaluations"].append(
            {
                "criterion_id": "owner/repo/t-01#c2",
                "task_ref": "owner/repo/t-01",
                "review_label": "P01",
                "version": 1,
                "status": "ACCEPTED",
            }
        )
        res = qualify_evaluations_task_audit_join(audit_report=report)
        self.assertFalse(res["valid"])
        self.assertIn("task_level_promotion_conflict", res["findings"])
        self.assertIn("unauthorized_acceptance_status", res["findings"])
        self.assertEqual(res["counts"]["accepted"], 0)

    def test_rejects_duplicates_unmatched_task_ref_and_scope_mismatch(self) -> None:
        report = _base_report()
        report["task_audits"].append(dict(report["task_audits"][0]))
        report["evaluations"].append(dict(report["evaluations"][0]))
        report["evaluations"].append(
            {
                "criterion_id": "owner/repo/t-orphan#c1",
                "task_ref": "owner/repo/t-orphan",
                "review_label": "P02",
                "version": 1,
                "status": "UNKNOWN",
            }
        )
        res = qualify_evaluations_task_audit_join(
            audit_report=report,
            expected_scope="atlas:other-scope",
        )
        self.assertFalse(res["valid"])
        self.assertIn("scope_mismatch", res["findings"])
        self.assertIn("duplicate_task_audit", res["findings"])
        self.assertIn("duplicate_criterion_id", res["findings"])
        self.assertIn("unmatched_evaluation_task_ref", res["findings"])

    def test_rejects_secret_host_path_and_luhn_pan_allows_non_luhn_id(self) -> None:
        fake_tok = "gh" + "p_" + ("A1b2" * 6)
        fake_host = "/h" + "ome/alice/project/file.json"
        luhn_pan = "4111" + (" 1111" * 3)
        bad_report = _base_report()
        bad_report["note"] = f"{fake_tok} {fake_host} {luhn_pan}"
        bad_res = qualify_evaluations_task_audit_join(audit_report=bad_report)
        self.assertFalse(bad_res["valid"])
        self.assertIn("secret_pattern_detected", bad_res["findings"])
        self.assertIn("host_path_leak", bad_res["findings"])
        self.assertIn("payment_card_pan_forbidden", bad_res["findings"])

        ok_report = _base_report()
        ok_report["note"] = "2026-1229-1506-57"
        ok_res = qualify_evaluations_task_audit_join(audit_report=ok_report)
        self.assertTrue(ok_res["valid"], ok_res["findings"])

    def test_render_markdown_deterministic_escaping_and_fail_closed(self) -> None:
        report = qualify_evaluations_task_audit_join(audit_report=_base_report())
        custom = dict(report)
        custom["joined_rows"] = [
            {
                **report["joined_rows"][0],
                "criterion_id": "owner/repo|c\n1",
                "gap_codes": ["gap|one", "gap\ntwo"],
            }
        ]
        m1 = render_evidence_join_qualification_markdown(custom)
        m2 = render_evidence_join_qualification_markdown(custom)
        self.assertEqual(m1["schema"], EVIDENCE_JOIN_MARKDOWN_SCHEMA)
        self.assertTrue(m1["valid"])
        self.assertEqual(m1["markdown_digest"], m2["markdown_digest"])
        self.assertEqual(m1["markdown"], m2["markdown"])
        self.assertIn("# Evidence Join Qualification", m1["markdown"])
        self.assertIn("## Joined Criteria", m1["markdown"])
        self.assertIn("## Extra Task-Only Refs", m1["markdown"])
        self.assertIn("## Findings", m1["markdown"])
        self.assertIn(r"owner/repo\|c 1", m1["markdown"])
        self.assertIn(r"gap\|one, gap two", m1["markdown"])
        self.assertNotIn(r"\\|", m1["markdown"])
        self.assertEqual(m1["authority"], "advisory_only")
        self.assertIs(m1["grants_execution_authority"], False)
        self.assertIs(m1["task_level_promotion_allowed"], False)
        self.assertIs(m1["auto_import"], False)
        self.assertIs(m1["acceptance_granted"], False)
        self.assertEqual(m1["production_gate"], "HOLD")

        for bad_schema in ({}, {"schema": "wrong"}):
            with self.assertRaises(ValueError):
                render_evidence_join_qualification_markdown(bad_schema)

        secret_val = "s" + "k-" + ("G" * 24)
        host_val = "/h" + "ome/grace/file"
        pan_val = "4111" + (" 1111" * 3)
        for bad_val, expected in (
            (secret_val, "secret_pattern_detected"),
            (host_val, "host_path_leak"),
            (pan_val, "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, expected):
                render_evidence_join_qualification_markdown(
                    dict(report, findings=[bad_val])
                )

    def test_rejects_task_criteria_count_mismatch(self) -> None:
        report = _base_report()
        report["task_audits"][0]["criteria_count"] = 5
        res = qualify_evaluations_task_audit_join(audit_report=report)
        self.assertFalse(res["valid"])
        self.assertIn("task_criteria_count_mismatch", res["findings"])


if __name__ == "__main__":
    unittest.main()
