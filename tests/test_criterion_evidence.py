# SPDX-License-Identifier: Apache-2.0
"""Unit tests for standard/criterion_evidence.py (Atlas r6.54 Priority A)."""

from __future__ import annotations

import copy
import unittest

from standard.criterion_evidence import (
    CRITERION_EVIDENCE_SCHEMA,
    extract_criterion_evidence_gaps,
)

AS_OF = "2026-12-29T12:25:00Z"


def _criterion(
    cid: str,
    *,
    label: str = "P01",
    task_ref: str = "task-001",
    version: int = 1,
    description: str = "Synthetic criterion",
) -> dict:
    return {
        "criterion_id": cid,
        "task_ref": task_ref,
        "review_label": label,
        "version": version,
        "description": description,
    }


def _evidence(
    cid: str,
    *,
    version: int = 1,
    evidence_ref: str | None = "receipt:sha256:synthetic",
    evidence_sha256: str | None = "a" * 64,
    inventory: str | None = "inv-r654",
    source: str | None = "validation-attestation",
    observed_at: str | None = "2026-12-29T12:20:00Z",
    actor: str | None = "agent:producer",
    verifier_actor: str | None = "agent:independent-verifier",
) -> dict:
    return {
        "criterion_id": cid,
        "criterion_version": version,
        "evidence_ref": evidence_ref,
        "evidence_sha256": evidence_sha256,
        "inventory": inventory,
        "source": source,
        "observed_at": observed_at,
        "actor": actor,
        "verifier_actor": verifier_actor,
    }


class CriterionEvidenceGapTests(unittest.TestCase):
    def test_25_priority_cards_keep_missing_items_unknown(self) -> None:
        criteria = []
        evidence = []
        for idx, label in enumerate(("P01", "P02", "P03", "P04", "P05")):
            for sub in range(5):
                cid = f"crit-{label.lower()}-{sub}"
                criteria.append(_criterion(cid, label=label, task_ref=f"{label}-t{sub}"))
                if sub == 0:
                    evidence.append(_evidence(cid))

        res = extract_criterion_evidence_gaps(
            priority_scope="atlas-r654-p01-p05",
            as_of=AS_OF,
            criteria=criteria,
            evidence_records=evidence,
        )
        self.assertEqual(res["schema"], CRITERION_EVIDENCE_SCHEMA)
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertIs(res["valid"], False)
        self.assertEqual(res["counts"], {"total": 25, "evidence_bound": 5, "unknown": 20, "conflict": 0})
        self.assertEqual(len(res["missing_evidence_refs"]), 20)
        for label in ("P01", "P02", "P03", "P04", "P05"):
            self.assertEqual(
                res["priority_cards_summary"][label],
                {"total": 5, "evidence_bound": 1, "unknown": 4, "conflict": 0},
            )
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")
        self.assertTrue(res["report_digest"].startswith("sha256:"))

    def test_version_mismatch_and_incomplete_provenance_stay_unknown(self) -> None:
        c1 = _criterion("c-ver", version=2)
        c2 = _criterion("c-prov", version=1)
        res = extract_criterion_evidence_gaps(
            priority_scope="atlas-r654-check",
            as_of=AS_OF,
            criteria=[c1, c2],
            evidence_records=[
                _evidence("c-ver", version=1),
                _evidence("c-prov", inventory=None, observed_at="not-a-timestamp"),
            ],
        )
        self.assertEqual(res["status"], "UNKNOWN")
        by_id = {item["criterion_id"]: item for item in res["evaluations"]}
        self.assertEqual(by_id["c-ver"]["gap_codes"], ["GAP-CRIT-VERSION-MISMATCH"])
        self.assertEqual(by_id["c-prov"]["gap_codes"], ["GAP-CRIT-INCOMPLETE-PROVENANCE"])

    def test_missing_and_self_verifier_stay_unknown(self) -> None:
        c1 = _criterion("c-nover")
        c2 = _criterion("c-self")
        res = extract_criterion_evidence_gaps(
            priority_scope="atlas-r654-verifier",
            as_of=AS_OF,
            criteria=[c1, c2],
            evidence_records=[
                _evidence("c-nover", verifier_actor=None),
                _evidence("c-self", actor="agent:same", verifier_actor="agent:same"),
            ],
        )
        by_id = {item["criterion_id"]: item for item in res["evaluations"]}
        self.assertEqual(by_id["c-nover"]["gap_codes"], ["GAP-CRIT-MISSING-INDEPENDENT-VERIFIER"])
        self.assertEqual(by_id["c-self"]["gap_codes"], ["GAP-CRIT-SELF-VERIFIED"])

    def test_conflicting_evidence_preserves_both_records_and_fails(self) -> None:
        c1 = _criterion("c-conflict")
        e1 = _evidence("c-conflict", evidence_sha256="1" * 64)
        e2 = _evidence("c-conflict", evidence_sha256="2" * 64)
        res = extract_criterion_evidence_gaps(
            priority_scope="atlas-r654-conflict",
            as_of=AS_OF,
            criteria=[c1],
            evidence_records=[e1, e2],
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["counts"]["conflict"], 1)
        self.assertEqual(len(res["conflicts"]), 1)
        self.assertEqual(len(res["conflicts"][0]["records"]), 2)
        self.assertEqual(res["missing_evidence_refs"][0]["gap_codes"], ["GAP-CRIT-CONFLICTING-EVIDENCE"])

    def test_all_bound_subset_passes_but_keeps_acceptance_false(self) -> None:
        c1 = _criterion("c-ok")
        e1 = _evidence("c-ok")
        r1 = extract_criterion_evidence_gaps(
            priority_scope="atlas-r654-bound",
            as_of=AS_OF,
            criteria=[c1],
            evidence_records=[e1],
        )
        r2 = extract_criterion_evidence_gaps(
            priority_scope="atlas-r654-bound",
            as_of=AS_OF,
            criteria=[c1],
            evidence_records=[copy.deepcopy(e1), copy.deepcopy(e1)],
        )
        self.assertEqual(r1["status"], "PASS")
        self.assertIs(r1["valid"], True)
        self.assertEqual(r1["report_digest"], r2["report_digest"])
        self.assertIs(r1["acceptance_granted"], False)
        self.assertEqual(r1["production_gate"], "HOLD")

    def test_secret_and_host_path_leaks_fail_closed(self) -> None:
        fake_secret = "s" + "k-" + ("z" * 24)
        fake_path = "/ho" + "me/exampleuser/secret.json"
        with self.assertRaisesRegex(ValueError, "SECRET_LEAK_DETECTED"):
            extract_criterion_evidence_gaps(
                priority_scope="atlas-r654-sec",
                as_of=AS_OF,
                criteria=[_criterion("c-sec", description=fake_secret)],
            )
        with self.assertRaisesRegex(ValueError, "HOST_PATH_LEAK_DETECTED"):
            extract_criterion_evidence_gaps(
                priority_scope="atlas-r654-path",
                as_of=AS_OF,
                criteria=[_criterion("c-path")],
                evidence_records=[_evidence("c-path", source=fake_path)],
            )


if __name__ == "__main__":
    unittest.main()
