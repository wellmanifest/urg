# SPDX-License-Identifier: Apache-2.0
"""Unit tests for standard/criterion_evidence.py (Atlas r6.54 Priority A)."""

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from standard.criterion_evidence import (
    CRITERION_EVIDENCE_FILE_AUDIT_MARKDOWN_SCHEMA,
    CRITERION_EVIDENCE_FILE_AUDIT_SCHEMA,
    CRITERION_EVIDENCE_GAPS_MARKDOWN_SCHEMA,
    CRITERION_EVIDENCE_SCHEMA,
    audit_criterion_evidence_files,
    extract_criterion_evidence_gaps,
    render_criterion_evidence_file_audit_markdown,
    render_criterion_evidence_gaps_markdown,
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

    def test_file_audit_missing_absent_non_json_and_bound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            readme = root / "owner/repo/README.md"
            readme.parent.mkdir(parents=True)
            readme.write_text("# Demo\n", encoding="utf-8")

            ev_path = root / "owner/repo/docs/evidence/ok.json"
            ev_path.parent.mkdir(parents=True)
            payload = {
                "evidence_records": [
                    {
                        "criterion_id": "c-bound",
                        "criterion_version": 1,
                        "inventory": "inv:r618",
                        "source": "repo://owner/repo/docs/evidence/ok.json",
                        "observed_at": AS_OF,
                        "actor": "agent:author",
                        "verifier_actor": "agent:independent-verifier",
                    }
                ]
            }
            ev_path.write_text(json.dumps(payload), encoding="utf-8")

            res = audit_criterion_evidence_files(
                priority_scope="atlas-r654-file-audit",
                as_of=AS_OF,
                criteria=[
                    _criterion("c-miss", task_ref="owner/repo/t-miss"),
                    _criterion("c-abs", task_ref="owner/repo/t-abs"),
                    _criterion("c-nonjson", task_ref="owner/repo/t-md"),
                    _criterion("c-bound", task_ref="owner/repo/t-ok"),
                ],
                task_evidence_refs={
                    "owner/repo/t-miss": None,
                    "owner/repo/t-abs": "github.com/owner/repo/docs/evidence/missing.json",
                    "owner/repo/t-md": "github.com/owner/repo/README.md",
                    "owner/repo/t-ok": "github.com/owner/repo/docs/evidence/ok.json",
                },
                workspace_root=root,
            )
            self.assertEqual(res["schema"], CRITERION_EVIDENCE_FILE_AUDIT_SCHEMA)
            self.assertEqual(res["status"], "UNKNOWN")
            self.assertIs(res["valid"], False)
            self.assertEqual(
                res["counts"],
                {"total": 4, "evidence_bound": 1, "unknown": 3, "conflict": 0},
            )
            self.assertEqual(
                res["task_counts"]["by_file_status"],
                {
                    "ABSENT_FILE": 1,
                    "MISSING_REF": 1,
                    "NON_JSON_EVIDENCE": 1,
                    "VALID_JSON_BOUND": 1,
                },
            )
            self.assertNotIn(str(root), json.dumps(res))
            self.assertIs(res["authority"], False)
            self.assertIs(res["auto_import"], False)
            self.assertIs(res["execution_allowed"], False)
            self.assertIs(res["acceptance_granted"], False)
            self.assertEqual(res["production_gate"], "HOLD")

            bound_only = audit_criterion_evidence_files(
                priority_scope="atlas-r654-bound-only",
                as_of=AS_OF,
                criteria=[_criterion("c-bound", task_ref="owner/repo/t-ok")],
                task_evidence_refs={"owner/repo/t-ok": "owner/repo/docs/evidence/ok.json"},
                workspace_root=root,
            )
            self.assertEqual(bound_only["status"], "PASS")
            self.assertIs(bound_only["valid"], True)
            self.assertIs(bound_only["acceptance_granted"], False)
            self.assertEqual(bound_only["production_gate"], "HOLD")

    def test_file_audit_rejects_traversal_symlink_oversize_invalid_json_and_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "owner/repo/real.json"
            target.parent.mkdir(parents=True)
            target.write_text("{}", encoding="utf-8")

            sym = root / "owner/repo/sym.json"
            sym.symlink_to(target)

            big = root / "owner/repo/big.json"
            big.write_text("{" + " " * 256 + "}", encoding="utf-8")

            dup = root / "owner/repo/dup.json"
            dup.write_text('{"a": 1, "a": 2}', encoding="utf-8")

            bad_hyg = root / "owner/repo/leak.json"
            fake_path = "/ho" + "me/exampleuser/secret.json"
            bad_hyg.write_text(json.dumps({"source": fake_path}), encoding="utf-8")

            res = audit_criterion_evidence_files(
                priority_scope="atlas-r654-fail-closed",
                as_of=AS_OF,
                criteria=[
                    _criterion("c-trav", task_ref="t-trav"),
                    _criterion("c-abs", task_ref="t-abs"),
                    _criterion("c-sym", task_ref="t-sym"),
                    _criterion("c-big", task_ref="t-big"),
                    _criterion("c-dup", task_ref="t-dup"),
                    _criterion("c-leak", task_ref="t-leak"),
                ],
                task_evidence_refs={
                    "t-trav": "../escape.json",
                    "t-abs": "/etc/passwd",
                    "t-sym": "owner/repo/sym.json",
                    "t-big": "owner/repo/big.json",
                    "t-dup": "owner/repo/dup.json",
                    "t-leak": "owner/repo/leak.json",
                },
                workspace_root=root,
                max_file_bytes=64,
            )
            self.assertEqual(res["status"], "FAIL")
            by_task = {ta["task_ref"]: ta["file_status"] for ta in res["task_audits"]}
            self.assertEqual(by_task["t-trav"], "PATH_TRAVERSAL_FORBIDDEN")
            self.assertEqual(by_task["t-abs"], "PATH_TRAVERSAL_FORBIDDEN")
            self.assertEqual(by_task["t-sym"], "SYMLINK_FORBIDDEN")
            self.assertEqual(by_task["t-big"], "FILE_TOO_LARGE")
            self.assertEqual(by_task["t-dup"], "INVALID_JSON")
            self.assertEqual(by_task["t-leak"], "HYGIENE_VIOLATION")
            self.assertNotIn(fake_path, json.dumps(res))

    def test_file_audit_detects_digest_mismatch_and_incomplete_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_mis = root / "owner/repo/mis.json"
            p_mis.parent.mkdir(parents=True)
            p_mis.write_text(
                json.dumps({
                    "evidence_records": [
                        {
                            "criterion_id": "c-mis",
                            "criterion_version": 1,
                            "evidence_sha256": "0" * 64,
                            "inventory": "inv:r618",
                            "source": "repo://owner/repo/mis.json",
                            "observed_at": AS_OF,
                            "actor": "agent:author",
                            "verifier_actor": "agent:verifier",
                        }
                    ]
                }),
                encoding="utf-8",
            )
            p_inc = root / "owner/repo/inc.json"
            inc_bytes = json.dumps({"criterion_id": "c-inc", "criterion_version": 1}).encode("utf-8")
            p_inc.write_bytes(inc_bytes)
            expected_sha = hashlib.sha256(inc_bytes).hexdigest()

            res = audit_criterion_evidence_files(
                priority_scope="atlas-r654-digest-inc",
                as_of=AS_OF,
                criteria=[
                    _criterion("c-mis", task_ref="t-mis"),
                    _criterion("c-inc", task_ref="t-inc"),
                ],
                task_evidence_refs={
                    "t-mis": "owner/repo/mis.json",
                    "t-inc": "owner/repo/inc.json",
                },
                workspace_root=root,
            )
            self.assertEqual(res["status"], "UNKNOWN")
            by_id = {e["criterion_id"]: e for e in res["evaluations"]}
            self.assertIn("GAP-CRIT-DIGEST-MISMATCH", by_id["c-mis"]["gap_codes"])
            self.assertIn("GAP-CRIT-INCOMPLETE-PROVENANCE", by_id["c-inc"]["gap_codes"])
            by_task = {ta["task_ref"]: ta for ta in res["task_audits"]}
            self.assertEqual(by_task["t-inc"]["file_status"], "UNVERSIONED_OR_INCOMPLETE_EVIDENCE")
            self.assertEqual(by_task["t-inc"]["file_sha256"], expected_sha)

    def test_render_criterion_evidence_file_audit_markdown_deterministic_and_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = audit_criterion_evidence_files(
                priority_scope="atlas-r665-md",
                as_of=AS_OF,
                criteria=[_criterion("c-1", task_ref="t-1")],
                task_evidence_refs={"t-1": "owner/repo/absent.json"},
                workspace_root=Path(tmp),
            )
        rendered = render_criterion_evidence_file_audit_markdown(res)
        self.assertEqual(rendered, render_criterion_evidence_file_audit_markdown(res))
        self.assertEqual(rendered["schema"], CRITERION_EVIDENCE_FILE_AUDIT_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["status"], "UNKNOWN")
        self.assertEqual(rendered["report_digest"], res["report_digest"])
        self.assertTrue(str(rendered["markdown_digest"]).startswith("sha256:"))
        self.assertIs(rendered["authority"], False)
        self.assertIs(rendered["auto_import"], False)
        self.assertIs(rendered["execution_allowed"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")
        md = rendered["markdown"]
        self.assertIn("# Criterion Evidence File Audit", md)
        self.assertIn("## Task Audits", md)
        self.assertIn("## Missing Evidence Refs", md)
        self.assertIn("## Conflicts", md)

        escaped = render_criterion_evidence_file_audit_markdown(
            {**res, "priority_scope": "scope|pipe\nbreak"}
        )
        self.assertIn(r"scope\|pipe break", escaped["markdown"])

        for bad in (
            None,
            {"schema": "wrong/v1"},
            {**res, "production_gate": "GO"},
            {**res, "priority_scope": "s" + "k-" + ("A" * 24)},
            {**res, "priority_scope": "/h" + "ome/alice/urg"},
        ):
            with self.assertRaises(ValueError):
                render_criterion_evidence_file_audit_markdown(bad)  # type: ignore[arg-type]

    def test_render_criterion_evidence_gaps_markdown_deterministic_and_fail_closed(
        self,
    ) -> None:
        res = extract_criterion_evidence_gaps(
            priority_scope="atlas-r666-gaps-md",
            as_of=AS_OF,
            criteria=[_criterion("c-1", task_ref="t-1")],
            evidence_records=[],
        )
        rendered = render_criterion_evidence_gaps_markdown(res)
        self.assertEqual(rendered, render_criterion_evidence_gaps_markdown(res))
        self.assertEqual(rendered["schema"], CRITERION_EVIDENCE_GAPS_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["status"], "UNKNOWN")
        self.assertEqual(rendered["report_digest"], res["report_digest"])
        self.assertTrue(str(rendered["markdown_digest"]).startswith("sha256:"))
        self.assertIs(rendered["authority"], False)
        self.assertIs(rendered["auto_import"], False)
        self.assertIs(rendered["execution_allowed"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")
        md = rendered["markdown"]
        self.assertIn("# Criterion Evidence Gaps", md)
        self.assertIn("## Evaluations", md)
        self.assertIn("## Missing Evidence Refs", md)
        self.assertIn("## Conflicts", md)

        escaped = render_criterion_evidence_gaps_markdown(
            {**res, "priority_scope": "scope|pipe\nbreak"}
        )
        self.assertIn(r"scope\|pipe break", escaped["markdown"])

        for bad in (
            None,
            {"schema": "wrong/v1"},
            {**res, "production_gate": "GO"},
            {**res, "priority_scope": "s" + "k-" + ("A" * 24)},
            {**res, "priority_scope": "/h" + "ome/alice/urg"},
        ):
            with self.assertRaises(ValueError):
                render_criterion_evidence_gaps_markdown(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
