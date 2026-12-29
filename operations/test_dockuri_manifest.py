# SPDX-License-Identifier: Apache-2.0
"""Tests for operations/dockuri.json read-only catalog manifest."""

from __future__ import annotations

import importlib.util
import inspect
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
MANIFEST_PATH = ROOT / "operations" / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:ghp_|github_pat_|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|PRIVATE KEY|bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _load_module_from_path(rel_path: str):
    if str(STANDARD_DIR) not in sys.path:
        sys.path.insert(0, str(STANDARD_DIR))
    path = ROOT / rel_path
    module_name = f"urg_manifest_{path.stem}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


class UrgDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-urg")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/urg")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 22)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-urg/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            self.assertEqual(op["outputSchema"]["type"], "object")
            self.assertIs(op["outputSchema"]["additionalProperties"], False)
            self.assertNotEqual(op["outputSchema"], {"type": "object"})

        by_id = {op["id"]: op for op in ops}
        agg = by_id["read_evidence_gaps"]
        self.assertEqual(agg["uri"], "proc://wellmanifest-urg/read-evidence-gaps/v1")
        self.assertIn("gap-reg-evidence-gaps-005", agg["tags"])
        props = agg["outputSchema"]["properties"]
        self.assertEqual(props["schema"]["const"], "wellmanifest.urg/evidence-gaps-readback/v1alpha1")
        self.assertIs(props["authority"]["const"], False)
        self.assertIs(props["auto_import"]["const"], False)
        self.assertIs(props["execution_allowed"]["const"], False)
        self.assertIs(props["acceptance_granted"]["const"], False)
        self.assertEqual(props["production_gate"]["const"], "HOLD")

        ext = by_id["extract_criterion_evidence_gaps"]
        self.assertEqual(ext["uri"], "proc://wellmanifest-urg/extract-criterion-evidence-gaps/v1")
        self.assertIn("atlas-r654-priority-a", ext["tags"])
        ext_props = ext["outputSchema"]["properties"]
        self.assertEqual(
            ext_props["schema"]["const"],
            "wellmanifest.urg/criterion-evidence-gaps/v1alpha1",
        )
        self.assertIs(ext_props["authority"]["const"], False)
        self.assertIs(ext_props["auto_import"]["const"], False)
        self.assertIs(ext_props["execution_allowed"]["const"], False)
        self.assertIs(ext_props["acceptance_granted"]["const"], False)
        self.assertEqual(ext_props["production_gate"]["const"], "HOLD")

        aud = by_id["audit_criterion_evidence_files"]
        self.assertEqual(aud["uri"], "proc://wellmanifest-urg/audit-criterion-evidence-files/v1")
        self.assertEqual(aud["effects"], ["read"])
        self.assertIn("atlas-r654-priority-a", aud["tags"])
        aud_props = aud["outputSchema"]["properties"]
        self.assertEqual(
            aud_props["schema"]["const"],
            "wellmanifest.urg/criterion-evidence-file-audit/v1alpha1",
        )
        self.assertIs(aud_props["authority"]["const"], False)
        self.assertIs(aud_props["auto_import"]["const"], False)
        self.assertIs(aud_props["execution_allowed"]["const"], False)
        self.assertIs(aud_props["acceptance_granted"]["const"], False)
        self.assertEqual(aud_props["production_gate"]["const"], "HOLD")

        pri = by_id["prioritize_planfile_text_gaps"]
        self.assertEqual(pri["uri"], "proc://wellmanifest-urg/prioritize-planfile-text-gaps/v1")
        self.assertEqual(pri["effects"], ["pure"])
        self.assertIn("atlas-r658", pri["tags"])
        pri_props = pri["outputSchema"]["properties"]
        self.assertEqual(
            pri_props["schema"]["const"],
            "wellmanifest.urg/planfile-gap-priority/v1alpha1",
        )
        self.assertEqual(pri_props["criteria_promoted"]["const"], 0)
        self.assertEqual(pri_props["authority"]["const"], "advisory_only")
        self.assertIs(pri_props["grants_execution_authority"]["const"], False)
        self.assertIs(pri_props["blanket_import_allowed"]["const"], False)
        self.assertIs(pri_props["auto_import"]["const"], False)
        self.assertIs(pri_props["acceptance_granted"]["const"], False)
        self.assertEqual(pri_props["production_gate"]["const"], "HOLD")

        join_op = by_id["qualify_evaluations_task_audit_join"]
        self.assertEqual(join_op["uri"], "proc://wellmanifest-urg/qualify-evidence-join/v1")
        self.assertEqual(join_op["effects"], ["pure"])
        self.assertIn("evidence-join", join_op["tags"])
        self.assertIn("atlas-r658", join_op["tags"])
        join_props = join_op["outputSchema"]["properties"]
        self.assertEqual(
            join_props["schema"]["const"],
            "wellmanifest.urg/evidence-join-qualification/v1alpha1",
        )
        self.assertEqual(join_props["authority"]["const"], "advisory_only")
        self.assertIs(join_props["grants_execution_authority"]["const"], False)
        self.assertIs(join_props["task_level_promotion_allowed"]["const"], False)
        self.assertIs(join_props["auto_import"]["const"], False)
        self.assertIs(join_props["acceptance_granted"]["const"], False)
        self.assertEqual(join_props["production_gate"]["const"], "HOLD")

        ext_idx = by_id["verify_against_external_source_index"]
        self.assertEqual(ext_idx["uri"], "proc://wellmanifest-urg/verify-external-source-index/v1")
        self.assertEqual(ext_idx["effects"], ["pure"])
        self.assertIn("external-source-index", ext_idx["tags"])
        self.assertIn("atlas-r660", ext_idx["tags"])
        ext_idx_props = ext_idx["outputSchema"]["properties"]
        self.assertEqual(
            ext_idx_props["schema"]["const"],
            "wellmanifest.urg/external-source-index-verification/v1alpha1",
        )
        self.assertEqual(ext_idx_props["authority"]["const"], "advisory_only")
        self.assertIs(ext_idx_props["grants_execution_authority"]["const"], False)
        self.assertIs(ext_idx_props["self_authenticating_accepted"]["const"], False)
        self.assertIs(ext_idx_props["task_level_promotion_allowed"]["const"], False)
        self.assertIs(ext_idx_props["auto_import"]["const"], False)
        self.assertIs(ext_idx_props["acceptance_granted"]["const"], False)
        self.assertEqual(ext_idx_props["production_gate"]["const"], "HOLD")

    def test_runtime_refs_resolve_to_callables_and_match_required_params(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("standard/"), rel_path)
            module = _load_module_from_path(rel_path)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            declared_props = set(op["inputSchema"]["properties"])
            required = set(op["inputSchema"]["required"])
            self.assertTrue(
                required.issubset(params),
                f"{op['id']} required params {sorted(required - params)} absent from {sorted(params)}",
            )
            self.assertTrue(
                declared_props.issubset(params),
                f"{op['id']} declared params {sorted(declared_props - params)} absent from {sorted(params)}",
            )

    def test_extract_criterion_evidence_gaps_synthetic_invocation(self) -> None:
        module = _load_module_from_path("standard/criterion_evidence.py")
        res = module.extract_criterion_evidence_gaps(
            priority_scope="atlas:r6.54:synthetic",
            as_of="2026-12-29T12:00:00Z",
            criteria=[
                {
                    "criterion_id": "owner/repo/t-01#c1",
                    "task_ref": "owner/repo/t-01",
                    "review_label": "P01",
                    "version": 1,
                    "description": "Synthetic criterion with no bound evidence.",
                }
            ],
            evidence_records=[],
        )
        self.assertEqual(res["schema"], "wellmanifest.urg/criterion-evidence-gaps/v1alpha1")
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertEqual(
            res["counts"],
            {"total": 1, "evidence_bound": 0, "unknown": 1, "conflict": 0},
        )
        self.assertIs(res["authority"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_audit_criterion_evidence_files_synthetic_invocation(self) -> None:
        module = _load_module_from_path("standard/criterion_evidence.py")
        with tempfile.TemporaryDirectory() as tmp:
            res = module.audit_criterion_evidence_files(
                priority_scope="atlas:r6.54:synthetic-file-audit",
                as_of="2026-12-29T12:00:00Z",
                criteria=[
                    {
                        "criterion_id": "owner/repo/t-01#c1",
                        "task_ref": "owner/repo/t-01",
                        "review_label": "P01",
                        "version": 1,
                        "description": "Synthetic criterion with missing file.",
                    }
                ],
                task_evidence_refs={"owner/repo/t-01": "owner/repo/docs/evidence/absent.json"},
                workspace_root=Path(tmp),
            )
            self.assertEqual(
                res["schema"],
                "wellmanifest.urg/criterion-evidence-file-audit/v1alpha1",
            )
            self.assertEqual(res["status"], "UNKNOWN")
            self.assertEqual(
                res["task_counts"]["by_file_status"],
                {"ABSENT_FILE": 1},
            )
            self.assertNotIn(tmp, json.dumps(res))
            self.assertIs(res["authority"], False)
            self.assertIs(res["acceptance_granted"], False)
            self.assertEqual(res["production_gate"], "HOLD")

    def test_prioritize_planfile_text_gaps_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(o for o in manifest["operations"] if o["id"] == "prioritize_planfile_text_gaps")
        module = _load_module_from_path("standard/planfile_gap_priority.py")
        res = module.prioritize_planfile_text_gaps(
            list_revision="r6.58:synthetic",
            live_verified_at="2026-12-29T14:47:54Z",
            gaps=[
                {
                    "task_id": "owner/repo/t-01",
                    "repo": "owner/repo",
                    "criterion_id": "owner/repo/t-01#c1",
                    "live_state_verified": True,
                    "source_ref": None,
                }
            ],
            superseded_lists=["r6.50:old"],
        )
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(res["schema"], "wellmanifest.urg/planfile-gap-priority/v1alpha1")
        self.assertEqual(res["status"], "READY_FOR_PROPOSAL")
        self.assertTrue(res["valid"])
        self.assertEqual(res["total_gaps"], 1)
        self.assertEqual(res["missing_source_ref_gaps"], 1)
        self.assertEqual(res["criteria_promoted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["blanket_import_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_qualify_evaluations_task_audit_join_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o for o in manifest["operations"] if o["id"] == "qualify_evaluations_task_audit_join"
        )
        module = _load_module_from_path("standard/evidence_join_qualifier.py")
        res = module.qualify_evaluations_task_audit_join(
            audit_report={
                "priority_scope": "atlas:r6.58:synthetic",
                "task_audits": [
                    {
                        "task_ref": "owner/repo/t-01",
                        "evidence_ref": "owner/repo/docs/evidence/t-01.json",
                        "file_status": "VALID_JSON_BOUND",
                        "file_sha256": "a" * 64,
                        "criteria_count": 1,
                    }
                ],
                "evaluations": [
                    {
                        "criterion_id": "owner/repo/t-01#c1",
                        "task_ref": "owner/repo/t-01",
                        "review_label": "P01",
                        "version": 1,
                        "status": "EVIDENCE_BOUND",
                        "gap_codes": [],
                    }
                ],
            }
        )
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/evidence-join-qualification/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["counts"]["accepted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["task_level_promotion_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_verify_against_external_source_index_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o for o in manifest["operations"] if o["id"] == "verify_against_external_source_index"
        )
        module = _load_module_from_path("standard/external_source_index_verifier.py")
        sha = "a" * 64
        res = module.verify_against_external_source_index(
            audit_reports=[
                {
                    "task_audits": [
                        {
                            "task_ref": "owner/repo/t-01",
                            "evidence_ref": "owner/repo/docs/evidence/t-01.json",
                            "file_status": "VALID_JSON_BOUND",
                            "file_sha256": sha,
                        }
                    ],
                    "evaluations": [
                        {
                            "criterion_id": "owner/repo/t-01#c1",
                            "task_ref": "owner/repo/t-01",
                            "version": 1,
                            "status": "EVIDENCE_BOUND",
                        }
                    ],
                }
            ],
            external_source_index={
                "owner/repo/t-01#c1": {
                    "task_ref": "owner/repo/t-01",
                    "version": 1,
                    "evidence_ref": "owner/repo/docs/evidence/t-01.json",
                    "file_sha256": sha,
                    "independent_verifier_verified": True,
                }
            },
            expected_unique_criteria=1,
        )
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/external-source-index-verification/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "VERIFIED")
        self.assertEqual(res["counts"]["accepted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["self_authenticating_accepted"], False)
        self.assertIs(res["task_level_promotion_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_resolve_text_gap_sources_synthetic_invocation(self) -> None:
        import hashlib

        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o for o in manifest["operations"] if o["id"] == "resolve_text_gap_sources"
        )
        module = _load_module_from_path("standard/text_gap_source_resolver.py")
        text = "Exact synthetic criterion."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        res = module.resolve_text_gap_sources(
            gaps=[
                {
                    "repo": "example/pkg",
                    "task_ref": "example/pkg/t-01",
                    "card_id": "PLF-001",
                    "card_status": "done",
                    "criterion_id": f"example/pkg/t-01#c:{digest[:16]}",
                    "version": 1,
                    "candidate_text": text,
                    "criterion_sha256": digest,
                    "source_ref": "example/pkg/docs/evidence/PR-1.json",
                    "source_file_exists": True,
                    "source_file_contains_criterion": True,
                }
            ]
        )
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/text-gap-source-resolution/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "RESOLVED_ADVISORY")
        self.assertEqual(res["counts"]["promoted_criteria"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["auto_reopen_done_cards"], False)
        self.assertIs(res["blanket_import_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")
        self.assertEqual(res["promotes_criteria"], 0)

    def test_render_text_gap_source_resolution_markdown_synthetic_invocation(self) -> None:
        import hashlib

        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_text_gap_source_resolution_markdown"
        )
        module = _load_module_from_path("standard/text_gap_source_resolver.py")
        text = "Exact synthetic criterion."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        report = module.resolve_text_gap_sources(
            gaps=[
                {
                    "repo": "example/pkg",
                    "task_ref": "example/pkg/t-01",
                    "card_id": "PLF-001",
                    "card_status": "done",
                    "criterion_id": f"example/pkg/t-01#c:{digest[:16]}",
                    "version": 1,
                    "candidate_text": text,
                    "criterion_sha256": digest,
                    "source_ref": "example/pkg/docs/evidence/PR-1.json",
                    "source_file_exists": True,
                    "source_file_contains_criterion": True,
                }
            ]
        )
        res = module.render_text_gap_source_resolution_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "RESOLVED_ADVISORY")
        self.assertEqual(res["report_digest"], report["report_digest"])
        self.assertIn("# Text-Gap Source Resolution", res["markdown"])
        self.assertIn("## Cards", res["markdown"])
        self.assertIn("## Gap Entries", res["markdown"])
        self.assertEqual(res, module.render_text_gap_source_resolution_markdown(report))
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["auto_reopen_done_cards"], False)
        self.assertIs(res["blanket_import_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")
        self.assertEqual(res["promotes_criteria"], 0)

        with self.assertRaises(ValueError):
            module.render_text_gap_source_resolution_markdown({"schema": "invalid"})

    def test_render_external_source_index_verification_markdown_synthetic_invocation(
        self,
    ) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_external_source_index_verification_markdown"
        )
        module = _load_module_from_path("standard/external_source_index_verifier.py")
        sha1 = "1" * 64
        report = module.verify_against_external_source_index(
            audit_reports=[
                {
                    "task_audits": [
                        {
                            "task_ref": "o/r/t-1",
                            "evidence_ref": "o/r/docs/e1.json",
                            "file_status": "VALID_JSON_BOUND",
                            "file_sha256": sha1,
                        }
                    ],
                    "evaluations": [
                        {
                            "criterion_id": "c-1",
                            "task_ref": "o/r/t-1",
                            "version": 1,
                            "status": "EVIDENCE_BOUND",
                            "evidence_refs": ["o/r/docs/e1.json"],
                        }
                    ],
                }
            ],
            external_source_index={
                "c-1": {
                    "task_ref": "o/r/t-1",
                    "version": 1,
                    "evidence_ref": "o/r/docs/e1.json",
                    "file_sha256": sha1,
                    "independent_verifier_verified": True,
                }
            },
            expected_unique_criteria=1,
        )
        res = module.render_external_source_index_verification_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "VERIFIED")
        self.assertEqual(res["report_digest"], report["report_digest"])
        self.assertIn("# External Source-Index Verification", res["markdown"])
        self.assertIn("## Verified Evaluations", res["markdown"])
        self.assertIn("## Demotions", res["markdown"])
        self.assertEqual(
            res, module.render_external_source_index_verification_markdown(report)
        )
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["self_authenticating_accepted"], False)
        self.assertIs(res["task_level_promotion_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            module.render_external_source_index_verification_markdown(
                {"schema": "invalid"}
            )

    def test_render_evidence_join_qualification_markdown_synthetic_invocation(
        self,
    ) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_evidence_join_qualification_markdown"
        )
        module = _load_module_from_path("standard/evidence_join_qualifier.py")
        sha = "a" * 64
        report = module.qualify_evaluations_task_audit_join(
            audit_report={
                "priority_scope": "atlas:smoke",
                "task_audits": [
                    {
                        "task_ref": "o/r/t-01",
                        "evidence_ref": "o/r/docs/e1.json",
                        "file_status": "VALID_JSON_BOUND",
                        "file_sha256": sha,
                        "criteria_count": 1,
                    }
                ],
                "evaluations": [
                    {
                        "criterion_id": "o/r/t-01#c1",
                        "task_ref": "o/r/t-01",
                        "review_label": "P01",
                        "version": 1,
                        "status": "EVIDENCE_BOUND",
                    }
                ],
            },
            expected_scope="atlas:smoke",
            expected_unique_criteria=1,
        )
        res = module.render_evidence_join_qualification_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/evidence-join-qualification-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "QUALIFIED")
        self.assertEqual(res["report_digest"], report["report_digest"])
        self.assertIn("# Evidence Join Qualification", res["markdown"])
        self.assertIn("## Joined Criteria", res["markdown"])
        self.assertEqual(res, module.render_evidence_join_qualification_markdown(report))
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["task_level_promotion_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            module.render_evidence_join_qualification_markdown({"schema": "invalid"})

    def test_render_planfile_gap_priority_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_planfile_gap_priority_markdown"
        )
        module = _load_module_from_path("standard/planfile_gap_priority.py")
        report = module.prioritize_planfile_text_gaps(
            list_revision="r664-smoke",
            live_verified_at="2026-12-29T17:00:00Z",
            gaps=[
                {
                    "task_id": "re-01",
                    "repo": "semcod/planfile",
                    "criterion_id": "re-01#ac-01",
                    "live_state_verified": True,
                    "source_ref": None,
                }
            ],
            superseded_lists=["r655-45"],
        )
        res = module.render_planfile_gap_priority_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "READY_FOR_PROPOSAL")
        self.assertEqual(res["report_digest"], report["report_digest"])
        self.assertIn("# Planfile Gap Priority", res["markdown"])
        self.assertIn("## Priority Clusters", res["markdown"])
        self.assertEqual(res, module.render_planfile_gap_priority_markdown(report))
        self.assertEqual(res["criteria_promoted"], 0)
        self.assertEqual(res["authority"], "advisory_only")
        self.assertIs(res["grants_execution_authority"], False)
        self.assertIs(res["blanket_import_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            module.render_planfile_gap_priority_markdown({"schema": "invalid"})

    def test_render_evidence_gaps_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_evidence_gaps_markdown"
        )
        module = _load_module_from_path("standard/evidence_readback.py")
        report = module.aggregate_evidence_gaps(
            scope="scope://github.com/wellmanifest/urg",
            as_of="2026-12-29T18:00:00Z",
            planfile_journals=[
                {
                    "ticket_id": "ticket-001",
                    "sha256": "a" * 64,
                    "status": "DONE",
                    "observed_at": "2026-12-29T18:00:00Z",
                    "complete": True,
                }
            ],
        )
        res = module.render_evidence_gaps_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["readback_digest"], report["readback_digest"])
        self.assertIn("# Evidence Gaps Readback", res["markdown"])
        self.assertIn("## Coverage", res["markdown"])
        self.assertEqual(res, module.render_evidence_gaps_markdown(report))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            module.render_evidence_gaps_markdown({"schema": "invalid"})

    def test_render_criterion_evidence_file_audit_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_criterion_evidence_file_audit_markdown"
        )
        module = _load_module_from_path("standard/criterion_evidence.py")
        with tempfile.TemporaryDirectory() as tmp:
            report = module.audit_criterion_evidence_files(
                priority_scope="atlas:r665:smoke",
                as_of="2026-12-29T18:00:00Z",
                criteria=[
                    {
                        "criterion_id": "owner/repo/t-01#c1",
                        "task_ref": "owner/repo/t-01",
                        "review_label": "P01",
                        "version": 1,
                        "description": "Synthetic criterion.",
                    }
                ],
                task_evidence_refs={"owner/repo/t-01": "owner/repo/absent.json"},
                workspace_root=Path(tmp),
            )
        res = module.render_criterion_evidence_file_audit_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertEqual(res["report_digest"], report["report_digest"])
        self.assertIn("# Criterion Evidence File Audit", res["markdown"])
        self.assertIn("## Task Audits", res["markdown"])
        self.assertEqual(res, module.render_criterion_evidence_file_audit_markdown(report))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            module.render_criterion_evidence_file_audit_markdown({"schema": "invalid"})

    def test_render_criterion_evidence_gaps_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_criterion_evidence_gaps_markdown"
        )
        module = _load_module_from_path("standard/criterion_evidence.py")
        report = module.extract_criterion_evidence_gaps(
            priority_scope="atlas:r666:smoke",
            as_of="2026-12-29T18:30:00Z",
            criteria=[
                {
                    "criterion_id": "owner/repo/t-01#c1",
                    "task_ref": "owner/repo/t-01",
                    "review_label": "P01",
                    "version": 1,
                    "description": "Synthetic criterion.",
                }
            ],
            evidence_records=[],
        )
        res = module.render_criterion_evidence_gaps_markdown(report)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertEqual(res["report_digest"], report["report_digest"])
        self.assertIn("# Criterion Evidence Gaps", res["markdown"])
        self.assertIn("## Evaluations", res["markdown"])
        self.assertIn("## Missing Evidence Refs", res["markdown"])
        self.assertIn("## Conflicts", res["markdown"])
        self.assertEqual(res, module.render_criterion_evidence_gaps_markdown(report))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            module.render_criterion_evidence_gaps_markdown({"schema": "invalid"})

    def test_render_lifecycle_summary_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_lifecycle_summary_markdown"
        )
        lifecycle_mod = _load_module_from_path("standard/lifecycle.py")
        urg_mod = _load_module_from_path("standard/reference.py")
        md_mod = _load_module_from_path("standard/lifecycle_markdown.py")
        gap = json.loads((ROOT / "examples" / "gap.json").read_text(encoding="utf-8"))
        obs = json.loads((ROOT / "examples" / "evidence.json").read_text(encoding="utf-8"))
        sensor = obs["source"]
        t = "urt:v1:instant:2026-12-24T{}Z"
        a_res = urg_mod.assess(gap, [obs], as_of=t.format("11:30:00"), accepted_sources=[sensor])
        events = [
            {
                "id": "urn:example:tx:1",
                "gap": gap["id"],
                "event": "opened",
                "recorded_at": t.format("09:05:00"),
                "as_of": t.format("09:05:00"),
                "source_revision": "git:1",
                "actor": "urn:example:actor:writer",
                "verifier": "urn:example:actor:reviewer",
                "assessment_digest": None,
            },
            {
                "id": "urn:example:tx:2",
                "gap": gap["id"],
                "event": "resolved",
                "recorded_at": t.format("11:35:00"),
                "as_of": t.format("11:30:00"),
                "source_revision": "git:2",
                "actor": "urn:example:actor:writer",
                "verifier": "urn:example:actor:reviewer",
                "assessment_digest": urg_mod.digest(a_res),
            },
        ]
        summary = lifecycle_mod.verify_lifecycle_history(
            [gap], [obs], events, accepted_sources=[sensor]
        )
        res = md_mod.render_lifecycle_summary_markdown(summary)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/lifecycle-summary-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["current_state"], "resolved")
        self.assertIn("# URG Gap Lifecycle Summary", res["markdown"])
        self.assertEqual(res, md_mod.render_lifecycle_summary_markdown(summary))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            md_mod.render_lifecycle_summary_markdown({"schema": "invalid"})

    def test_render_gap_assessment_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_gap_assessment_markdown"
        )
        urg_mod = _load_module_from_path("standard/reference.py")
        md_mod = _load_module_from_path("standard/assessment_markdown.py")
        gap = json.loads((ROOT / "examples" / "gap.json").read_text(encoding="utf-8"))
        obs = json.loads((ROOT / "examples" / "evidence.json").read_text(encoding="utf-8"))
        sensor = obs["source"]
        a_res = urg_mod.assess(
            gap,
            [obs],
            as_of="urt:v1:instant:2026-12-24T11:30:00Z",
            accepted_sources=[sensor],
        )
        res = md_mod.render_gap_assessment_markdown(a_res)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/assessment-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["state"], "resolved")
        self.assertIn("# URG Gap Assessment", res["markdown"])
        self.assertEqual(res, md_mod.render_gap_assessment_markdown(a_res))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            md_mod.render_gap_assessment_markdown({"schema": "invalid"})
        bad_path = {**a_res, "gap": "/h" + "ome/alice/private"}
        with self.assertRaisesRegex(ValueError, "host_path_leak"):
            md_mod.render_gap_assessment_markdown(bad_path)

    def test_render_gap_definition_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_gap_definition_markdown"
        )
        md_mod = _load_module_from_path("standard/gap_markdown.py")
        gap = json.loads((ROOT / "examples" / "gap.json").read_text(encoding="utf-8"))
        res = md_mod.render_gap_definition_markdown(gap)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/gap-definition-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["gap_id"], gap["id"])
        self.assertIn("# URG Gap Definition", res["markdown"])
        self.assertEqual(res, md_mod.render_gap_definition_markdown(gap))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            md_mod.render_gap_definition_markdown({"schema": "invalid"})
        bad_path = {**gap, "scope": "/h" + "ome/alice/private"}
        with self.assertRaisesRegex(ValueError, "host_path_leak"):
            md_mod.render_gap_definition_markdown(bad_path)

    def test_render_evidence_record_markdown_synthetic_invocation(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        op = next(
            o
            for o in manifest["operations"]
            if o["id"] == "render_evidence_record_markdown"
        )
        _load_module_from_path("standard/reference.py")
        _load_module_from_path("standard/assessment_markdown.py")
        md_mod = _load_module_from_path("standard/evidence_markdown.py")
        ev = json.loads((ROOT / "examples" / "evidence.json").read_text(encoding="utf-8"))
        res = md_mod.render_evidence_record_markdown(ev)
        self.assertEqual(set(res.keys()), set(op["outputSchema"]["required"]))
        self.assertEqual(
            res["schema"],
            "wellmanifest.urg/evidence-record-markdown/v1alpha1",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["evidence_id"], ev["id"])
        self.assertEqual(res["outcome"], "observed")
        self.assertIn("# URG Evidence Record", res["markdown"])
        self.assertEqual(res, md_mod.render_evidence_record_markdown(ev))
        self.assertIs(res["authority"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        with self.assertRaises(ValueError):
            md_mod.render_evidence_record_markdown({"schema": "invalid"})
        bad_path = {**ev, "frame": "/h" + "ome/alice/private"}
        with self.assertRaisesRegex(ValueError, "host_path_leak"):
            md_mod.render_evidence_record_markdown(bad_path)

    def test_first_four_closed_output_schemas_match_live_invocations(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        ref = _load_module_from_path("standard/reference.py")
        lc = _load_module_from_path("standard/lifecycle.py")

        gap = json.loads((ROOT / "examples" / "gap.json").read_text(encoding="utf-8"))
        ev = json.loads((ROOT / "examples" / "evidence.json").read_text(encoding="utf-8"))
        as_of = "urt:v1:instant:2026-12-24T12:00:00Z"

        res_gap = ref.validate_gap(gap)
        self.assertEqual(set(res_gap.keys()), set(by_id["validate_gap"]["outputSchema"]["required"]))

        res_assess = ref.assess(gap, [ev], as_of=as_of, accepted_sources=[ev["source"]])
        self.assertEqual(set(res_assess.keys()), set(by_id["assess_gap"]["outputSchema"]["required"]))

        res_replay = ref.replay([gap], [ev], as_of=as_of, accepted_sources=[ev["source"]])
        self.assertEqual(set(res_replay.keys()), set(by_id["replay_gap_history"]["outputSchema"]["required"]))
        self.assertEqual(
            set(res_replay["assessment"].keys()),
            set(by_id["replay_gap_history"]["outputSchema"]["properties"]["assessment"]["required"]),
        )
        for rev in res_replay["reviews"]:
            self.assertEqual(
                set(rev.keys()),
                set(by_id["replay_gap_history"]["outputSchema"]["properties"]["reviews"]["items"]["required"]),
            )

        transition = {
            "id": "urn:uritime:event:lc-001",
            "gap": gap["id"],
            "event": "opened",
            "recorded_at": as_of,
            "as_of": as_of,
            "source_revision": "0" * 40,
            "actor": "urn:example:agent:builder",
            "verifier": "urn:example:agent:verifier",
            "assessment_digest": None,
        }
        res_lc = lc.verify_lifecycle_history(
            [gap],
            [ev],
            [transition],
            accepted_sources=[ev["source"]],
        )
        self.assertEqual(
            set(res_lc.keys()),
            set(by_id["verify_lifecycle_history"]["outputSchema"]["required"]),
        )


if __name__ == "__main__":
    unittest.main()
