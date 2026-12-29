"""Tests for URG lifecycle transition binding (urg-lifecycle-01, SPEC Section 7)."""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))

import lifecycle
import reference as urg

ACTOR = "urn:example:actor:writer"
VERIFIER = "urn:example:actor:reviewer"
T = "urt:v1:instant:2026-12-24T{}Z"


def load_example(name: str) -> dict:
    return json.loads((ROOT / "examples" / f"{name}.json").read_text(encoding="utf-8"))


def dec(value: str) -> dict:
    return {"type": "decimal", "value": value}


class LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gap = load_example("gap")
        self.obs = load_example("evidence")
        self.sensor = self.obs["source"]
        self.conflict_obs = {
            **copy.deepcopy(self.obs),
            "id": "urn:example:observation:2",
            "known_at": T.format("13:00:00"),
            "value": dec("13"),
        }
        self.gap_rev2 = {
            **copy.deepcopy(self.gap),
            "revision": 2,
            "previous": urg.digest(self.gap),
            "recorded_at": T.format("14:00:00"),
            "expected_evidence": "Re-measured diameter at 21C.",
            "conditions": {"temperature_c": dec("21")},
        }
        self.obs_rev2 = {
            **copy.deepcopy(self.obs),
            "id": "urn:example:observation:3",
            "known_at": T.format("14:30:00"),
            "conditions": {"temperature_c": dec("21")},
            "value": dec("12.6"),
        }

    def _transition(
        self,
        tid: str,
        event: str,
        recorded_at: str,
        as_of: str,
        assessment_digest: str | None,
        *,
        gap_id: str | None = None,
        actor: str = ACTOR,
        verifier: str = VERIFIER,
        source_revision: str = "git:deadbeef",
    ) -> dict:
        return {
            "id": tid,
            "gap": gap_id or self.gap["id"],
            "event": event,
            "recorded_at": recorded_at,
            "as_of": as_of,
            "source_revision": source_revision,
            "actor": actor,
            "verifier": verifier,
            "assessment_digest": assessment_digest,
        }

    def _refused(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(urg.UrgError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_full_lifecycle_docs_014_and_uribus_events(self) -> None:
        # 1. Open at 09:05 (unknown).
        open_ev = self._transition(
            "urn:example:tx:1", "opened", T.format("09:05:00"), T.format("09:05:00"), None
        )
        # 2. Resolve at 11:30 using URI Bus event name.
        a_res = urg.assess(
            self.gap, [self.obs], as_of=T.format("11:30:00"), accepted_sources=[self.sensor]
        )
        resolve_ev = self._transition(
            "urn:example:tx:2",
            "plan.gap.resolved",
            T.format("11:35:00"),
            T.format("11:30:00"),
            urg.digest(a_res),
        )
        # 3. Reopen at 13:10 after contradicting observation arrives at 13:00.
        a_con = urg.assess(
            self.gap,
            [self.obs, self.conflict_obs],
            as_of=T.format("13:10:00"),
            accepted_sources=[self.sensor],
        )
        self.assertEqual(a_con["state"], "contradicted")
        reopen_ev = self._transition(
            "urn:example:tx:3",
            "reopened",
            T.format("13:15:00"),
            T.format("13:10:00"),
            urg.digest(a_con),
        )
        # 4. Resolve again on corrected URG revision 2 with DOCS-014 name.
        a_res2 = urg.replay(
            [self.gap, self.gap_rev2],
            [self.obs, self.conflict_obs, self.obs_rev2],
            as_of=T.format("15:00:00"),
            accepted_sources=[self.sensor],
        )["assessment"]
        self.assertEqual(a_res2["state"], "resolved")
        resolve_ev2 = self._transition(
            "urn:example:tx:4",
            "resolved",
            T.format("15:05:00"),
            T.format("15:00:00"),
            urg.digest(a_res2),
            source_revision="git:cafebabe",
        )

        summary = lifecycle.verify_lifecycle_history(
            [self.gap, self.gap_rev2],
            [self.obs, self.conflict_obs, self.obs_rev2],
            [open_ev, resolve_ev, reopen_ev, resolve_ev2],
            accepted_sources=[self.sensor],
        )
        self.assertEqual(summary["schema"], lifecycle.LIFECYCLE_SUMMARY_SCHEMA)
        self.assertEqual(summary["current_state"], "resolved")
        self.assertEqual(summary["transitions_verified"], 4)
        self.assertEqual(summary["deduped_count"], 0)
        self.assertEqual(summary["latest_source_revision"], "git:cafebabe")
        self.assertFalse(summary["grants_authority"])
        self.assertEqual(
            [ev["docs_event"] for ev in summary["events"]],
            ["opened", "resolved", "reopened", "resolved"],
        )
        self.assertEqual(
            [ev["plan_event"] for ev in summary["events"]],
            ["plan.gap.opened", "plan.gap.resolved", "plan.gap.reopened", "plan.gap.resolved"],
        )

    def test_derive_lifecycle_evidence_all_five_states(self) -> None:
        a_resolved = urg.assess(
            self.gap, [self.obs], as_of=T.format("12:00:00"), accepted_sources=[self.sensor]
        )
        met = lifecycle.derive_lifecycle_evidence(
            a_resolved,
            prior_lifecycle_state="opened",
            source_revision="git:1",
            actor=ACTOR,
            verifier=VERIFIER,
            evidence_sources=[self.sensor],
        )
        self.assertEqual((met["evidence_result"], met["eligible_transition"]), ("met", "resolved"))
        self.assertEqual(met["plan_event"], "plan.gap.resolved")
        self.assertFalse(met["auto_closed"])
        self.assertFalse(met["grants_authority"])

        non_value_only = lifecycle.derive_lifecycle_evidence(
            a_resolved,
            prior_lifecycle_state="opened",
            source_revision="git:1",
            actor=ACTOR,
            verifier=VERIFIER,
            value_only_criterion=False,
        )
        self.assertEqual(
            (non_value_only["evidence_result"], non_value_only["eligible_transition"]),
            ("none", None),
        )

        # Contradicted when resolved -> invalidated/reopened; when opened -> none.
        a_con = urg.assess(
            self.gap,
            [self.obs, self.conflict_obs],
            as_of=T.format("13:10:00"),
            accepted_sources=[self.sensor],
        )
        inv = lifecycle.derive_lifecycle_evidence(
            a_con,
            prior_lifecycle_state="resolved",
            source_revision="git:2",
            actor=ACTOR,
            verifier=VERIFIER,
        )
        self.assertEqual(
            (inv["evidence_result"], inv["eligible_transition"]), ("invalidated", "reopened")
        )
        self.assertEqual(inv["plan_event"], "plan.gap.reopened")

        con_open = lifecycle.derive_lifecycle_evidence(
            a_con,
            prior_lifecycle_state="opened",
            source_revision="git:2",
            actor=ACTOR,
            verifier=VERIFIER,
        )
        self.assertEqual((con_open["evidence_result"], con_open["eligible_transition"]), ("none", None))

        # partial, unknown, access_denied never produce met or invalidated.
        area_gap = {**copy.deepcopy(self.gap), "region": {"x": ["0", "10"], "y": ["0", "10"]}}
        a_partial = urg.assess(
            area_gap, [self.obs], as_of=T.format("12:00:00"), accepted_sources=[self.sensor]
        )
        a_unknown = urg.assess(
            self.gap, [], as_of=T.format("12:00:00"), accepted_sources=[self.sensor]
        )
        denial = {**copy.deepcopy(self.obs), "outcome": "access_denied", "value": None}
        a_denied = urg.assess(
            self.gap, [denial], as_of=T.format("12:00:00"), accepted_sources=[self.sensor]
        )
        for sample, expected_state in (
            (a_partial, "partial"),
            (a_unknown, "unknown"),
            (a_denied, "access_denied"),
        ):
            self.assertEqual(sample["state"], expected_state)
            for prior in ("opened", "resolved"):
                with self.subTest(state=expected_state, prior=prior):
                    out = lifecycle.derive_lifecycle_evidence(
                        sample,
                        prior_lifecycle_state=prior,
                        source_revision="git:3",
                        actor=ACTOR,
                        verifier=VERIFIER,
                    )
                    self.assertEqual((out["evidence_result"], out["eligible_transition"]), ("none", None))

    def test_independence_enforcement(self) -> None:
        a_resolved = urg.assess(
            self.gap, [self.obs], as_of=T.format("12:00:00"), accepted_sources=[self.sensor]
        )
        for bad_actor, bad_verifier in (
            (ACTOR, ACTOR),
            (self.sensor, VERIFIER),
            (ACTOR, self.sensor),
        ):
            with self.subTest(actor=bad_actor, verifier=bad_verifier):
                self._refused(
                    "URG-LIFECYCLE-002",
                    lifecycle.derive_lifecycle_evidence,
                    a_resolved,
                    prior_lifecycle_state="opened",
                    source_revision="git:1",
                    actor=bad_actor,
                    verifier=bad_verifier,
                    evidence_sources=[self.sensor],
                )

    def test_append_only_dedupe_and_conflict_rejection(self) -> None:
        open_ev = self._transition(
            "urn:example:tx:1", "opened", T.format("09:05:00"), T.format("09:05:00"), None
        )
        a_res = urg.assess(
            self.gap, [self.obs], as_of=T.format("11:30:00"), accepted_sources=[self.sensor]
        )
        resolve_ev = self._transition(
            "urn:example:tx:2",
            "resolved",
            T.format("11:35:00"),
            T.format("11:30:00"),
            urg.digest(a_res),
        )
        summary = lifecycle.verify_lifecycle_history(
            [self.gap],
            [self.obs],
            [open_ev, copy.deepcopy(open_ev), resolve_ev],
            accepted_sources=[self.sensor],
        )
        self.assertEqual(summary["deduped_count"], 1)
        self.assertEqual(summary["transitions_verified"], 2)

        tampered = {**copy.deepcopy(open_ev), "source_revision": "git:tampered"}
        self._refused(
            "URG-LIFECYCLE-003",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [open_ev, tampered],
            accepted_sources=[self.sensor],
        )

    def test_rejects_invalid_close_reopen_digest_order_time_and_gap(self) -> None:
        open_ev = self._transition(
            "urn:example:tx:1", "opened", T.format("09:05:00"), T.format("09:05:00"), None
        )
        a_unknown = urg.assess(
            self.gap, [], as_of=T.format("10:30:00"), accepted_sources=[self.sensor]
        )
        # Cannot close on unknown.
        close_unknown = self._transition(
            "urn:example:tx:2",
            "resolved",
            T.format("10:35:00"),
            T.format("10:30:00"),
            urg.digest(a_unknown),
        )
        self._refused(
            "URG-LIFECYCLE-004",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [open_ev, close_unknown],
            accepted_sources=[self.sensor],
        )

        # Cannot reopen a closed gap on access_denied / partial / unknown.
        a_res = urg.assess(
            self.gap, [self.obs], as_of=T.format("11:30:00"), accepted_sources=[self.sensor]
        )
        resolve_ev = self._transition(
            "urn:example:tx:2",
            "resolved",
            T.format("11:35:00"),
            T.format("11:30:00"),
            urg.digest(a_res),
        )
        denial = {
            **copy.deepcopy(self.obs),
            "id": "urn:example:observation:denial",
            "known_at": T.format("12:00:00"),
            "outcome": "access_denied",
            "value": None,
        }
        a_unknown_late = urg.assess(
            self.gap, [denial], as_of=T.format("12:10:00"), accepted_sources=[self.sensor]
        )
        reopen_denied = self._transition(
            "urn:example:tx:3",
            "plan.gap.reopened",
            T.format("12:15:00"),
            T.format("12:10:00"),
            urg.digest(a_unknown_late),
        )
        self._refused(
            "URG-LIFECYCLE-004",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [denial],
            [open_ev, self._transition(
                "urn:example:tx:2",
                "resolved",
                T.format("11:35:00"),
                T.format("11:30:00"),
                urg.digest(a_res),
            ), reopen_denied],
            accepted_sources=[self.sensor],
        )

        # Missing or mismatched assessment_digest rejected.
        self._refused(
            "URG-LIFECYCLE-004",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [
                open_ev,
                self._transition(
                    "urn:example:tx:2", "resolved", T.format("11:35:00"), T.format("11:30:00"), None
                ),
            ],
            accepted_sources=[self.sensor],
        )
        self._refused(
            "URG-LIFECYCLE-004",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [
                open_ev,
                self._transition(
                    "urn:example:tx:2",
                    "resolved",
                    T.format("11:35:00"),
                    T.format("11:30:00"),
                    "sha256:" + "0" * 64,
                ),
            ],
            accepted_sources=[self.sensor],
        )

        # Non-monotonic recorded_at rejected.
        self._refused(
            "URG-TIME-003",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [
                open_ev,
                self._transition(
                    "urn:example:tx:2",
                    "resolved",
                    T.format("09:00:00"),
                    T.format("11:30:00"),
                    urg.digest(a_res),
                ),
            ],
            accepted_sources=[self.sensor],
        )

        # Different gap URN rejected.
        self._refused(
            "URG-LIFECYCLE-001",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [
                open_ev,
                self._transition(
                    "urn:example:tx:2",
                    "resolved",
                    T.format("11:35:00"),
                    T.format("11:30:00"),
                    urg.digest(a_res),
                    gap_id="urn:uritime:gap:other-gap",
                ),
            ],
            accepted_sources=[self.sensor],
        )

        # Invalid transition ordering: resolved first, double opened, reopened while opened.
        self._refused(
            "URG-LIFECYCLE-001",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [resolve_ev],
            accepted_sources=[self.sensor],
        )
        self._refused(
            "URG-LIFECYCLE-001",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [
                open_ev,
                self._transition(
                    "urn:example:tx:2", "opened", T.format("09:10:00"), T.format("09:10:00"), None
                ),
            ],
            accepted_sources=[self.sensor],
        )
        self._refused(
            "URG-LIFECYCLE-001",
            lifecycle.verify_lifecycle_history,
            [self.gap],
            [self.obs],
            [
                open_ev,
                self._transition(
                    "urn:example:tx:2",
                    "reopened",
                    T.format("11:35:00"),
                    T.format("11:30:00"),
                    urg.digest(a_res),
                ),
            ],
            accepted_sources=[self.sensor],
        )

    def test_normalize_event_rejects_unknown(self) -> None:
        self.assertEqual(lifecycle.normalize_event("opened"), ("opened", "plan.gap.opened"))
        self.assertEqual(
            lifecycle.normalize_event("plan.gap.reopened"), ("reopened", "plan.gap.reopened")
        )
        self._refused("URG-LIFECYCLE-001", lifecycle.normalize_event, "closed")

    def test_pr_9_criterion_evidence_is_strict_pinned_and_hold(self) -> None:
        evidence_path = ROOT / "docs" / "evidence" / "PR-9.json"
        raw = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn("/home/", raw)
        self.assertNotIn("/Users/", raw)

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            out: dict[str, object] = {}
            for key, value in pairs:
                if key in out:
                    raise ValueError(f"duplicate JSON key: {key}")
                out[key] = value
            return out

        doc = json.loads(raw, object_pairs_hook=unique_object)
        self.assertEqual(doc["schema"], "wellmanifest.urg/criterion-evidence-record/v1alpha1")
        self.assertEqual(doc["task_ref"], "wellmanifest/urg/urg-lifecycle-01")
        self.assertEqual(doc["repository"], "wellmanifest/urg")
        self.assertEqual(doc["pr_number"], 9)
        self.assertEqual(doc["merge_commit"], "7752cddb2152365ece7a27e44fe20ab68f1484d1")
        self.assertEqual(doc["review_id"], "PRR_kwDOWf7iic8AAAABhgSdig")

        for rel_path, expected_sha in doc["fixture_files"].items():
            actual_sha = hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, rel_path)

        records = doc["evidence_records"]
        self.assertEqual(len(records), 3)
        expected_ids = {
            "wellmanifest/urg/urg-lifecycle-01#primary:25274ae0998faeb9",
            "wellmanifest/urg/urg-lifecycle-01#r64-contract-receipt:486bfa84391b2998",
            "wellmanifest/urg/urg-lifecycle-01#r64-next-gaps-heyasa2:533a13c391a573cc",
        }
        self.assertEqual({rec["criterion_id"] for rec in records}, expected_ids)
        for rec in records:
            self.assertEqual(rec["criterion_version"], 1)
            self.assertNotEqual(rec["actor"], rec["verifier_actor"])
            self.assertIs(rec["authority"], False)
            self.assertIs(rec["acceptance_granted"], False)
            self.assertEqual(rec["production_gate"], "HOLD")


if __name__ == "__main__":
    unittest.main()
