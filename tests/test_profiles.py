import copy
import importlib.util
import itertools
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))
import profiles  # noqa: E402
import reference as urg  # noqa: E402

T = "urt:v1:instant:2026-12-24T{}Z"
AS_OF = T.format("12:00:00")
AUDITOR = "urn:example:auditor:1"
ONE, TWO = "urn:example:performer:1", "urn:example:performer:2"


def load(name):
    return json.loads((ROOT / "examples" / f"{name}.json").read_text())


def temperature(value):
    return {"temperature_c": {"type": "decimal", "value": value}}


class Base(unittest.TestCase):
    def setUp(self):
        self.goal, self.gap, self.observation = load("goal"), load("gap"), load("evidence")
        self.skills = load("competence-evidence")
        self.accepted = [AUDITOR, self.observation["source"]]

    def change(self, record, **fields):
        return {**copy.deepcopy(record), **fields}

    def skill(self, number, performer=ONE, temp="20", passed=True, at="08:00:00", **fields):
        return self.change(self.skills[0], **{
            "id": f"urn:example:trial:x{number}", "target": performer, "conditions": temperature(temp),
            "phenomenon": T.format(at), "known_at": T.format(at),
            "value": {"type": "boolean", "value": passed}, **fields})

    def view(self, evidence=None, goal=None, **options):
        options = {"gaps": [[self.gap]], "performers": [ONE, TWO], "as_of": AS_OF,
                   "accepted_sources": self.accepted, **options}
        evidence = [self.observation, *self.skills] if evidence is None else evidence
        return profiles.view_goal(goal or self.goal, evidence=evidence, **options)

    def state(self, *evidence, **options):
        view = self.view(list(evidence), performers=[ONE], **options)
        state = view["performers"][0]["requirements"][0]["state"]
        self.assertEqual(view["candidates"], [ONE] if state == "verified" else [])
        return state

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(urg.UrgError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class View(Base):
    def test_example_is_reproduced_in_any_order(self):
        records = [self.observation, *self.skills]
        for order in itertools.permutations(records):
            self.assertEqual(self.view(list(order), performers=[TWO, ONE]), load("goal-view"))

    def test_inputs_are_not_changed(self):
        before = copy.deepcopy((self.goal, self.gap, self.skills))
        self.view()
        self.assertEqual(before, (self.goal, self.gap, self.skills))

    def test_unknown_stays_visible_until_it_is_answered(self):
        early = T.format("10:30:00")
        view = self.view(as_of=early)
        self.assertEqual(view["facts"], [])
        self.assertEqual(view["unknowns"], [{"gap": self.gap["id"], "state": "unknown"}])
        self.assertEqual(view["research"][0]["state"], "open")
        self.assertEqual(self.view([], as_of=T.format("11:30:00"))["research"][0]["state"], "review_due")
        self.assertEqual(self.view()["research"][0]["state"], "answered")

    def test_later_knowledge_does_not_change_an_earlier_view(self):
        early = T.format("10:30:00")
        later = self.skill(9, passed=False, at="11:00:00")
        self.assertEqual(self.view(as_of=early), self.view([self.observation, *self.skills, later], as_of=early))

    def test_goal_and_gap_must_belong_together(self):
        other = self.change(self.gap, id="urn:uritime:gap:other")
        for gaps in ([], [[self.gap], [other]], [[self.gap], [self.gap]]):
            self.refused("URG-GOAL-001", self.view, gaps=gaps)
        self.refused("URG-GOAL-001", self.view, performers=[ONE, ONE])
        self.refused("URG-TIME-003", self.view, as_of=T.format("07:00:00"))
        self.refused("URG-EVIDENCE-001", self.view, [self.skill(1), self.skill(1, passed=False)])


class Competence(Base):
    def test_two_contexts_including_the_goal_environment_are_needed(self):
        self.assertEqual(self.state(self.skill(1), self.skill(2, temp="35")), "verified")
        self.assertEqual(self.state(self.skill(1)), "insufficient_contexts")
        self.assertEqual(self.state(self.skill(1), self.skill(2, at="08:30:00")), "insufficient_contexts")
        self.assertEqual(self.state(self.skill(1, temp="35"), self.skill(2, temp="50")), "untested_environment")
        self.assertEqual(self.state(), "unknown")

    def test_newest_result_in_an_environment_counts(self):
        other = self.skill(3, temp="35")
        old, new = self.skill(1, passed=False), self.skill(2, at="09:00:00")
        self.assertEqual(self.state(old, new, other), "verified")
        self.assertEqual(self.state(self.skill(1), self.skill(2, passed=False, at="09:00:00"), other), "failed")
        self.assertEqual(self.state(self.skill(1), self.skill(2, passed=False), other), "failed")
        self.assertEqual(self.state(self.skill(1), self.skill(3, temp="35", passed=False)), "insufficient_contexts")

    def test_verification_is_independent(self):
        records = [self.skill(1, source=ONE), self.skill(2, temp="35", source=ONE)]
        view = self.view(records, performers=[ONE], accepted_sources=[ONE, AUDITOR])
        requirement = view["performers"][0]["requirements"][0]
        self.assertEqual((requirement["state"], view["candidates"]), ("unknown", []))
        self.assertEqual({item["reason"] for item in requirement["ignored"]}, {"self_verified"})

    def test_records_that_do_not_count_are_listed_with_a_reason(self):
        cases = {
            "source_not_accepted": {"source": "urn:example:auditor:2"},
            "scope_mismatch": {"scope": "scope://github.com/wellmanifest/other"},
            "frame_mismatch": {"frame": "other-taxonomy"},
            "not_a_competence_record": {"value": {"type": "text", "value": "yes"}},
        }
        for reason, fields in cases.items():
            with self.subTest(reason):
                view = self.view([self.skill(1, **fields)], performers=[ONE])
                requirement = view["performers"][0]["requirements"][0]
                self.assertEqual(requirement["ignored"], [{"id": "urn:example:trial:x1", "reason": reason}])
                self.assertEqual(requirement["state"], "unknown")

    def test_refusal_is_not_a_missing_competence(self):
        refusal = self.skill(1, outcome="access_denied", value=None)
        self.assertEqual(self.state(refusal), "access_denied")

    def test_changed_environment_needs_a_new_trial(self):
        records = [self.skill(1), self.skill(2, temp="35")]
        changed = self.change(self.goal, revision=2, previous=urg.digest(self.goal),
                              recorded_at=T.format("09:30:00"), environment=temperature("50"))
        profiles.validate_goal_revision(self.goal, changed)
        self.assertEqual(self.state(*records), "verified")
        self.assertEqual(self.state(*records, goal=changed), "untested_environment")
        self.assertEqual(self.state(*records, self.skill(3, temp="50"), goal=changed), "verified")

    def test_goal_without_requirements_has_no_candidate(self):
        self.assertEqual(self.view(goal=self.change(self.goal, requirements=[]))["candidates"], [])


class Contradiction(Base):
    def tension(self, evidence, listed):
        goal = copy.deepcopy(self.goal)
        goal["contradictions"][0]["evidence"] = listed
        return self.view(evidence, goal=goal)["contradictions"][0]

    def test_support_needs_an_accepted_record_for_both_sides(self):
        worse = self.observation
        better = self.change(worse, id="urn:example:observation:2", property="cycle_time", unit="s")
        both = [worse["id"], better["id"]]
        self.assertEqual(self.tension([worse, better], both)["state"], "supported")
        self.assertEqual(self.tension([worse, better], [worse["id"]])["open_sides"], ["improves"])
        self.assertEqual(self.tension([worse], both)["state"], "assumed")
        untrusted = self.change(better, source="urn:example:sensor:9")
        self.assertEqual(self.tension([worse, untrusted], both)["state"], "assumed")

    def test_kind_matches_the_number_of_parameters(self):
        item = self.goal["contradictions"][0]
        physical = self.change(item, kind="physical", worsens=item["improves"])
        profiles.validate_goal(self.change(self.goal, contradictions=[physical]))
        for wrong in (self.change(item, kind="physical"), self.change(physical, kind="technical")):
            self.refused("URG-GOAL-002", profiles.validate_goal, self.change(self.goal, contradictions=[wrong]))


class Validation(Base):
    def test_invalid_goals(self):
        requirement, research = self.goal["requirements"][0], self.goal["research"][0]
        tension = self.goal["contradictions"][0]
        cases = [
            ("URG-SHAPE-001", {"owner": ONE}),
            ("URG-SHAPE-001", {"environment": {}}),
            ("URG-SHAPE-001", {"gaps": "all"}),
            ("URG-ADDRESS-001", {"scope": "github.com/x/y"}),
            ("URG-ADDRESS-001", {"id": "goal"}),
            ("URG-REVISION-001", {"revision": 2}),
            ("URG-GOAL-001", {"gaps": self.goal["gaps"] * 2}),
            ("URG-GOAL-001", {"requirements": [requirement, requirement]}),
            ("URG-GOAL-001", {"contradictions": [tension, tension]}),
            ("URG-GOAL-001", {"research": [self.change(research, gap="urn:uritime:gap:other")]}),
            ("URG-GOAL-003", {"requirements": [self.change(requirement, min_contexts=1)]}),
            ("URG-GOAL-003", {"requirements": [self.change(requirement, min_contexts=True)]}),
            ("URG-TIME-001", {"recorded_at": "2026-12-24"}),
        ]
        for code, fields in cases:
            with self.subTest(fields):
                self.refused(code, profiles.validate_goal, self.change(self.goal, **fields))

    def test_invalid_goal_revisions(self):
        good = self.change(self.goal, revision=2, previous=urg.digest(self.goal), recorded_at=T.format("09:30:00"))
        cases = [
            ("URG-REVISION-001", {"revision": 3}),
            ("URG-REVISION-001", {"previous": "sha256:" + "0" * 64}),
            ("URG-REVISION-002", {"id": "urn:example:goal:2"}),
            ("URG-REVISION-003", {"recorded_at": self.goal["recorded_at"]}),
        ]
        for code, fields in cases:
            with self.subTest(fields):
                self.refused(code, profiles.validate_goal_revision, self.goal, self.change(good, **fields))


@unittest.skipUnless(importlib.util.find_spec("jsonschema"), "jsonschema is not installed")
class Schemas(Base):
    def test_examples_match_and_schemas_are_closed(self):
        from jsonschema import Draft202012Validator
        for name in ("goal", "goal-view"):
            schema = json.loads((ROOT / "schemas" / f"{name}.schema.json").read_text())
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
            self.assertEqual(list(validator.iter_errors(load(name))), [])
            self.assertFalse(validator.is_valid({**load(name), "extra": 1}))
        evidence = Draft202012Validator(json.loads((ROOT / "schemas" / "evidence.schema.json").read_text()))
        for item in self.skills:
            self.assertEqual(list(evidence.iter_errors(item)), [])


if __name__ == "__main__":
    unittest.main()
