import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "standard"))
import reference as urg  # noqa: E402

T = "urt:v1:instant:2026-12-24T{}Z"
LATE = T.format("12:00:00")


def load(name):
    return json.loads((ROOT / "examples" / f"{name}.json").read_text())


def dec(value):
    return {"type": "decimal", "value": value}


class Base(unittest.TestCase):
    def setUp(self):
        self.gap, self.obs = load("gap"), load("evidence")

    def change(self, record, **fields):
        return {**copy.deepcopy(record), **fields}

    def run_assess(self, *items, gap=None, as_of=LATE, accepted=None):
        accepted = [self.obs["source"]] if accepted is None else accepted
        return urg.assess(gap or self.gap, items, as_of=as_of, accepted_sources=accepted)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(urg.UrgError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class Assessment(Base):
    def test_example_is_reproduced(self):
        self.assertEqual(self.run_assess(self.obs), load("assessment"))

    def test_only_knowledge_available_at_as_of_counts(self):
        before = self.run_assess(self.obs, as_of=T.format("10:59:59"))
        self.assertEqual((before["state"], before["ignored"]), ("unknown", []))
        self.assertEqual(self.run_assess(self.obs, as_of=T.format("11:00:00"))["state"], "resolved")

    def test_refusal_is_not_absence(self):
        denial = self.change(self.obs, outcome="access_denied", value=None)
        self.assertEqual(self.run_assess()["state"], "unknown")
        result = self.run_assess(denial)
        self.assertEqual((result["state"], result["denied"]), ("access_denied", [denial["id"]]))
        other = self.change(denial, id="urn:example:observation:2")
        self.assertEqual(self.run_assess(self.obs, other)["state"], "resolved")

    def test_point_does_not_close_an_area_or_interval(self):
        area = self.change(self.gap, region={"x": ["0", "10"], "y": ["0", "10"]})
        span = self.change(self.gap, phenomenon="urt:v1:interval:2026-12-24T10:00:00Z/2026-12-24T10:30:00Z")
        for gap in (area, span):
            result = self.run_assess(self.obs, gap=gap)
            self.assertEqual((result["state"], result["value"]), ("partial", None))
            whole = self.change(self.obs, region=gap["region"], phenomenon=gap["phenomenon"])
            self.assertEqual(self.run_assess(whole, gap=gap)["state"], "resolved")

    def test_wrong_address_is_ignored_with_its_reason(self):
        cases = {
            "scope_mismatch": {"scope": "scope://github.com/wellmanifest/other"},
            "target_mismatch": {"target": "urn:example:part:2"},
            "property_mismatch": {"property": "length"},
            "unit_mismatch": {"unit": "cm"},
            "frame_mismatch": {"frame": "other"},
            "conditions_mismatch": {"conditions": {}},
            "axes_mismatch": {"region": None},
            "outside_region": {"region": {"x": ["1", "1"], "y": ["0", "0"]}},
            "outside_time": {"phenomenon": T.format("10:00:01")},
        }
        for reason, fields in cases.items():
            with self.subTest(reason):
                result = self.run_assess(self.change(self.obs, **fields))
                self.assertEqual(result["state"], "unknown")
                self.assertEqual(result["ignored"], [{"id": self.obs["id"], "reason": reason}])

    def test_source_is_accepted_by_the_caller_only(self):
        result = self.run_assess(self.obs, accepted=[])
        self.assertEqual((result["state"], result["ignored"][0]["reason"]), ("unknown", "source_not_accepted"))

    def test_conflict_needs_a_common_place_and_time(self):
        other = self.change(self.obs, id="urn:example:observation:2", value=dec("13"))
        self.assertEqual(self.run_assess(self.obs, other)["state"], "contradicted")
        area = self.change(self.gap, region={"x": ["0", "10"], "y": ["0", "10"]})
        elsewhere = self.change(other, region={"x": ["5", "5"], "y": ["5", "5"]})
        self.assertEqual(self.run_assess(self.obs, elsewhere, gap=area)["state"], "partial")

    def test_repeated_evidence(self):
        self.assertEqual(self.run_assess(self.obs, self.obs)["evidence"], [self.obs["id"]])
        self.refused("URG-EVIDENCE-001", self.run_assess, self.obs, self.change(self.obs, value=dec("13")))

    def test_inputs_are_not_changed(self):
        before = copy.deepcopy((self.gap, self.obs))
        self.run_assess(self.obs)
        self.assertEqual(before, (self.gap, self.obs))

    def test_as_of_before_recognition_is_refused(self):
        self.refused("URG-TIME-003", self.run_assess, as_of=T.format("08:00:00"))

    def test_interval_end_is_excluded(self):
        gap = self.change(self.gap, phenomenon=T.format("10:30:00"))
        span = self.change(self.obs, phenomenon="urt:v1:interval:2026-12-24T10:00:00Z/2026-12-24T10:30:00Z")
        self.assertEqual(self.run_assess(span, gap=gap)["ignored"][0]["reason"], "outside_time")


class Records(Base):
    def test_revision_continues_one_exact_record(self):
        second = self.change(self.gap, revision=2, previous=urg.digest(self.gap), hypothesis=None)
        self.assertEqual(urg.validate_revision(self.gap, second), second)
        edited = self.change(self.gap, expected_evidence="Something else.")
        self.refused("URG-REVISION-001", urg.validate_revision, edited, second)
        moved = self.change(second, recognized_at=T.format("08:00:00"))
        self.refused("URG-REVISION-002", urg.validate_revision, self.gap, moved)

    def test_invalid_gaps(self):
        cases = [
            ("URG-ADDRESS-001", {"id": "gap-1"}),
            ("URG-ADDRESS-001", {"scope": "scope://github.com/wellmanifest"}),
            ("URG-ADDRESS-001", {"target": "part 1"}),
            ("URG-TIME-001", {"phenomenon": "2026-12-24T10:00:00Z"}),
            ("URG-TIME-001", {"phenomenon": "urt:v1:instant:2026-12-24T10:00:00+01:00"}),
            ("URG-TIME-001", {"phenomenon": "urt:v1:instant:2026-02-30T10:00:00Z"}),
            ("URG-TIME-001", {"phenomenon": "urt:v1:interval:2026-12-24T10:00:00Z/2026-12-24T10:00:00Z"}),
            ("URG-REGION-001", {"region": {}}),
            ("URG-REGION-001", {"region": {"x": ["2", "1"]}}),
            ("URG-REGION-001", {"region": {"x": [0, 1]}}),
            ("URG-VALUE-001", {"conditions": {"t": dec("1.50")}}),
            ("URG-VALUE-001", {"hypothesis": {"value": dec("-0"), "basis": "x"}}),
            ("URG-REVISION-001", {"revision": 2}),
            ("URG-REVISION-001", {"revision": True}),
            ("URG-SHAPE-001", {"unit": " "}),
            ("URG-SHAPE-001", {"state": "resolved"}),
        ]
        for code, fields in cases:
            with self.subTest(fields):
                self.refused(code, urg.validate_gap, self.change(self.gap, **fields))

    def test_invalid_evidence(self):
        cases = [
            ("URG-TIME-002", {"known_at": T.format("09:59:59")}),
            ("URG-VALUE-001", {"outcome": "access_denied"}),
            ("URG-SHAPE-001", {"outcome": "absent"}),
            ("URG-SHAPE-001", {"value": None}),
        ]
        for code, fields in cases:
            with self.subTest(fields):
                self.refused(code, urg.validate_evidence, self.change(self.obs, **fields))


@unittest.skipUnless(importlib.util.find_spec("jsonschema"), "jsonschema is not installed")
class Schemas(Base):
    def test_examples_match_and_schemas_are_closed(self):
        from jsonschema import Draft202012Validator
        for name in ("gap", "evidence", "assessment"):
            schema = json.loads((ROOT / "schemas" / f"{name}.schema.json").read_text())
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
            self.assertEqual(list(validator.iter_errors(load(name))), [])
            self.assertFalse(validator.is_valid({**load(name), "extra": 1}))

    def test_schema_ties_value_and_previous_to_their_kind(self):
        from jsonschema import Draft202012Validator
        gap, evidence = (Draft202012Validator(json.loads((ROOT / "schemas" / f"{n}.schema.json").read_text()))
                         for n in ("gap", "evidence"))
        self.assertFalse(gap.is_valid(self.change(self.gap, revision=2)))
        self.assertFalse(evidence.is_valid(self.change(self.obs, outcome="access_denied")))


if __name__ == "__main__":
    unittest.main()
