# SPDX-License-Identifier: Apache-2.0
"""Tests for the bounded 4-source evidence and gaps readback aggregator."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STANDARD_DIR = ROOT / "standard"
if str(STANDARD_DIR) not in sys.path:
    sys.path.insert(0, str(STANDARD_DIR))

from evidence_readback import (  # noqa: E402
    EVIDENCE_READBACK_MARKDOWN_SCHEMA,
    EVIDENCE_READBACK_SCHEMA,
    aggregate_evidence_gaps,
    render_evidence_gaps_markdown,
)

SCOPE = "scope://github.com/wellmanifest/urg"
AS_OF = "2026-12-29T10:00:00Z"


def _gap() -> dict:
    return json.loads((ROOT / "examples" / "gap.json").read_text(encoding="utf-8"))


def _evidence(**overrides) -> dict:
    doc = json.loads((ROOT / "examples" / "evidence.json").read_text(encoding="utf-8"))
    doc.update(overrides)
    return doc


def _planfile_entry(**overrides) -> dict:
    doc = {
        "ticket_id": "ticket-001",
        "sha256": "a" * 64,
        "status": "DONE",
        "observed_at": AS_OF,
        "complete": True,
    }
    doc.update(overrides)
    return doc


def _scope_entry(**overrides) -> dict:
    doc = {
        "criterion_id": "AC-01",
        "state": "PASS",
        "reason": "verified",
        "scope": SCOPE,
    }
    doc.update(overrides)
    return doc


def _receipt(receipt_id: str, seq: int, sha: str | None = None) -> dict:
    return {
        "receipt_id": receipt_id,
        "sha256": ("b" * 64) if sha is None else sha,
        "seq": seq,
        "observed_at": AS_OF,
    }


class EvidenceReadbackTests(unittest.TestCase):
    def _assert_hold(self, doc: dict) -> None:
        self.assertIs(doc["authority"], False)
        self.assertIs(doc["auto_import"], False)
        self.assertIs(doc["execution_allowed"], False)
        self.assertIs(doc["acceptance_granted"], False)
        self.assertEqual(doc["production_gate"], "HOLD")

    def test_four_source_happy_path_and_deterministic_digest(self) -> None:
        gap = _gap()
        ev = _evidence()
        kwargs = {
            "scope": SCOPE,
            "as_of": AS_OF,
            "planfile_journals": [_planfile_entry()],
            "urg_gaps": [gap],
            "urg_evidence": [ev],
            "accepted_sources": ["urn:example:sensor:1"],
            "scope_readbacks": [_scope_entry()],
            "bus_receipts": [_receipt("r-1", 1, "b" * 64), _receipt("r-2", 2, "c" * 64)],
        }
        res = aggregate_evidence_gaps(**kwargs)
        again = aggregate_evidence_gaps(**copy.deepcopy(kwargs))
        self.assertEqual(res["schema"], EVIDENCE_READBACK_SCHEMA)
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["valid"])
        self.assertEqual(res["findings"], ())
        self.assertEqual(res["readback_digest"], again["readback_digest"])
        self.assertEqual(res["coverage"]["planfile"]["state"], "complete")
        self.assertEqual(res["coverage"]["urg"]["resolved"], 1)
        self.assertEqual(res["coverage"]["scope"]["passed"], 1)
        self.assertEqual(res["coverage"]["uribus"]["unique"], 2)
        self._assert_hold(res)

    def test_receipt_dedupe_conflict_and_sequence_gap(self) -> None:
        deduped = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            bus_receipts=[_receipt("r-1", 1, "b" * 64), _receipt("r-1", 1, "b" * 64)],
        )
        self.assertEqual(deduped["status"], "PASS")
        self.assertEqual(deduped["coverage"]["uribus"]["unique"], 1)
        self.assertEqual(deduped["coverage"]["uribus"]["deduplicated"], 1)

        conflict = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            bus_receipts=[_receipt("r-1", 1, "b" * 64), _receipt("r-1", 1, "d" * 64)],
        )
        self.assertEqual(conflict["status"], "FAIL")
        self.assertIn("receipt_conflict", conflict["findings"])

        seq_gap_strict = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            bus_receipts=[_receipt("r-1", 1, "b" * 64), _receipt("r-3", 3, "c" * 64)],
            require_complete=True,
        )
        self.assertEqual(seq_gap_strict["status"], "UNKNOWN")
        self.assertIn("receipt_sequence_gap", seq_gap_strict["findings"])

        seq_gap_relaxed = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            bus_receipts=[_receipt("r-1", 1, "b" * 64), _receipt("r-3", 3, "c" * 64)],
            require_complete=False,
        )
        self.assertEqual(seq_gap_relaxed["status"], "PASS")

    def test_urg_unresolved_contradicted_and_invalid(self) -> None:
        gap = _gap()
        unresolved = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            urg_gaps=[gap],
            urg_evidence=[],
            accepted_sources=["urn:example:sensor:1"],
            require_complete=True,
        )
        self.assertEqual(unresolved["status"], "UNKNOWN")
        self.assertIn("urg_unresolved_gaps", unresolved["findings"])

        relaxed = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            urg_gaps=[gap],
            urg_evidence=[],
            accepted_sources=["urn:example:sensor:1"],
            require_complete=False,
        )
        self.assertEqual(relaxed["status"], "PASS")

        ev1 = _evidence()
        ev2 = _evidence(
            id="urn:example:observation:2",
            value={"type": "decimal", "value": "99.5"},
        )
        contradicted = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            urg_gaps=[gap],
            urg_evidence=[ev1, ev2],
            accepted_sources=["urn:example:sensor:1"],
        )
        self.assertEqual(contradicted["status"], "FAIL")
        self.assertIn("urg_contradicted", contradicted["findings"])

        bad_gap = _gap()
        bad_gap["id"] = "bad-id"
        invalid = aggregate_evidence_gaps(scope=SCOPE, as_of=AS_OF, urg_gaps=[bad_gap])
        self.assertEqual(invalid["status"], "FAIL")
        self.assertIn("urg_validation_error", invalid["findings"])

    def test_scope_planfile_limits_authority_and_secret_guards(self) -> None:
        bad_scope = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            scope_readbacks=[_scope_entry(scope="scope://github.com/other/project")],
        )
        self.assertEqual(bad_scope["status"], "FAIL")
        self.assertIn("scope_mismatch", bad_scope["findings"])

        failed_scope = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            scope_readbacks=[_scope_entry(state="FAIL")],
        )
        self.assertEqual(failed_scope["status"], "FAIL")
        self.assertIn("scope_readback_failed", failed_scope["findings"])

        stale_scope = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            scope_readbacks=[_scope_entry(state="stale")],
            require_complete=True,
        )
        self.assertEqual(stale_scope["status"], "UNKNOWN")
        self.assertIn("scope_readback_unresolved", stale_scope["findings"])

        conflict_pf = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            planfile_journals=[
                _planfile_entry(sha256="a" * 64),
                _planfile_entry(sha256="e" * 64),
            ],
        )
        self.assertEqual(conflict_pf["status"], "FAIL")
        self.assertIn("planfile_digest_conflict", conflict_pf["findings"])

        inc_pf = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            planfile_journals=[_planfile_entry(complete=False)],
        )
        self.assertEqual(inc_pf["status"], "UNKNOWN")
        self.assertIn("incomplete_planfile_journal", inc_pf["findings"])

        limited = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            bus_receipts=[_receipt("r-1", 1), _receipt("r-2", 2)],
            max_items_per_source=1,
        )
        self.assertEqual(limited["status"], "FAIL")
        self.assertIn("source_limit_exceeded", limited["findings"])

        auth = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            planfile_journals=[_planfile_entry(execution_allowed=True)],
        )
        self.assertEqual(auth["status"], "FAIL")
        self.assertIn("authority_violation", auth["findings"])

        secret_val = "sk" + "-ant-synthetic-0000"
        secret = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            scope_readbacks=[_scope_entry(reason=secret_val)],
        )
        self.assertEqual(secret["status"], "FAIL")
        self.assertIn("secret_detected", secret["findings"])

        with self.assertRaises(TypeError):
            aggregate_evidence_gaps(scope=SCOPE, as_of=AS_OF, require_complete="yes")  # type: ignore[arg-type]

    def test_render_evidence_gaps_markdown_deterministic_and_fail_closed(self) -> None:
        ok = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            planfile_journals=[_planfile_entry()],
            scope_readbacks=[_scope_entry()],
            bus_receipts=[_receipt("r-1", 1)],
        )
        rendered = render_evidence_gaps_markdown(ok)
        self.assertEqual(rendered, render_evidence_gaps_markdown(ok))
        self.assertEqual(rendered["schema"], EVIDENCE_READBACK_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["status"], "PASS")
        self.assertEqual(rendered["readback_digest"], ok["readback_digest"])
        self.assertTrue(str(rendered["markdown_digest"]).startswith("sha256:"))
        self.assertIs(rendered["authority"], False)
        self.assertIs(rendered["auto_import"], False)
        self.assertIs(rendered["execution_allowed"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")
        md = rendered["markdown"]
        self.assertIn("# Evidence Gaps Readback", md)
        self.assertIn("## Coverage", md)
        self.assertIn("## URG Assessments", md)
        self.assertIn("## Findings", md)

        # UNKNOWN / FAIL + cell escaping
        stale_scope = aggregate_evidence_gaps(
            scope=SCOPE,
            as_of=AS_OF,
            scope_readbacks=[_scope_entry(state="stale")],
            require_complete=True,
        )
        escaped_report = {
            **stale_scope,
            "scope": f"{SCOPE}|pipe\nbreak",
        }
        escaped_md = render_evidence_gaps_markdown(escaped_report)
        self.assertEqual(escaped_md["status"], "UNKNOWN")
        self.assertIn(r"pipe break", escaped_md["markdown"])
        self.assertIn(r"\|pipe", escaped_md["markdown"])

        # Fail-closed on invalid schema, HOLD violation, or secret/host-path
        for bad in (
            None,
            {"schema": "wrong/v1"},
            {**ok, "production_gate": "GO"},
            {**ok, "scope": "sk" + "-ant-synthetic-0000"},
            {**ok, "scope": "/h" + "ome/alice/urg"},
        ):
            with self.assertRaises(ValueError):
                render_evidence_gaps_markdown(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
