# Ticket 018: Add read-only Planfile 43-gap prioritization evaluator for Atlas r6.57

- **ID**: ticket-018
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user requested continuing Atlas r6.57 deliverables with `cotutorial` for decisions and operations)

## Goal and scope

Implement Atlas r6.57 `CURRENT-PLAN.md` item 2 (P0 Planfile text): a pure read-only Python 3.11+
stdlib prioritizer for the active 43-gap list in `standard/planfile_gap_priority.py` with unit
tests in `tests/test_planfile_gap_priority.py`. Rejects superseded lists, blanket imports,
unverified live state, local-test-as-live-acceptance claims, duplicate conflicts, secrets, and
host path leaks — always preserving `criteria_promoted == 0` and `production_gate == "HOLD"`.

## Acceptance criteria

- [x] AC-01: `prioritize_planfile_text_gaps` ranks missing-`source_ref` clusters deterministically (`re-01(12)`, `re-03(8)`, `hi-01(8)`, `benchmark-binding-01(4)` = 28 gaps), rejects stale lists, blanket imports, unverified live state, and local-test-as-acceptance claims, and passes all unit tests.
- [x] AC-02: `ruff check`, full `unittest` suite, `wellman check`, and `./project/governance-check.sh` pass with 0 errors.
