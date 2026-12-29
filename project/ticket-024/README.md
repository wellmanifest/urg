# Ticket 024: Add read-only text-gap source_ref live-state resolver for Atlas r6.61

- **ID**: ticket-024
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user `kontynuuj`, Scope Ecosystem Atlas r6.61 text-gaps track, read-only advisory mode, `production_gate: HOLD`)

## Goal and scope

Add a deterministic, stdlib-only, fail-closed text-gap `source_ref` resolver
(`standard/text_gap_source_resolver.py:resolve_text_gap_sources`) and unit tests
(`tests/test_text_gap_source_resolver.py`). Classifies each unverified text gap
into `NO_SOURCE_REF`, `MISSING_SOURCE_FILE`, `FILE_LACKS_CRITERION_ID`,
`ALTERNATIVE_VERIFIED_SOURCE`, `VERIFIED_SOURCE_MATCH`, or `HOLD_INVALID_ENTRY`,
verifies `sha256(candidate_text) == criterion_sha256`, and preserves `done` cards
with `do_not_reopen: true` without auto-reopening or promoting criteria.

## Non-goals

- Modifying `operations/**` or foreign worktree `ticket-007`.
- Mass-importing candidate text or reopening finished cards.
- Granting execution, approval, auto-import, or publication authority.

## Acceptance criteria

- [x] AC-01: `standard/text_gap_source_resolver.py` implements `resolve_text_gap_sources` with secret/host-path/Luhn-PAN scanning, exact text digest verification, card preservation summary, and 16 HOLD/non-authority output keys.
- [x] AC-02: `tests/test_text_gap_source_resolver.py` covers all 6 classifications, digest match/mismatch, `done` card preservation, duplicate IDs, security scans (allowing non-Luhn IDs), and determinism.
- [x] AC-03: `ruff check`, full `tests` + `operations` suites, `wellman check`, and `./project/governance-check.sh` (`GOV-PASS`) pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
