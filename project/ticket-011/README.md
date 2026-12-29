# Ticket 011: Add bounded 4-source evidence and gaps readback aggregator

- **ID**: ticket-011
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Close Atlas r6.49 `GAP-REG-EVIDENCE-GAPS-005` logic by adding
`standard/evidence_readback.py` (`aggregate_evidence_gaps`), aggregating
Planfile evidence journals, URG v1alpha2 gaps/evidence, Scope criterion
readbacks, and URI Bus/URTLog receipts into a single bounded, read-only,
non-authoritative `HOLD` result. DockURI catalog registration follows in a
separate `integration`-workstream ticket.

## Acceptance criteria

- [x] AC-01: `aggregate_evidence_gaps` reuses `reference.validate_gap` and `assess`, enforces bounds/secret/authority guards, and detects conflicts, gaps, and unresolved states.
- [x] AC-02: Zero-skip tests in `tests/test_evidence_readback.py` and all existing suites pass cleanly.
- [x] AC-03: `ruff check` and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
