# Ticket 012: Register aggregate_evidence_gaps in DockURI catalog manifest

- **ID**: ticket-012
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register `read_evidence_gaps` (`proc://wellmanifest-urg/read-evidence-gaps/v1`,
`standard/evidence_readback.py:aggregate_evidence_gaps` merged in `ticket-011`)
in `operations/dockuri.json` (`4 -> 5` operations) and assert its URI, tag,
`HOLD` invariants, callable resolution, and parameter-name parity in
`operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares 5 unique read-only/pure operations with `HOLD` invariants on `read_evidence_gaps`.
- [x] AC-02: `ruff check`, `operations` tests, and `tests` suite pass cleanly.
- [x] AC-03: `./project/governance-check.sh` returns `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
