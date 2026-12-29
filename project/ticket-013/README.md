# Ticket 013: Add versioned criterion evidence-gap extractor for r6.54 Priority A

- **ID**: ticket-013
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user request `Scope-Ecosystem-Atlas-r6.54-delta-20261229-122226Z/START.md kontynuuj`)

## Goal and scope

Implement a pure, read-only, non-authoritative versioned criterion evidence-gap
extractor (`standard/criterion_evidence.py`) for Scope Ecosystem Atlas r6.54
Priority A (`PILOT.md`) and unit tests (`tests/test_criterion_evidence.py`).

## Acceptance criteria

- [ ] AC-01: `extract_criterion_evidence_gaps` binds versioned criteria against evidence records checking all 6 provenance bindings (`inventory`, `source`, `observed_at`, `actor`, independent `verifier_actor`, `evidence_ref` + 64-hex `evidence_sha256`) and exact `criterion_version`.
- [ ] AC-02: Missing/stale/incomplete/self-verified evidence remains explicitly `UNKNOWN` with stable `GAP-CRIT-*` codes; conflicting records remain `CONFLICT` preserving all records; `priority_cards_summary` aggregates `P01`–`P05` cards without artificially closing gaps.
- [ ] AC-03: Secret and host-path leaks fail closed, and output always carries `authority: false`, `auto_import: false`, `execution_allowed: false`, `acceptance_granted: false`, `production_gate: HOLD`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
