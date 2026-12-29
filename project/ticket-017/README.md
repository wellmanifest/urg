# Ticket 017: Publish versioned criterion evidence PR-9.json for URG-LIFECYCLE-01

- **ID**: ticket-017
- **Owner**: tom-sapletta-com
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Publish versioned read-only criterion evidence `docs/evidence/PR-9.json` (`wellmanifest.urg/criterion-evidence-record/v1alpha1`) binding three `wellmanifest/urg/urg-lifecycle-01` criteria (`#primary:25274ae0998faeb9`, `#r64-contract-receipt:486bfa84391b2998`, `#r64-next-gaps-heyasa2:533a13c391a573cc`) to merged PR #9 (`7752cddb2152365ece7a27e44fe20ab68f1484d1`, `app/ifuri-validator-agent` review `PRR_kwDOWf7iic8AAAABhgSdig`), pinning `standard/lifecycle.py` SHA-256 without granting execution authority or formal acceptance (`production_gate: HOLD`).

## Acceptance criteria

- [x] AC-01: `docs/evidence/PR-9.json` passes strict duplicate-key JSON, SHA-256 pin, distinct verifier, and `HOLD` flag checks in `tests/test_lifecycle.py`.
- [x] AC-02: Full `tests/` unittest suite passes with 0 failures.
- [x] AC-03: `./project/governance-check.sh` and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
