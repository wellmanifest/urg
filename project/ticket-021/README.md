# Ticket 021: Register qualify_evaluations_task_audit_join in URG DockURI manifest

- **ID**: ticket-021
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Register `standard/evidence_join_qualifier.py:qualify_evaluations_task_audit_join` (added in PR #20) in `operations/dockuri.json` (`8 -> 9` pure read-only operations) and extend `operations/test_dockuri_manifest.py` with HOLD invariants, callable/parameter parity, and synthetic invocation coverage.

All operations remain strictly advisory and non-authoritative (`authority: "advisory_only"`, `grants_execution_authority: false`, `task_level_promotion_allowed: false`, `auto_import: false`, `acceptance_granted: false`, `production_gate: "HOLD"`).

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` registers `proc://wellmanifest-urg/qualify-evidence-join/v1` with closed input/output schemas and HOLD invariants.
- [x] AC-02: `ruff`, `operations`, and full `tests` unit suites pass.
- [x] AC-03: `wellman check` and `./project/governance-check.sh` report `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
