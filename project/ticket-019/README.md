# Ticket 019: Register prioritize_planfile_text_gaps in URG DockURI manifest

- **ID**: ticket-019
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Register `standard/planfile_gap_priority.py:prioritize_planfile_text_gaps` (added in PR #18) in `operations/dockuri.json` (`7 -> 8` read-only operations) and extend `operations/test_dockuri_manifest.py` with HOLD invariants, callable/parameter parity, and synthetic invocation coverage.

All operations remain strictly advisory and non-authoritative (`criteria_promoted: 0`, `authority: "advisory_only"`, `grants_execution_authority: false`, `blanket_import_allowed: false`, `auto_import: false`, `acceptance_granted: false`, `production_gate: "HOLD"`).

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` registers `proc://wellmanifest-urg/prioritize-planfile-text-gaps/v1` with closed input/output schemas and HOLD invariants.
- [x] AC-02: `ruff`, `operations` and full `tests` unit suites pass.
- [x] AC-03: `wellman check` and `./project/governance-check.sh` report `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
