# Ticket 025: Register resolve_text_gap_sources in URG DockURI manifest

- **ID**: ticket-025
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: `SESSION_EXECUTION_AUTHORIZATION` (user `kontynuuj`, Scope Ecosystem Atlas r6.61 DockURI registration, read-only advisory mode, `production_gate: HOLD`)

## Goal and scope

Register `standard/text_gap_source_resolver.py:resolve_text_gap_sources` as the
11th operation (`proc://wellmanifest-urg/resolve-text-gap-sources/v1`) in
`operations/dockuri.json`, and extend `operations/test_dockuri_manifest.py` to
verify count `11`, closed schemas, HOLD invariants, and synthetic invocation.

## Non-goals

- Modifying `standard/*`, `schemas/*`, or foreign worktree `ticket-007`.
- Granting execution, approval, auto-import, or publication authority.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` registers `resolve_text_gap_sources` with closed schemas and all 16 required HOLD/non-authority output keys.
- [x] AC-02: `operations/test_dockuri_manifest.py` verifies count `11`, callable resolution, and synthetic invocation.
- [x] AC-03: `ruff check`, `operations` + `tests` suites, `wellman check`, and `./project/governance-check.sh` (`GOV-PASS`) pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
