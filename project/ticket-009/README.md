# Ticket 009: Bind URG assessments to DOCS-014 and URI Bus lifecycle transitions

- **ID**: ticket-009
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement Atlas r6.48 P0 (`wellmanifest/urg/urg-lifecycle-01`, SPEC Section 7
"Closing and reopening") in `standard/lifecycle.py`, composing
`standard/reference.py` without introducing a new event grammar or modifying
existing schemas or specification files.

Non-goals:
- No new URG event grammar or embedded lifecycle state inside gap records.
- No auto-closure by assessments, sensors, or URG evidence sources.
- No edits to `docs/SPEC.md`, `standard/reference.py`, `standard/profiles.py`,
  `schemas/*`, or existing tests.

## Acceptance criteria

- [x] AC-01: `normalize_event`, `derive_lifecycle_evidence`, and
  `verify_lifecycle_history` map URG assessments to DOCS-014
  (`opened`/`resolved`/`reopened`) and URI Bus (`plan.gap.*`) events, enforce
  actor/verifier/source independence, require exact `assessment_digest`,
  `as_of`, and `source_revision`, deduplicate repeated append-only IDs, reject
  conflicting IDs, and ensure `partial`/`unknown`/`access_denied` neither close
  nor refute a closed gap.
- [x] AC-02: Zero-skip tests in `tests/test_lifecycle.py` verify the full
  lifecycle across both event formats and all negative paths.
- [x] AC-03: `ruff check`, `python3 -m unittest discover -s tests -v`,
  `compileall`, and `./project/governance-check.sh` pass.

## Verification commands

- `ruff check standard/lifecycle.py tests/test_lifecycle.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m compileall -q standard tests`
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`
