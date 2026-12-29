# Ticket 022: Add independent external source-index tamper verifier and window demotion checker for Atlas r6.60

- **ID**: ticket-022
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Add standalone pure-stdlib module `standard/external_source_index_verifier.py` and unit tests `tests/test_external_source_index_verifier.py` addressing Atlas r6.60 item 2: verify `audit_reports` against a separate, independently pinned `external_source_index`, reject all 12 damaged-variant tamper classes, track before/after window demotions, never trust self-authenticating report metadata, and keep `counts.accepted == 0` with `production_gate = "HOLD"`.

## Acceptance criteria

- [x] AC-01: `standard/external_source_index_verifier.py` implements `verify_against_external_source_index(...)` with fail-closed findings, demotion tracking, and HOLD invariants.
- [x] AC-02: `tests/test_external_source_index_verifier.py` covers clean baseline, all 12 damaged-variant classes, 3-criterion tampered-window demotions, and secret/host-path/Luhn-PAN scans.
- [x] AC-03: `ruff`, `tests`, `operations` tests, `wellman check`, and `./project/governance-check.sh` report `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
