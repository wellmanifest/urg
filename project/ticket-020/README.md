# Ticket 020: Add read-only evaluations and task_audits exact join qualifier for Atlas r6.58

- **ID**: ticket-020
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Add standalone pure-stdlib module `standard/evidence_join_qualifier.py` and unit tests `tests/test_evidence_join_qualifier.py` addressing Atlas r6.58 item 2: exact fail-closed join qualification between `evaluations[]` (criterion ID, version, status) and `task_audits[]` (file status, SHA-256 digest, `criteria_count`).

Rejects extra task-only rows, unmatched `task_ref`, duplicate IDs, absent/mismatched criterion versions or file digests, task-level promotion conflicts (`VALID_JSON_BOUND` paired with non-bound evaluation), unauthorized `ACCEPTED` statuses, scope mismatches, secret patterns, host path leaks, and Luhn-valid PANs while allowing non-Luhn numeric IDs.

## Acceptance criteria

- [x] AC-01: `standard/evidence_join_qualifier.py` implements `qualify_evaluations_task_audit_join(...)` with fail-closed findings and HOLD invariants.
- [x] AC-02: `tests/test_evidence_join_qualifier.py` covers happy-path, end-to-end integration with `audit_criterion_evidence_files`, and all fail-closed checks.
- [x] AC-03: `ruff`, `tests`, `operations` tests, `wellman check`, and `./project/governance-check.sh` report `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
