# Ticket 049: close-remaining-four-dockuri-outputschemas

- **ID**: ticket-049
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Close `outputSchema` (`additionalProperties: false`) on the final four unclosed
operations in `operations/dockuri.json`: `validate_gap`, `assess_gap`,
`replay_gap_history` (corrected to actual `{revision, assessment, reviews}`
return shape from `standard/reference.py:replay`), and
`verify_lifecycle_history`. Keeps `PR-9.json`-pinned `standard/lifecycle.py`
and `standard/reference.py` untouched.

## Acceptance criteria

- [x] AC-01: All 22/22 operations in `operations/dockuri.json` declare closed (`additionalProperties: false`) `outputSchema` contracts matching live invocation key sets; `tests`, `operations`, and `./project/governance-check.sh` pass.

## Authority boundary

- `authority`: `catalog_only_no_execution_grant`
- `grants_execution_authority`: `false`
- `production_gate`: `HOLD`
