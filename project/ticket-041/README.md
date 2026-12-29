# Ticket 041: lifecycle-summary-markdown

- **ID**: ticket-041
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add standalone `standard/lifecycle_markdown.py` with
`render_lifecycle_summary_markdown(summary)` (leaving `PR-9.json`-pinned
`standard/lifecycle.py` and `tests/test_lifecycle.py` untouched) plus
deterministic and fail-closed unit tests in `tests/test_lifecycle_markdown.py`.

## Acceptance criteria

- [x] AC-01: Standalone renderer passes determinism, escaping, HOLD, and hygiene tests while `test_pr_9_criterion_evidence_is_strict_pinned_and_hold` stays green.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 36/100 |
| Complexity | M |
| Estimated effort | 34 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
