# Ticket 003: Bind late evidence to the original gap and hypothesis (URG-02)

- **ID**: ticket-003
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-24

## Goal and scope

Implement task URG-02 from the Scope-Ecosystem r5.2 package: bind late evidence to
the original gap state and hypothesis, and replay an earlier view.

## Acceptance criteria

- [x] AC-01: Replay at an earlier `as_of` gives the same bytes after later records are added.
- [x] AC-02: A corrected hypothesis or address does not hide the earlier refuted hypothesis.
- [x] AC-03: The local governance gate passes.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | L |
| Estimated effort | 79 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
