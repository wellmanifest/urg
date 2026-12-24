# Ticket 002: Versioned URG gap record with URN, URT and scope (URG-01)

- **ID**: ticket-002
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-24

## Goal and scope

Implement task URG-01 from the Scope-Ecosystem r5.2 package: a gap in knowledge as
a versioned record with a URN, URT time and `scope://` address. The owner approved
this work on 2026-12-24.

Late evidence against a hypothesis (URG-02) and capability profiles (URG-03) are
not part of this ticket.

## Acceptance criteria

- [x] AC-01: A record names the point, time, area, parameter, conditions, scope, unit,
  frame, hypothesis and expected evidence. An assessment uses only what was known at
  `as_of`, keeps a refusal apart from missing data, and does not close an area with a point.
- [x] AC-02: The tests and `./project/governance-check.sh` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 68/100 |
| Complexity | L |
| Estimated effort | 82 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
