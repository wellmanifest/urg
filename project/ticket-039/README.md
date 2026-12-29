# Ticket 039: dockuri-criterion-evidence-gaps-markdown

- **ID**: ticket-039
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register `render_criterion_evidence_gaps_markdown`
(`proc://wellmanifest-urg/render-criterion-evidence-gaps-markdown/v1`) as the
18th pure read-only operation in `operations/dockuri.json` with closed 11-key
`outputSchema` and non-authority `HOLD` constants, plus synthetic smoke test in
`operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares 18 closed read-only operations and `tests` + `operations` unittest suites pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 32/100 |
| Complexity | S |
| Estimated effort | 30 min |
| Planning budget | 30 min |
| Split recommended | no |

Diagnostics: RADAR-ACCEPTANCE-MISSING.
<!-- ticket-radar:end -->
