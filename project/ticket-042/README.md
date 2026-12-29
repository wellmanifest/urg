# Ticket 042: dockuri-lifecycle-summary-markdown

- **ID**: ticket-042
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register `render_lifecycle_summary_markdown`
(`proc://wellmanifest-urg/render-lifecycle-summary-markdown/v1`) referencing
standalone `standard/lifecycle_markdown.py` as the 19th pure read-only op in
`operations/dockuri.json`, plus smoke test in `operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares 19 closed read-only ops and `tests` + `operations` unittest suites pass (with `PR-9.json` pin preserved).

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
