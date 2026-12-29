# Ticket 046: dockuri-gap-definition-markdown

- **ID**: ticket-046
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Register the 21st pure read-only DockURI operation `render_gap_definition_markdown` (`proc://wellmanifest-urg/render-gap-definition-markdown/v1`) backed by standalone `standard/gap_markdown.py` with closed schemas and synthetic tests.

## Acceptance criteria

- [x] AC-01: Unit tests (`tests/` and `operations/`) and `GOV-PASS` pass.

## Verification evidence

- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_*.py' -q`: run pre-commit.
- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s operations -p 'test_*.py' -q`: run pre-commit.
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`: run pre-commit.
- Note: local tests and governance checks are not independent approval, deployment, or formal Atlas acceptance (`0/564`, `HOLD`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
