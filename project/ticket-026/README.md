# Ticket 026: add-text-gap-source-resolution-markdown-renderer

- **ID**: ticket-026
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `TEXT_GAP_SOURCE_RESOLUTION_MARKDOWN_SCHEMA`, single-pass `_md_cell()`, and `render_text_gap_source_resolution_markdown(report)` to `standard/text_gap_source_resolver.py` for Atlas r6.62 Parallel P0, with unit tests in `tests/test_text_gap_source_resolver.py`.

## Acceptance criteria

- [x] AC-01: Deterministic Markdown rendering with single-pass pipe/newline escaping, `markdown_digest`, and all non-authority `HOLD` invariants.
- [x] AC-02: Fail-closed rejection on wrong schema, secrets, host paths, and Luhn PANs.
