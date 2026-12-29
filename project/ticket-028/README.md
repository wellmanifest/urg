# Ticket 028: add-external-source-index-verification-markdown-renderer

- **ID**: ticket-028
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `EXTERNAL_SOURCE_INDEX_MARKDOWN_SCHEMA`, single-pass `_md_cell()`, and `render_external_source_index_verification_markdown(report)` to `standard/external_source_index_verifier.py`, with unit tests in `tests/test_external_source_index_verifier.py`.

## Acceptance criteria

- [x] AC-01: Deterministic Markdown rendering including demotions table, single-pass pipe/newline escaping, `markdown_digest`, and non-authority `HOLD` invariants.
- [x] AC-02: Fail-closed rejection on wrong schema, secrets, host paths, and Luhn PANs.
