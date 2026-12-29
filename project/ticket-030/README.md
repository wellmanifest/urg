# Ticket 030: add-evidence-join-qualification-markdown-renderer

- **ID**: ticket-030
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `EVIDENCE_JOIN_MARKDOWN_SCHEMA`, single-pass `_md_cell()`, and `render_evidence_join_qualification_markdown(report)` to `standard/evidence_join_qualifier.py`, with unit tests in `tests/test_evidence_join_qualifier.py`.

## Acceptance criteria

- [x] AC-01: Deterministic Markdown rendering with single-pass pipe/newline escaping, `markdown_digest`, and non-authority `HOLD` invariants.
- [x] AC-02: Fail-closed rejection on wrong schema, secrets, host paths, and Luhn PANs.
