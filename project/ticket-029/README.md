# Ticket 029: register-external-source-index-verification-markdown-dockuri

- **ID**: ticket-029
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register `render_external_source_index_verification_markdown` (`proc://wellmanifest-urg/render-external-source-index-verification-markdown/v1`) as the 13th read-only catalog operation in `operations/dockuri.json` and update `operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: Manifest contains 13 unique read-only operations with closed schemas and non-authority `HOLD` constants.
- [x] AC-02: Synthetic manifest invocation matches exact `outputSchema.required` keys, determinism, and fail-closed schema validation.
