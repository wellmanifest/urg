# Ticket 027: register-text-gap-source-resolution-markdown-dockuri

- **ID**: ticket-027
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register `render_text_gap_source_resolution_markdown` (`proc://wellmanifest-urg/render-text-gap-source-resolution-markdown/v1`) as the 12th read-only catalog operation in `operations/dockuri.json` and update `operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: Manifest contains 12 unique read-only operations with closed schemas and non-authority `HOLD` constants.
- [x] AC-02: Synthetic manifest invocation matches exact `outputSchema.required` keys, determinism, and fail-closed schema validation.
