# Ticket 031: register-evidence-join-qualification-markdown-dockuri

- **ID**: ticket-031
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Register `render_evidence_join_qualification_markdown` (`proc://wellmanifest-urg/render-evidence-join-qualification-markdown/v1`) as the 14th read-only catalog operation in `operations/dockuri.json` and update `operations/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: Manifest contains 14 unique read-only operations with closed schemas and non-authority `HOLD` constants.
- [x] AC-02: Synthetic manifest invocation matches exact `outputSchema.required` keys, determinism, and fail-closed schema validation.
