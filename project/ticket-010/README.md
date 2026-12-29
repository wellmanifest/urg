# Ticket 010: Add read-only DockURI manifest for URG validation, assessment, and lifecycle verification

- **ID**: ticket-010
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Declare a closed, read-only DockURI catalog manifest (`operations/dockuri.json`, `wellmanifest.dockuri/manifest/v1`) binding 4 existing `wellmanifest/urg` pure/read callables (`validate_gap`, `assess`, `replay`, `verify_lifecycle_history`) without granting execution, import, or approval authority. Place unit tests under `operations/test_dockuri_manifest.py` matching the `integration` workstream boundary (`operations/**`).

## Acceptance criteria

- [x] AC-01: `operations/dockuri.json` declares `schema: "wellmanifest.dockuri/manifest/v1"`, `app: "wellmanifest-urg"`, `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`, and 4 unique pure/read operations with closed input schemas.
- [x] AC-02: `operations/test_dockuri_manifest.py` verifies strict duplicate-free JSON, secret-freedom, unique URIs/IDs, callable `runtimeRef` resolution under `standard/`, and exact parameter-name match against `inspect.signature`.
- [x] AC-03: Existing `tests/` suite, `operations/test_dockuri_manifest.py`, `ruff check`, `./project/governance-check.sh`, and `wellman check` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
