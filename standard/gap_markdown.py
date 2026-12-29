# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for URG gap definitions.

Kept separate so ``standard/reference.py`` and ``PR-9.json``-pinned
``standard/lifecycle.py`` stay unmodified.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from assessment_markdown import _md_cell, _scan_hygiene
from reference import UrgError, digest, validate_gap

GAP_DEFINITION_MARKDOWN_SCHEMA = "wellmanifest.urg/gap-definition-markdown/v1alpha1"


def render_gap_definition_markdown(gap: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and render a URG gap definition as deterministic read-only Markdown."""
    sec_findings: list[str] = []
    _scan_hygiene(gap, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    if not isinstance(gap, Mapping):
        raise ValueError("invalid_gap_payload")
    try:
        validate_gap(dict(gap))
    except UrgError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    gap_digest = digest(dict(gap))
    lines = [
        "# URG Gap Definition",
        "",
        f"- `id`: `{_md_cell(gap['id'])}` | `revision`: `{_md_cell(gap['revision'])}`",
        f"- `gap_digest`: `{gap_digest}`",
        f"- `scope`: `{_md_cell(gap['scope'])}`",
        "",
        "## Subject & Observation Window",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `target` | `{_md_cell(gap['target'])}` |",
        f"| `property` | `{_md_cell(gap['property'])}` |",
        f"| `unit` | `{_md_cell(gap['unit'])}` |",
        f"| `frame` | `{_md_cell(gap['frame'])}` |",
        f"| `phenomenon` | `{_md_cell(gap['phenomenon'])}` |",
        f"| `recognized_at` | `{_md_cell(gap['recognized_at'])}` |",
        f"| `recorded_at` | `{_md_cell(gap['recorded_at'])}` |",
        "",
        "## Expected Evidence",
        "",
        f"{_md_cell(gap['expected_evidence'])}",
        "",
        "## Authority Boundaries",
        "",
        "- `authority`: `false`",
        "- `auto_import`: `false`",
        "- `execution_allowed`: `false`",
        "- `acceptance_granted`: `false`",
        "- `production_gate`: `HOLD`",
    ]
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": GAP_DEFINITION_MARKDOWN_SCHEMA,
        "valid": True,
        "gap_id": gap["id"],
        "gap_digest": gap_digest,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
