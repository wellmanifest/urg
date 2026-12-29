# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for URG evidence records.

Kept separate so ``standard/reference.py`` and ``PR-9.json``-pinned
``standard/lifecycle.py`` stay unmodified.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from assessment_markdown import _md_cell, _scan_hygiene
from reference import UrgError, digest, validate_evidence

EVIDENCE_RECORD_MARKDOWN_SCHEMA = "wellmanifest.urg/evidence-record-markdown/v1alpha1"


def _format_value(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, Mapping):
        vtype = _md_cell(value.get("type"))
        vval = _md_cell(value.get("value"))
        return f"{vtype}:{vval}"
    return _md_cell(value)


def render_evidence_record_markdown(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and render a URG evidence record as deterministic read-only Markdown."""
    sec_findings: list[str] = []
    _scan_hygiene(evidence, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    if not isinstance(evidence, Mapping):
        raise ValueError("invalid_evidence_payload")
    try:
        validate_evidence(dict(evidence))
    except UrgError as exc:
        raise ValueError(f"{exc.code}: {exc}") from exc

    evidence_digest = digest(dict(evidence))
    lines = [
        "# URG Evidence Record",
        "",
        f"- `id`: `{_md_cell(evidence['id'])}` | `outcome`: `{_md_cell(evidence['outcome'])}`",
        f"- `evidence_digest`: `{evidence_digest}`",
        f"- `source`: `{_md_cell(evidence['source'])}`",
        f"- `scope`: `{_md_cell(evidence['scope'])}`",
        "",
        "## Observation",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `target` | `{_md_cell(evidence['target'])}` |",
        f"| `property` | `{_md_cell(evidence['property'])}` |",
        f"| `unit` | `{_md_cell(evidence['unit'])}` |",
        f"| `frame` | `{_md_cell(evidence['frame'])}` |",
        f"| `phenomenon` | `{_md_cell(evidence['phenomenon'])}` |",
        f"| `known_at` | `{_md_cell(evidence['known_at'])}` |",
        f"| `value` | `{_format_value(evidence.get('value'))}` |",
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
        "schema": EVIDENCE_RECORD_MARKDOWN_SCHEMA,
        "valid": True,
        "evidence_id": evidence["id"],
        "outcome": evidence["outcome"],
        "evidence_digest": evidence_digest,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
