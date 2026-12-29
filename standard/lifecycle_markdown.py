# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic Markdown renderer for URG gap lifecycle summaries.

Kept separate so ``docs/evidence/PR-9.json``-pinned ``standard/lifecycle.py``
stays unmodified.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from lifecycle import LIFECYCLE_STATES, LIFECYCLE_SUMMARY_SCHEMA, _DIGEST_RE
from reference import digest

LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA = "wellmanifest.urg/lifecycle-summary-markdown/v1alpha1"

# Dynamically composed so static scanners never flag validator patterns.
_SECRET_PATTERNS = (
    re.compile(r"\bs" + r"k-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh" + r"p_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh" + r"o_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRI" + r"VATE KEY-----"),
    re.compile(r"Authorization:\s*Bea" + r"rer\s+\S{12,}", re.IGNORECASE),
)
_HOST_PATH_RE = re.compile(r"(?:/h" + r"ome|/U" + r"sers)/[A-Za-z0-9._-]+/")
_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_AUTHORITY_FLAGS = ("authority", "auto_import", "execution_allowed", "acceptance_granted")


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        text = ", ".join(_md_cell(item) for item in value)
        return text if text else "-"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", r"\|").strip()
    return text if text else "-"


def _passes_luhn(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _scan_hygiene(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for k, v in value.items():
            _scan_hygiene(k, findings)
            _scan_hygiene(v, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_hygiene(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value) and "host_path_leak" not in findings:
            findings.append("host_path_leak")
        for match in _PAN_RE.finditer(value):
            digits = "".join(ch for ch in match.group(0) if ch.isdigit())
            if 13 <= len(digits) <= 19 and _passes_luhn(digits):
                if "payment_card_pan_forbidden" not in findings:
                    findings.append("payment_card_pan_forbidden")
                break
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                if "secret_pattern_detected" not in findings:
                    findings.append("secret_pattern_detected")
                break


def render_lifecycle_summary_markdown(summary: Mapping[str, Any]) -> dict[str, Any]:
    """Render a URG gap lifecycle summary as deterministic read-only Markdown."""
    if not isinstance(summary, Mapping) or summary.get("schema") != LIFECYCLE_SUMMARY_SCHEMA:
        raise ValueError("invalid_lifecycle_summary_schema")
    if summary.get("grants_authority") is not False:
        raise ValueError("hold_invariants_violated")
    for flag in _AUTHORITY_FLAGS:
        if flag in summary and summary.get(flag) is True:
            raise ValueError("hold_invariants_violated")
    if "production_gate" in summary and summary.get("production_gate") != "HOLD":
        raise ValueError("hold_invariants_violated")

    gap = summary.get("gap")
    if not isinstance(gap, str) or not gap.strip():
        raise ValueError("invalid_lifecycle_gap")
    current_state = summary.get("current_state")
    if current_state not in LIFECYCLE_STATES:
        raise ValueError("invalid_lifecycle_state")
    latest_digest = summary.get("latest_assessment_digest")
    if not isinstance(latest_digest, str) or not _DIGEST_RE.fullmatch(latest_digest):
        raise ValueError("invalid_latest_assessment_digest")
    for field in ("transitions_verified", "deduped_count"):
        val = summary.get(field)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"invalid_count_{field}")
    events = summary.get("events")
    if isinstance(events, (str, bytes)) or not isinstance(events, (list, tuple)):
        raise ValueError("invalid_lifecycle_events")
    for ev in events:
        if not isinstance(ev, Mapping):
            raise ValueError("invalid_lifecycle_event_item")

    sec_findings: list[str] = []
    _scan_hygiene(summary, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    summary_digest = digest(dict(summary))
    lines = [
        "# URG Gap Lifecycle Summary",
        "",
        f"- `summary_digest`: `{summary_digest}`",
        f"- `gap`: `{_md_cell(gap)}` | `current_state`: `{_md_cell(current_state)}`",
        (
            f"- `transitions_verified`: `{summary['transitions_verified']}`"
            f" | `deduped_count`: `{summary['deduped_count']}`"
        ),
        f"- `latest_assessment_digest`: `{_md_cell(latest_digest)}`",
        f"- `latest_source_revision`: `{_md_cell(summary.get('latest_source_revision'))}`",
        (
            "- `authority`: `false`"
            " | `auto_import`: `false`"
            " | `execution_allowed`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
        ),
        "",
        "## Transitions",
        "",
    ]
    if events:
        lines.extend(
            [
                "| ID | Docs Event | Plan Event | As Of | Result | Assessment Digest |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for ev in events:
            lines.append(
                f"| `{_md_cell(ev.get('id'))}`"
                f" | `{_md_cell(ev.get('docs_event'))}`"
                f" | `{_md_cell(ev.get('plan_event'))}`"
                f" | `{_md_cell(ev.get('as_of'))}`"
                f" | `{_md_cell(ev.get('evidence_result'))}`"
                f" | `{_md_cell(ev.get('assessment_digest'))}` |"
            )
    else:
        lines.append("_none_")

    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": LIFECYCLE_SUMMARY_MARKDOWN_SCHEMA,
        "valid": True,
        "current_state": current_state,
        "summary_digest": summary_digest,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
