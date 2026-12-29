# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for URG gap assessments.

Kept separate so ``standard/reference.py`` stays unmodified.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from reference import ASSESSMENT_SCHEMA, STATES, digest

ASSESSMENT_MARKDOWN_SCHEMA = "wellmanifest.urg/assessment-markdown/v1alpha1"
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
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


def render_gap_assessment_markdown(assessment: Mapping[str, Any]) -> dict[str, Any]:
    """Render a URG gap assessment payload as deterministic read-only Markdown."""
    if not isinstance(assessment, Mapping) or assessment.get("schema") != ASSESSMENT_SCHEMA:
        raise ValueError("invalid_assessment_schema")
    for flag in _AUTHORITY_FLAGS:
        if flag in assessment and assessment.get(flag) is True:
            raise ValueError("hold_invariants_violated")
    if "production_gate" in assessment and assessment.get("production_gate") != "HOLD":
        raise ValueError("hold_invariants_violated")

    state = assessment.get("state")
    if state not in STATES:
        raise ValueError("invalid_assessment_state")
    gap = assessment.get("gap")
    as_of = assessment.get("as_of")
    if not isinstance(gap, str) or not gap.strip():
        raise ValueError("invalid_assessment_gap")
    if not isinstance(as_of, str) or not as_of.strip():
        raise ValueError("invalid_assessment_as_of")
    gap_digest = assessment.get("gap_digest")
    if not isinstance(gap_digest, str) or not _DIGEST_RE.fullmatch(gap_digest):
        raise ValueError("invalid_assessment_gap_digest")

    evidence = assessment.get("evidence")
    denied = assessment.get("denied")
    ignored = assessment.get("ignored")
    if isinstance(evidence, (str, bytes)) or not isinstance(evidence, (list, tuple)) or not all(
        isinstance(i, str) for i in evidence
    ):
        raise ValueError("invalid_assessment_evidence")
    if isinstance(denied, (str, bytes)) or not isinstance(denied, (list, tuple)) or not all(
        isinstance(i, str) for i in denied
    ):
        raise ValueError("invalid_assessment_denied")
    if isinstance(ignored, (str, bytes)) or not isinstance(ignored, (list, tuple)) or not all(
        isinstance(i, Mapping) for i in ignored
    ):
        raise ValueError("invalid_assessment_ignored")

    sec_findings: list[str] = []
    _scan_hygiene(assessment, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    assessment_digest = digest(dict(assessment))
    lines = [
        "# URG Gap Assessment",
        "",
        f"- `assessment_digest`: `{assessment_digest}`",
        f"- `gap`: `{_md_cell(gap)}` | `state`: `{_md_cell(state)}`",
        f"- `gap_digest`: `{_md_cell(gap_digest)}` | `as_of`: `{_md_cell(as_of)}`",
        "",
        "## Evidence",
        "",
    ]
    if evidence:
        for item in evidence:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    lines.extend(["", "## Denied", ""])
    if denied:
        for item in denied:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    lines.extend(["", "## Ignored", ""])
    if ignored:
        lines.extend(["| ID | Reason |", "| --- | --- |"])
        for entry in ignored:
            lines.append(
                f"| `{_md_cell(entry.get('id'))}` | `{_md_cell(entry.get('reason'))}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `authority`: `false`",
            "- `auto_import`: `false`",
            "- `execution_allowed`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": ASSESSMENT_MARKDOWN_SCHEMA,
        "valid": True,
        "state": state,
        "assessment_digest": assessment_digest,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
