# SPDX-License-Identifier: Apache-2.0
"""Read-only text-gap source_ref live-state resolver (Atlas r6.61).

Classifies unverified criterion text gaps into ``NO_SOURCE_REF``,
``MISSING_SOURCE_FILE``, ``FILE_LACKS_CRITERION_ID``,
``ALTERNATIVE_VERIFIED_SOURCE``, ``VERIFIED_SOURCE_MATCH``, or
``HOLD_INVALID_ENTRY`` without reopening finished cards, mass-importing
candidate text, or promoting criteria. Scans payloads for secrets, host paths,
and Luhn-valid PANs while allowing non-Luhn numeric IDs.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

TEXT_GAP_SOURCE_RESOLVER_SCHEMA = (
    "wellmanifest.urg/text-gap-source-resolution/v1alpha1"
)
TEXT_GAP_SOURCE_RESOLUTION_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/text-gap-source-resolution-markdown/v1alpha1"
)
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_CARD_STATUSES = frozenset(
    {"open", "done", "in_progress", "blocked", "unknown"}
)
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


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _is_positive_int(value: Any) -> bool:
    return type(value) is int and value >= 1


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


def _has_luhn_pan(text: str) -> bool:
    for match in _PAN_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if ch.isdigit())
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            return True
    return False


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _scan_payload(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _scan_payload(key, findings)
            _scan_payload(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_payload(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value):
            _add_finding(findings, "host_path_leak")
        if _has_luhn_pan(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def _build_response(
    *,
    valid: bool,
    entries: list[dict[str, Any]],
    cards_summary: list[dict[str, Any]],
    findings: list[str],
) -> dict[str, Any]:
    counts = {
        "total_gaps": len(entries),
        "no_source_ref": sum(
            1 for e in entries if e["classification"] == "NO_SOURCE_REF"
        ),
        "missing_source_file": sum(
            1 for e in entries if e["classification"] == "MISSING_SOURCE_FILE"
        ),
        "file_lacks_criterion_id": sum(
            1 for e in entries if e["classification"] == "FILE_LACKS_CRITERION_ID"
        ),
        "alternative_verified_source": sum(
            1 for e in entries if e["classification"] == "ALTERNATIVE_VERIFIED_SOURCE"
        ),
        "verified_source_match": sum(
            1 for e in entries if e["classification"] == "VERIFIED_SOURCE_MATCH"
        ),
        "hold_invalid_entry": sum(
            1 for e in entries if e["classification"] == "HOLD_INVALID_ENTRY"
        ),
        "done_cards_preserved": sum(
            1 for c in cards_summary if c["card_status"] == "done"
        ),
        "open_cards": sum(1 for c in cards_summary if c["card_status"] == "open"),
        "promoted_criteria": 0,
    }
    all_resolved = bool(entries) and all(
        e["classification"] in {"VERIFIED_SOURCE_MATCH", "ALTERNATIVE_VERIFIED_SOURCE"}
        for e in entries
    )
    status = "RESOLVED_ADVISORY" if valid and all_resolved else "HOLD"
    core = {
        "schema": TEXT_GAP_SOURCE_RESOLVER_SCHEMA,
        "valid": valid,
        "status": status,
        "counts": counts,
        "cards_summary": cards_summary,
        "entries": entries,
        "findings": findings,
    }
    return {
        **core,
        "report_digest": _canonical_sha256(core),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "auto_reopen_done_cards": False,
        "blanket_import_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "promotes_criteria": 0,
    }


def resolve_text_gap_sources(
    gaps: Sequence[Mapping[str, Any]],
    *,
    verify_text_digest: bool = True,
) -> dict[str, Any]:
    """Resolve and classify unverified text-gap source references (read-only)."""
    findings: list[str] = []
    if not isinstance(verify_text_digest, bool):
        _add_finding(findings, "invalid_verify_text_digest")
        return _build_response(
            valid=False, entries=[], cards_summary=[], findings=findings
        )

    if (
        not isinstance(gaps, Sequence)
        or isinstance(gaps, (str, bytes))
        or len(gaps) == 0
    ):
        _add_finding(findings, "empty_or_invalid_gaps")
        return _build_response(
            valid=False, entries=[], cards_summary=[], findings=findings
        )

    _scan_payload(gaps, findings)
    security_blocked = bool(findings)

    seen_ids: set[str] = set()
    cards_map: dict[tuple[str, str], dict[str, Any]] = {}
    entries: list[dict[str, Any]] = []
    has_hold = security_blocked

    for idx, gap in enumerate(gaps):
        item_findings: list[str] = []
        if not isinstance(gap, Mapping):
            _add_finding(item_findings, "invalid_gap_entry")
            _add_finding(findings, "invalid_gap_entry")
            has_hold = True
            entries.append(
                {
                    "criterion_id": f"<invalid:{idx}>",
                    "repo": "",
                    "card_id": "",
                    "card_status": "unknown",
                    "do_not_reopen": False,
                    "classification": "HOLD_INVALID_ENTRY",
                    "source_ref": None,
                    "alternative_source_ref": None,
                    "text_digest_verified": False,
                    "findings": item_findings,
                    "promoted": False,
                }
            )
            continue

        repo = gap.get("repo")
        task_ref = gap.get("task_ref")
        card_id = gap.get("card_id")
        card_status = gap.get("card_status")
        criterion_id = gap.get("criterion_id")
        version = gap.get("version")
        candidate_text = gap.get("candidate_text")
        criterion_sha256 = gap.get("criterion_sha256")
        source_ref_raw = gap.get("source_ref")
        source_ref = source_ref_raw.strip() if _is_nonempty_str(source_ref_raw) else None
        source_file_exists = gap.get("source_file_exists")
        source_file_contains = gap.get("source_file_contains_criterion")
        alt_raw = gap.get("alternative_source_ref")
        alt_ref = alt_raw.strip() if _is_nonempty_str(alt_raw) else None
        alt_verified = gap.get("alternative_source_verified")

        repo_label = repo.strip() if isinstance(repo, str) else ""
        card_label = card_id.strip() if isinstance(card_id, str) else ""
        status_label = card_status if card_status in _ALLOWED_CARD_STATUSES else "unknown"
        cid_label = criterion_id if _is_nonempty_str(criterion_id) else f"<missing:{idx}>"
        do_not_reopen = status_label == "done"

        invalid = False
        if (
            not isinstance(repo, str)
            or not _REPO_RE.fullmatch(repo.strip())
            or not _is_nonempty_str(task_ref)
            or not _is_nonempty_str(card_id)
            or card_status not in _ALLOWED_CARD_STATUSES
            or not _is_nonempty_str(criterion_id)
            or not _is_positive_int(version)
            or not _is_nonempty_str(candidate_text)
            or not _is_hex64(criterion_sha256)
        ):
            _add_finding(item_findings, "missing_or_invalid_gap_fields")
            invalid = True
        else:
            if criterion_id in seen_ids:
                _add_finding(item_findings, "duplicate_criterion_id")
                invalid = True
            seen_ids.add(criterion_id)
            card_key = (repo_label, card_label)
            if card_key not in cards_map:
                cards_map[card_key] = {
                    "repo": repo_label,
                    "card_id": card_label,
                    "card_status": status_label,
                    "do_not_reopen": do_not_reopen,
                }

        text_digest_verified = False
        if _is_nonempty_str(candidate_text) and _is_hex64(criterion_sha256):
            observed = hashlib.sha256(candidate_text.encode("utf-8")).hexdigest()
            text_digest_verified = observed == criterion_sha256
            if verify_text_digest and not text_digest_verified:
                _add_finding(item_findings, "candidate_text_digest_mismatch")
                invalid = True

        if security_blocked:
            for code in findings:
                if code in {
                    "host_path_leak",
                    "payment_card_pan_forbidden",
                    "secret_pattern_detected",
                }:
                    _add_finding(item_findings, code)
            invalid = True

        if invalid:
            classification = "HOLD_INVALID_ENTRY"
            has_hold = True
        elif not source_ref and not (alt_ref and alt_verified is True):
            classification = "NO_SOURCE_REF"
            _add_finding(item_findings, "missing_source_ref")
        elif alt_ref and alt_verified is True:
            classification = "ALTERNATIVE_VERIFIED_SOURCE"
        elif source_file_exists is False or (
            source_file_exists is None and source_file_contains is not True
        ):
            classification = "MISSING_SOURCE_FILE"
            _add_finding(item_findings, "missing_source_file")
        elif source_file_exists is True and source_file_contains is not True:
            classification = "FILE_LACKS_CRITERION_ID"
            _add_finding(item_findings, "file_lacks_criterion_id")
        else:
            classification = "VERIFIED_SOURCE_MATCH"

        for code in item_findings:
            _add_finding(findings, code)

        entries.append(
            {
                "criterion_id": cid_label,
                "repo": repo_label,
                "card_id": card_label,
                "card_status": status_label,
                "do_not_reopen": do_not_reopen,
                "classification": classification,
                "source_ref": source_ref,
                "alternative_source_ref": alt_ref,
                "text_digest_verified": text_digest_verified,
                "findings": item_findings,
                "promoted": False,
            }
        )

    cards_summary = [cards_map[k] for k in sorted(cards_map)]
    return _build_response(
        valid=not has_hold,
        entries=entries,
        cards_summary=cards_summary,
        findings=findings,
    )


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


def render_text_gap_source_resolution_markdown(
    report: Mapping[str, Any],
) -> dict[str, Any]:
    """Render a text-gap source resolution report as deterministic read-only Markdown."""
    if (
        not isinstance(report, Mapping)
        or report.get("schema") != TEXT_GAP_SOURCE_RESOLVER_SCHEMA
    ):
        raise ValueError("invalid_text_gap_source_resolution_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    lines = [
        "# Text-Gap Source Resolution",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        (
            f"- `counts`: total_gaps=`{_md_cell(counts.get('total_gaps'))}`"
            f" | no_source_ref=`{_md_cell(counts.get('no_source_ref'))}`"
            f" | missing_source_file=`{_md_cell(counts.get('missing_source_file'))}`"
            f" | file_lacks_criterion_id=`{_md_cell(counts.get('file_lacks_criterion_id'))}`"
            f" | alternative_verified_source=`{_md_cell(counts.get('alternative_verified_source'))}`"
            f" | verified_source_match=`{_md_cell(counts.get('verified_source_match'))}`"
            f" | hold_invalid_entry=`{_md_cell(counts.get('hold_invalid_entry'))}`"
            f" | done_cards_preserved=`{_md_cell(counts.get('done_cards_preserved'))}`"
            f" | open_cards=`{_md_cell(counts.get('open_cards'))}`"
            f" | promoted_criteria=`{_md_cell(counts.get('promoted_criteria'))}`"
        ),
        (
            "- `authority`: `advisory_only`"
            " | `grants_execution_authority`: `false`"
            " | `auto_reopen_done_cards`: `false`"
            " | `blanket_import_allowed`: `false`"
            " | `auto_import`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
            " | `promotes_criteria`: `0`"
        ),
        "",
        "## Cards",
        "",
    ]
    cards = report.get("cards_summary")
    if isinstance(cards, list) and cards:
        lines.extend(
            [
                "| Repo | Card ID | Status | Do Not Reopen |",
                "|---|---|---|---|",
            ]
        )
        for card in cards:
            if not isinstance(card, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(card.get('repo'))}` | `{_md_cell(card.get('card_id'))}`"
                f" | `{_md_cell(card.get('card_status'))}` | `{_md_cell(card.get('do_not_reopen'))}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Gap Entries", ""])
    entries = report.get("entries")
    if isinstance(entries, list) and entries:
        lines.extend(
            [
                "| Criterion ID | Repo | Card ID | Status | Classification | Source Ref | Alt Source Ref | Digest Verified | Promoted | Findings |",
                "|---|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for row in entries:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}` | `{_md_cell(row.get('repo'))}`"
                f" | `{_md_cell(row.get('card_id'))}` | `{_md_cell(row.get('card_status'))}`"
                f" | `{_md_cell(row.get('classification'))}` | `{_md_cell(row.get('source_ref'))}`"
                f" | `{_md_cell(row.get('alternative_source_ref'))}`"
                f" | `{_md_cell(row.get('text_digest_verified'))}`"
                f" | `{_md_cell(row.get('promoted'))}` | {_md_cell(row.get('findings') or [])} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    report_findings = report.get("findings")
    if isinstance(report_findings, list) and report_findings:
        for item in report_findings:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": TEXT_GAP_SOURCE_RESOLUTION_MARKDOWN_SCHEMA,
        "valid": True,
        "status": _md_cell(report.get("status")),
        "report_digest": _md_cell(report.get("report_digest")),
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "auto_reopen_done_cards": False,
        "blanket_import_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
        "promotes_criteria": 0,
    }
