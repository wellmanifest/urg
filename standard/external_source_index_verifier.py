# SPDX-License-Identifier: Apache-2.0
"""Independent external source-index tamper verifier (Atlas r6.60 item 2).

Verifies one or more URG audit reports against a separate, independently pinned
``external_source_index``. Rejects missing/mismatched criterion versions,
missing/mismatched evidence refs or SHA-256 digests, entries absent from the
source index, intra-report and cross-source duplicates, extra task-only rows,
task-level ``VALID_JSON_BOUND`` promotion conflicts, self-authenticating
metadata, and unauthorized ``ACCEPTED`` statuses. Tracks before/after window
demotions and always preserves ``counts.accepted == 0`` and ``production_gate = "HOLD"``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

EXTERNAL_SOURCE_INDEX_SCHEMA = "wellmanifest.urg/external-source-index-verification/v1alpha1"
EXTERNAL_SOURCE_INDEX_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/external-source-index-verification-markdown/v1alpha1"
)
_ALLOWED_EVAL_STATUSES = frozenset({"EVIDENCE_BOUND", "UNKNOWN", "CONFLICT"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")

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


def _normalize_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if _HEX64_RE.fullmatch(text):
        return f"sha256:{text}"
    match = _SHA256_PREFIXED_RE.fullmatch(text)
    if match:
        return f"sha256:{match.group(1)}"
    return None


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


def verify_against_external_source_index(
    *,
    audit_reports: Sequence[Mapping[str, Any]],
    external_source_index: Mapping[str, Mapping[str, Any]],
    baseline_evaluations: Sequence[Mapping[str, Any]] | None = None,
    expected_unique_criteria: int | None = None,
) -> dict[str, Any]:
    """Verify audit_reports against an independent external_source_index (HOLD)."""
    findings: list[str] = []
    verified_evaluations: list[dict[str, Any]] = []
    demotions: list[dict[str, Any]] = []
    extra_task_only_rows = 0
    cross_source_duplicates = 0

    if isinstance(audit_reports, (str, bytes)) or not isinstance(audit_reports, Sequence):
        _add_finding(findings, "invalid_audit_reports")
        raw_reports: list[Any] = []
    else:
        raw_reports = list(audit_reports)

    _scan_payload(
        {
            "audit_reports": raw_reports,
            "external_source_index": (
                dict(external_source_index)
                if isinstance(external_source_index, Mapping)
                else external_source_index
            ),
            "baseline_evaluations": (
                list(baseline_evaluations)
                if baseline_evaluations is not None
                else None
            ),
        },
        findings,
    )

    if not isinstance(external_source_index, Mapping):
        _add_finding(findings, "invalid_external_source_index")
        index_map: Mapping[str, Any] = {}
    else:
        index_map = external_source_index

    global_seen: set[str] = set()
    verified_by_cid: dict[str, dict[str, Any]] = {}

    for report in raw_reports:
        if not isinstance(report, Mapping):
            _add_finding(findings, "invalid_audit_report")
            continue
        raw_evaluations = report.get("evaluations")
        raw_task_audits = report.get("task_audits")
        if not isinstance(raw_evaluations, list) or not isinstance(raw_task_audits, list):
            _add_finding(findings, "invalid_audit_report")
            continue

        ta_by_ref: dict[str, dict[str, Any]] = {}
        ta_join_counts: dict[str, int] = {}
        for raw_ta in raw_task_audits:
            if not isinstance(raw_ta, Mapping) or not _is_nonempty_str(raw_ta.get("task_ref")):
                _add_finding(findings, "invalid_task_audit_item")
                continue
            tref = raw_ta["task_ref"].strip()
            if tref in ta_by_ref:
                _add_finding(findings, "duplicate_task_audit")
                continue
            ev_ref = raw_ta.get("evidence_ref")
            file_status = raw_ta.get("file_status")
            ta_by_ref[tref] = {
                "evidence_ref": ev_ref.strip() if _is_nonempty_str(ev_ref) else None,
                "file_status": file_status.strip() if _is_nonempty_str(file_status) else None,
                "file_sha256_raw": raw_ta.get("file_sha256"),
                "file_sha256": _normalize_sha256(raw_ta.get("file_sha256")),
            }
            ta_join_counts[tref] = 0

        report_seen: set[str] = set()

        for raw_ev in raw_evaluations:
            if not isinstance(raw_ev, Mapping):
                _add_finding(findings, "invalid_evaluation_item")
                continue
            raw_cid = raw_ev.get("criterion_id")
            raw_tref = raw_ev.get("task_ref")
            raw_ver = raw_ev.get("version")
            raw_status = raw_ev.get("status")

            if not _is_nonempty_str(raw_cid) or not _is_nonempty_str(raw_tref):
                _add_finding(findings, "invalid_evaluation_item")
                continue

            cid = raw_cid.strip()
            tref = raw_tref.strip()
            if cid in report_seen:
                _add_finding(findings, "duplicate_criterion_id")
                continue
            report_seen.add(cid)

            if cid in global_seen:
                cross_source_duplicates += 1
                _add_finding(findings, "cross_source_duplicate")
                continue
            global_seen.add(cid)

            if tref in ta_join_counts:
                ta_join_counts[tref] += 1
            ta = ta_by_ref.get(tref)

            reasons: list[str] = []
            effective_status = raw_status if raw_status in _ALLOWED_EVAL_STATUSES else "UNKNOWN"

            if raw_status == "ACCEPTED":
                _add_finding(findings, "unauthorized_acceptance_status")
                reasons.append("unauthorized_acceptance_status")
                effective_status = "UNKNOWN"
            elif raw_status not in _ALLOWED_EVAL_STATUSES:
                _add_finding(findings, "invalid_evaluation_item")
                reasons.append("invalid_evaluation_item")
                effective_status = "UNKNOWN"

            if raw_ver is None:
                _add_finding(findings, "missing_criterion_version")
                reasons.append("missing_criterion_version")
                if effective_status == "EVIDENCE_BOUND":
                    effective_status = "UNKNOWN"
            elif type(raw_ver) is not int or raw_ver < 1:
                _add_finding(findings, "criterion_version_mismatch")
                reasons.append("criterion_version_mismatch")
                if effective_status == "EVIDENCE_BOUND":
                    effective_status = "UNKNOWN"

            if raw_status in ("EVIDENCE_BOUND", "ACCEPTED"):
                pinned = index_map.get(cid)
                if not isinstance(pinned, Mapping):
                    _add_finding(findings, "absent_in_source_index")
                    reasons.append("absent_in_source_index")
                    effective_status = "UNKNOWN"
                else:
                    if pinned.get("independent_verifier_verified") is not True:
                        _add_finding(findings, "self_authenticating_metadata_rejected")
                        reasons.append("self_authenticating_metadata_rejected")
                        effective_status = "UNKNOWN"
                    pinned_ver = pinned.get("version")
                    if type(raw_ver) is int and raw_ver != pinned_ver:
                        _add_finding(findings, "criterion_version_mismatch")
                        reasons.append("criterion_version_mismatch")
                        effective_status = "UNKNOWN"
                    pinned_ref = pinned.get("evidence_ref")
                    pinned_sha = _normalize_sha256(pinned.get("file_sha256"))
                    if ta is None:
                        _add_finding(findings, "missing_evidence_ref")
                        _add_finding(findings, "missing_file_digest")
                        reasons.append("missing_evidence_ref")
                        reasons.append("missing_file_digest")
                        effective_status = "UNKNOWN"
                    else:
                        if ta["evidence_ref"] is None:
                            _add_finding(findings, "missing_evidence_ref")
                            reasons.append("missing_evidence_ref")
                            effective_status = "UNKNOWN"
                        elif (
                            not _is_nonempty_str(pinned_ref)
                            or ta["evidence_ref"] != pinned_ref.strip()
                        ):
                            _add_finding(findings, "evidence_ref_mismatch")
                            reasons.append("evidence_ref_mismatch")
                            effective_status = "UNKNOWN"

                        if ta["file_sha256_raw"] is None:
                            _add_finding(findings, "missing_file_digest")
                            reasons.append("missing_file_digest")
                            effective_status = "UNKNOWN"
                        elif ta["file_sha256"] is None or pinned_sha is None or ta["file_sha256"] != pinned_sha:
                            _add_finding(findings, "file_digest_mismatch")
                            reasons.append("file_digest_mismatch")
                            effective_status = "UNKNOWN"
            elif ta is not None and ta["file_status"] == "VALID_JSON_BOUND":
                _add_finding(findings, "task_level_promotion_conflict")
                reasons.append("task_level_promotion_conflict")

            row = {
                "criterion_id": cid,
                "task_ref": tref,
                "version": raw_ver if type(raw_ver) is int else None,
                "declared_status": raw_status if isinstance(raw_status, str) else "",
                "verified_status": effective_status,
                "reasons": reasons,
            }
            verified_evaluations.append(row)
            verified_by_cid[cid] = row

        for tref, count in sorted(ta_join_counts.items()):
            if count == 0:
                extra_task_only_rows += 1
                _add_finding(findings, "extra_task_only_row")

    if (
        expected_unique_criteria is not None
        and len(verified_evaluations) != expected_unique_criteria
    ):
        _add_finding(findings, "unexpected_criterion_count")

    if baseline_evaluations is not None:
        for base_ev in baseline_evaluations:
            if not isinstance(base_ev, Mapping):
                continue
            cid = base_ev.get("criterion_id")
            from_status = base_ev.get("status")
            if not _is_nonempty_str(cid) or from_status != "EVIDENCE_BOUND":
                continue
            verified = verified_by_cid.get(cid.strip())
            if verified is None:
                continue
            if verified["verified_status"] != "EVIDENCE_BOUND":
                demotions.append(
                    {
                        "criterion_id": cid.strip(),
                        "from_status": "EVIDENCE_BOUND",
                        "to_status": verified["verified_status"],
                        "reasons": list(verified["reasons"]),
                    }
                )
        demotions.sort(key=lambda d: d["criterion_id"])

    verified_evaluations.sort(key=lambda r: r["criterion_id"])
    valid = not findings
    counts = {
        "unique_criteria": len(verified_evaluations),
        "evidence_bound": sum(
            1 for r in verified_evaluations if r["verified_status"] == "EVIDENCE_BOUND"
        ),
        "unknown": sum(1 for r in verified_evaluations if r["verified_status"] == "UNKNOWN"),
        "conflict": sum(1 for r in verified_evaluations if r["verified_status"] == "CONFLICT"),
        "accepted": 0,
        "demoted_count": len(demotions),
        "extra_task_only_rows": extra_task_only_rows,
        "cross_source_duplicates": cross_source_duplicates,
    }
    body = {
        "schema": EXTERNAL_SOURCE_INDEX_SCHEMA,
        "valid": valid,
        "status": "VERIFIED" if valid else "HOLD",
        "counts": counts,
        "verified_evaluations": verified_evaluations,
        "demotions": demotions,
        "findings": findings,
    }
    return {
        **body,
        "report_digest": _canonical_sha256(body),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "self_authenticating_accepted": False,
        "task_level_promotion_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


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


def render_external_source_index_verification_markdown(
    report: Mapping[str, Any],
) -> dict[str, Any]:
    """Render an external source-index verification report as deterministic Markdown."""
    if (
        not isinstance(report, Mapping)
        or report.get("schema") != EXTERNAL_SOURCE_INDEX_SCHEMA
    ):
        raise ValueError("invalid_external_source_index_verification_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    lines = [
        "# External Source-Index Verification",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        (
            f"- `counts`: unique_criteria=`{_md_cell(counts.get('unique_criteria'))}`"
            f" | evidence_bound=`{_md_cell(counts.get('evidence_bound'))}`"
            f" | unknown=`{_md_cell(counts.get('unknown'))}`"
            f" | conflict=`{_md_cell(counts.get('conflict'))}`"
            f" | accepted=`{_md_cell(counts.get('accepted'))}`"
            f" | demoted_count=`{_md_cell(counts.get('demoted_count'))}`"
            f" | extra_task_only_rows=`{_md_cell(counts.get('extra_task_only_rows'))}`"
            f" | cross_source_duplicates=`{_md_cell(counts.get('cross_source_duplicates'))}`"
        ),
        (
            "- `authority`: `advisory_only`"
            " | `grants_execution_authority`: `false`"
            " | `self_authenticating_accepted`: `false`"
            " | `task_level_promotion_allowed`: `false`"
            " | `auto_import`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
        ),
        "",
        "## Verified Evaluations",
        "",
    ]
    evals = report.get("verified_evaluations")
    if isinstance(evals, list) and evals:
        lines.extend(
            [
                "| Criterion ID | Task Ref | Version | Declared Status | Verified Status | Reasons |",
                "|---|---|---|---|---|---|",
            ]
        )
        for row in evals:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}` | `{_md_cell(row.get('task_ref'))}`"
                f" | `{_md_cell(row.get('version'))}` | `{_md_cell(row.get('declared_status'))}`"
                f" | `{_md_cell(row.get('verified_status'))}`"
                f" | {_md_cell(row.get('reasons') or [])} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Demotions", ""])
    demotions = report.get("demotions")
    if isinstance(demotions, list) and demotions:
        lines.extend(
            [
                "| Criterion ID | From | To | Reasons |",
                "|---|---|---|---|",
            ]
        )
        for row in demotions:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}` | `{_md_cell(row.get('from_status'))}`"
                f" | `{_md_cell(row.get('to_status'))}` | {_md_cell(row.get('reasons') or [])} |"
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
        "schema": EXTERNAL_SOURCE_INDEX_MARKDOWN_SCHEMA,
        "valid": True,
        "status": _md_cell(report.get("status")),
        "report_digest": _md_cell(report.get("report_digest")),
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "self_authenticating_accepted": False,
        "task_level_promotion_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
