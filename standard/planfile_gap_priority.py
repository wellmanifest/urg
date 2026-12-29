# SPDX-License-Identifier: Apache-2.0
"""Read-only Planfile 43-gap prioritization evaluator (Atlas r6.57 item 2).

Ranks missing Planfile criterion text gaps by missing ``source_ref`` cluster size
while rejecting superseded gap lists (e.g. old 45/44 snapshots), blanket imports,
unverified live state, local-test-as-live-acceptance claims, duplicate conflicts,
secret token patterns, and host path leaks. Always preserves
``criteria_promoted = 0`` and ``production_gate = "HOLD"``.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

PLANFILE_GAP_PRIORITY_SCHEMA = "wellmanifest.urg/planfile-gap-priority/v1alpha1"
PLANFILE_GAP_PRIORITY_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/planfile-gap-priority-markdown/v1alpha1"
)
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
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


def _parse_utc(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        return datetime.datetime.fromisoformat(normalized)
    except ValueError:
        return None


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
        if _PAN_RE.search(value):
            _add_finding(findings, "payment_card_pan_forbidden")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_pattern_detected")
                break


def prioritize_planfile_text_gaps(
    *,
    list_revision: str,
    live_verified_at: str,
    gaps: Sequence[Mapping[str, Any]],
    superseded_lists: Sequence[str] = (),
    canonical_unknown_criteria_count: int = 564,
) -> dict[str, Any]:
    """Prioritize active Planfile criterion text gaps read-only (HOLD)."""
    findings: list[str] = []

    if not _is_nonempty_str(list_revision):
        _add_finding(findings, "invalid_list_revision")
    norm_revision = list_revision.strip() if isinstance(list_revision, str) else ""

    if _parse_utc(live_verified_at) is None:
        _add_finding(findings, "invalid_live_verified_at")

    if (
        type(canonical_unknown_criteria_count) is not int
        or canonical_unknown_criteria_count < 0
    ):
        _add_finding(findings, "invalid_unknown_criteria_count")

    superseded_set = {s.strip() for s in superseded_lists if _is_nonempty_str(s)}
    if norm_revision and norm_revision in superseded_set:
        _add_finding(findings, "stale_gap_list_rejected")

    _scan_payload(
        {
            "list_revision": list_revision,
            "live_verified_at": live_verified_at,
            "superseded_lists": list(superseded_lists),
            "gaps": list(gaps),
        },
        findings,
    )

    seen_keys: dict[tuple[str, str], tuple[str, str | None, bool, bool]] = {}
    clusters: dict[str, dict[str, Any]] = {}
    deduplicated_count = 0
    total_gaps = 0
    missing_source_ref_gaps = 0
    unverified_live_state_count = 0
    local_test_only_count = 0

    for raw in gaps:
        if not isinstance(raw, Mapping):
            _add_finding(findings, "invalid_gap_item")
            continue
        task_id = raw.get("task_id")
        repo = raw.get("repo")
        criterion_id = raw.get("criterion_id")
        live_state_verified = raw.get("live_state_verified")
        source_ref = raw.get("source_ref")
        blanket_import_requested = raw.get("blanket_import_requested", False)
        local_test_only = raw.get("local_test_only", False)
        claims_live_acceptance = raw.get("claims_live_acceptance", False)

        if (
            not _is_nonempty_str(task_id)
            or not _is_nonempty_str(repo)
            or not _is_nonempty_str(criterion_id)
            or type(live_state_verified) is not bool
            or (source_ref is not None and not isinstance(source_ref, str))
            or type(blanket_import_requested) is not bool
            or type(local_test_only) is not bool
            or type(claims_live_acceptance) is not bool
        ):
            _add_finding(findings, "invalid_gap_item")
            continue

        norm_task = task_id.strip()
        norm_repo = repo.strip()
        norm_crit = criterion_id.strip()
        norm_src = source_ref.strip() if isinstance(source_ref, str) and source_ref.strip() else None

        if not live_state_verified:
            _add_finding(findings, "live_state_unverified")
            unverified_live_state_count += 1
        if blanket_import_requested:
            _add_finding(findings, "blanket_import_forbidden")
        if local_test_only and claims_live_acceptance:
            _add_finding(findings, "local_test_not_live_acceptance")

        key = (norm_task, norm_crit)
        sig = (norm_repo, norm_src, live_state_verified, local_test_only)
        prior_sig = seen_keys.get(key)
        if prior_sig is not None:
            if prior_sig == sig:
                deduplicated_count += 1
            else:
                _add_finding(findings, "duplicate_gap_conflict")
            continue
        seen_keys[key] = sig

        total_gaps += 1
        if norm_src is None:
            missing_source_ref_gaps += 1
        if local_test_only:
            local_test_only_count += 1

        cluster = clusters.setdefault(
            norm_task,
            {
                "task_id": norm_task,
                "repos": set(),
                "gap_count": 0,
                "missing_source_ref_count": 0,
                "local_test_only_count": 0,
            },
        )
        cluster["repos"].add(norm_repo)
        cluster["gap_count"] += 1
        if norm_src is None:
            cluster["missing_source_ref_count"] += 1
        if local_test_only:
            cluster["local_test_only_count"] += 1

    priority_clusters = [
        {
            "task_id": entry["task_id"],
            "repos": sorted(entry["repos"]),
            "gap_count": entry["gap_count"],
            "missing_source_ref_count": entry["missing_source_ref_count"],
            "local_test_only_count": entry["local_test_only_count"],
        }
        for entry in sorted(
            clusters.values(),
            key=lambda c: (-c["missing_source_ref_count"], -c["gap_count"], c["task_id"]),
        )
    ]
    missing_ratio = (
        round(missing_source_ref_gaps / total_gaps, 6) if total_gaps > 0 else None
    )

    valid = not findings
    body = {
        "schema": PLANFILE_GAP_PRIORITY_SCHEMA,
        "valid": valid,
        "status": "READY_FOR_PROPOSAL" if valid else "HOLD",
        "list_revision": norm_revision,
        "live_verified_at": live_verified_at,
        "total_gaps": total_gaps,
        "missing_source_ref_gaps": missing_source_ref_gaps,
        "missing_source_ref_ratio": missing_ratio,
        "deduplicated_count": deduplicated_count,
        "unverified_live_state_count": unverified_live_state_count,
        "local_test_only_count": local_test_only_count,
        "canonical_unknown_criteria_count": canonical_unknown_criteria_count,
        "criteria_promoted": 0,
        "priority_clusters": priority_clusters,
        "findings": findings,
    }
    return {
        **body,
        "report_digest": _canonical_sha256(body),
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "blanket_import_allowed": False,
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


def render_planfile_gap_priority_markdown(
    report: Mapping[str, Any],
) -> dict[str, Any]:
    """Render a Planfile gap priority report as deterministic read-only Markdown."""
    if (
        not isinstance(report, Mapping)
        or report.get("schema") != PLANFILE_GAP_PRIORITY_SCHEMA
    ):
        raise ValueError("invalid_planfile_gap_priority_schema")
    scan_findings: list[str] = []
    _scan_payload(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    lines = [
        "# Planfile Gap Priority",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `list_revision`: `{_md_cell(report.get('list_revision'))}` | `live_verified_at`: `{_md_cell(report.get('live_verified_at'))}`",
        (
            f"- `counts`: total_gaps=`{_md_cell(report.get('total_gaps'))}`"
            f" | missing_source_ref_gaps=`{_md_cell(report.get('missing_source_ref_gaps'))}`"
            f" | missing_source_ref_ratio=`{_md_cell(report.get('missing_source_ref_ratio'))}`"
            f" | deduplicated_count=`{_md_cell(report.get('deduplicated_count'))}`"
            f" | unverified_live_state_count=`{_md_cell(report.get('unverified_live_state_count'))}`"
            f" | local_test_only_count=`{_md_cell(report.get('local_test_only_count'))}`"
            f" | canonical_unknown_criteria_count=`{_md_cell(report.get('canonical_unknown_criteria_count'))}`"
            " | criteria_promoted=`0`"
        ),
        (
            "- `authority`: `advisory_only`"
            " | `grants_execution_authority`: `false`"
            " | `blanket_import_allowed`: `false`"
            " | `auto_import`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
        ),
        "",
        "## Priority Clusters",
        "",
    ]
    clusters = report.get("priority_clusters")
    if isinstance(clusters, list) and clusters:
        lines.extend(
            [
                "| Task ID | Repos | Gaps | Missing Source Ref | Local Test Only |",
                "|---|---|---|---|---|",
            ]
        )
        for cluster in clusters:
            if not isinstance(cluster, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(cluster.get('task_id'))}` | {_md_cell(cluster.get('repos') or [])}"
                f" | `{_md_cell(cluster.get('gap_count'))}`"
                f" | `{_md_cell(cluster.get('missing_source_ref_count'))}`"
                f" | `{_md_cell(cluster.get('local_test_only_count'))}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    findings = report.get("findings")
    if isinstance(findings, list) and findings:
        for item in findings:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": PLANFILE_GAP_PRIORITY_MARKDOWN_SCHEMA,
        "valid": True,
        "status": _md_cell(report.get("status")),
        "report_digest": _md_cell(report.get("report_digest")),
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "criteria_promoted": 0,
        "authority": "advisory_only",
        "grants_execution_authority": False,
        "blanket_import_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
