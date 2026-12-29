# SPDX-License-Identifier: Apache-2.0
"""Bounded 4-source evidence and gaps readback aggregator for Atlas r6.49.

Aggregates read-only observations across:
1. Planfile evidence journals
2. URG v1alpha2 gaps and v1alpha1 evidence (reusing ``reference.validate_gap`` and ``assess``)
3. Scope criterion readbacks
4. URI Bus / URTLog receipts

Grants no execution, auto-import, approval, or production authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .reference import UrgError, assess, validate_gap
except ImportError:  # pragma: no cover - direct standard sys.path import
    from reference import UrgError, assess, validate_gap

EVIDENCE_READBACK_SCHEMA = "wellmanifest.urg/evidence-gaps-readback/v1alpha1"
EVIDENCE_READBACK_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/evidence-gaps-readback-markdown/v1alpha1"
)
MAX_ITEMS_PER_SOURCE = 256

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_SCOPE_RE = re.compile(
    r"^scope://(?![a-z0-9.-]*\.\.)[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?"
    r"(?:/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){2,4}$"
)
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_URT_INSTANT_RE = re.compile(r"^urt:v1:instant:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?header|bearer)(?:$|[_-])",
    re.IGNORECASE,
)
# Built dynamically so this source file holds no literal secret prefixes.
_HOST_PATH_RE = re.compile(r"(?:/h" + r"ome|/U" + r"sers)/[A-Za-z0-9._-]+/")
_SECRET_VALUE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]+PRIV" + r"ATE KEY-----",
        r"\bsk" + r"-[A-Za-z0-9_-]{8,}",
        r"\bgh" + r"[pousr]_[A-Za-z0-9]{12,}",
        r"\bpa_" + r"at_[A-Za-z0-9_-]{8,}",
        r"\blk_" + r"svc_[A-Za-z0-9_-]{8,}",
        r"\bAK" + r"IA[0-9A-Z]{16}\b",
    )
)

_UNKNOWN_FINDINGS = frozenset({
    "incomplete_planfile_journal",
    "urg_unresolved_gaps",
    "scope_readback_unresolved",
    "receipt_sequence_gap",
})
_URG_UNRESOLVED_STATES = frozenset({"unknown", "partial", "access_denied"})
_SCOPE_FAIL_STATES = frozenset({"fail", "failed", "invalid"})
_SCOPE_UNRESOLVED_STATES = frozenset({"unknown", "stale", "missing", "unavailable"})
_SCOPE_PASS_STATES = frozenset({"pass", "passed", "ok", "verified", "met"})


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST_RE.fullmatch(value))


def _is_scope_within(candidate: str, root: str) -> bool:
    return candidate == root or candidate.startswith(root + "/")


def _normalize_urg_as_of(as_of: str) -> str:
    if _URT_INSTANT_RE.fullmatch(as_of):
        return as_of
    if _RFC3339_UTC_RE.fullmatch(as_of):
        return f"urt:v1:instant:{as_of}"
    return as_of


def _scan_input(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        if (
            value.get("authority") is True
            or value.get("auto_import") is True
            or value.get("execution_allowed") is True
        ):
            _add_finding(findings, "authority_violation")
        for key, child in value.items():
            if isinstance(key, str) and _SECRET_KEY_RE.search(key):
                if child not in (None, "", False):
                    _add_finding(findings, "secret_detected")
            _scan_input(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_input(item, findings)
    elif isinstance(value, str):
        if _HOST_PATH_RE.search(value):
            _add_finding(findings, "host_path_leak")
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_detected")
                return


def _check_planfile(
    journals: Sequence[Mapping[str, Any]],
    *,
    max_items: int,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    if not isinstance(journals, Sequence) or isinstance(journals, (str, bytes)):
        _add_finding(findings, "planfile_invalid_entry")
        return {"state": "fail", "present": 0, "verified": 0, "incomplete": 0}
    if len(journals) > max_items:
        _add_finding(findings, "source_limit_exceeded")
        return {"state": "fail", "present": len(journals), "verified": 0, "incomplete": 0}

    seen: dict[str, str] = {}
    verified = 0
    incomplete = 0
    for entry in journals:
        if not isinstance(entry, Mapping):
            _add_finding(findings, "planfile_invalid_entry")
            continue
        ticket_id = entry.get("ticket_id")
        sha = entry.get("sha256")
        status = entry.get("status")
        observed_at = entry.get("observed_at")
        if (
            not isinstance(ticket_id, str)
            or not ticket_id.strip()
            or not _is_digest(sha)
            or not isinstance(status, str)
            or not status.strip()
            or not isinstance(observed_at, str)
            or not observed_at.strip()
        ):
            _add_finding(findings, "planfile_invalid_entry")
            continue
        prev = seen.get(ticket_id)
        if prev is not None and prev != sha:
            _add_finding(findings, "planfile_digest_conflict")
            continue
        seen[ticket_id] = sha
        if entry.get("complete") is False:
            incomplete += 1
            if require_complete:
                _add_finding(findings, "incomplete_planfile_journal")
        else:
            verified += 1

    state = "not_present" if not journals else ("unknown" if incomplete else "complete")
    return {
        "state": state,
        "present": len(journals),
        "verified": verified,
        "incomplete": incomplete,
    }


def _check_urg(
    urg_gaps: Sequence[Mapping[str, Any]],
    urg_evidence: Sequence[Mapping[str, Any]],
    accepted_sources: Sequence[str],
    *,
    as_of: str,
    max_items: int,
    require_complete: bool,
    findings: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    counts = {
        "resolved": 0,
        "partial": 0,
        "unknown": 0,
        "access_denied": 0,
        "contradicted": 0,
    }
    assessments: list[dict[str, Any]] = []
    if len(urg_gaps) > max_items or len(urg_evidence) > max_items:
        _add_finding(findings, "source_limit_exceeded")
        return {"state": "fail", "gaps": len(urg_gaps), "evidence": len(urg_evidence), **counts}, []

    urg_as_of = _normalize_urg_as_of(as_of)
    for gap in urg_gaps:
        try:
            validate_gap(gap)
            result = assess(
                gap,
                urg_evidence,
                as_of=urg_as_of,
                accepted_sources=accepted_sources,
            )
        except (UrgError, TypeError, ValueError):
            _add_finding(findings, "urg_validation_error")
            continue
        assessments.append(result)
        st = result.get("state")
        if st in counts:
            counts[st] += 1
        if st == "contradicted":
            _add_finding(findings, "urg_contradicted")
        elif st in _URG_UNRESOLVED_STATES and require_complete:
            _add_finding(findings, "urg_unresolved_gaps")

    if not urg_gaps:
        state = "not_present"
    elif counts["contradicted"] > 0:
        state = "fail"
    elif any(counts[k] > 0 for k in _URG_UNRESOLVED_STATES):
        state = "unknown"
    else:
        state = "complete"
    return {
        "state": state,
        "gaps": len(urg_gaps),
        "evidence": len(urg_evidence),
        **counts,
    }, assessments


def _check_scope_readbacks(
    readbacks: Sequence[Mapping[str, Any]],
    *,
    root_scope: str,
    max_items: int,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    if not isinstance(readbacks, Sequence) or isinstance(readbacks, (str, bytes)):
        _add_finding(findings, "scope_invalid_readback")
        return {"state": "fail", "present": 0, "passed": 0, "unresolved": 0, "failed": 0}
    if len(readbacks) > max_items:
        _add_finding(findings, "source_limit_exceeded")
        return {
            "state": "fail",
            "present": len(readbacks),
            "passed": 0,
            "unresolved": 0,
            "failed": 0,
        }

    passed = 0
    unresolved = 0
    failed = 0
    for entry in readbacks:
        if not isinstance(entry, Mapping):
            _add_finding(findings, "scope_invalid_readback")
            failed += 1
            continue
        criterion_id = entry.get("criterion_id")
        st = entry.get("state")
        reason = entry.get("reason")
        scope = entry.get("scope")
        if (
            not isinstance(criterion_id, str)
            or not criterion_id.strip()
            or not isinstance(st, str)
            or not isinstance(reason, str)
            or not isinstance(scope, str)
            or not _SCOPE_RE.fullmatch(scope)
        ):
            _add_finding(findings, "scope_invalid_readback")
            failed += 1
            continue
        if not _is_scope_within(scope, root_scope):
            _add_finding(findings, "scope_mismatch")
            failed += 1
            continue
        low = st.lower()
        if low in _SCOPE_FAIL_STATES:
            _add_finding(findings, "scope_readback_failed")
            failed += 1
        elif low in _SCOPE_UNRESOLVED_STATES:
            unresolved += 1
            if require_complete:
                _add_finding(findings, "scope_readback_unresolved")
        elif low in _SCOPE_PASS_STATES:
            passed += 1
        else:
            _add_finding(findings, "scope_invalid_readback")
            failed += 1

    if not readbacks:
        state = "not_present"
    elif failed:
        state = "fail"
    elif unresolved:
        state = "unknown"
    else:
        state = "complete"
    return {
        "state": state,
        "present": len(readbacks),
        "passed": passed,
        "unresolved": unresolved,
        "failed": failed,
    }


def _check_bus_receipts(
    receipts: Sequence[Mapping[str, Any]],
    *,
    max_items: int,
    require_complete: bool,
    findings: list[str],
) -> dict[str, Any]:
    if not isinstance(receipts, Sequence) or isinstance(receipts, (str, bytes)):
        _add_finding(findings, "receipt_invalid_entry")
        return {"state": "fail", "present": 0, "unique": 0, "deduplicated": 0, "sequence_gaps": 0}
    if len(receipts) > max_items:
        _add_finding(findings, "source_limit_exceeded")
        return {
            "state": "fail",
            "present": len(receipts),
            "unique": 0,
            "deduplicated": 0,
            "sequence_gaps": 0,
        }

    seen: dict[str, tuple[str, int]] = {}
    seqs: set[int] = set()
    deduplicated = 0
    for entry in receipts:
        if not isinstance(entry, Mapping):
            _add_finding(findings, "receipt_invalid_entry")
            continue
        rid = entry.get("receipt_id")
        sha = entry.get("sha256")
        seq = entry.get("seq")
        observed_at = entry.get("observed_at")
        if (
            not isinstance(rid, str)
            or not rid.strip()
            or not _is_digest(sha)
            or type(seq) is not int
            or seq < 0
            or not isinstance(observed_at, str)
            or not observed_at.strip()
        ):
            _add_finding(findings, "receipt_invalid_entry")
            continue
        prev = seen.get(rid)
        if prev is not None:
            if prev[0] != sha or prev[1] != seq:
                _add_finding(findings, "receipt_conflict")
                continue
            deduplicated += 1
            continue
        seen[rid] = (sha, seq)
        seqs.add(seq)

    seq_gaps = 0
    if len(seqs) > 1:
        ordered = sorted(seqs)
        for left, right in zip(ordered, ordered[1:], strict=False):
            if right - left > 1:
                seq_gaps += right - left - 1
    if seq_gaps > 0 and require_complete:
        _add_finding(findings, "receipt_sequence_gap")

    if not receipts:
        state = "not_present"
    elif seq_gaps > 0:
        state = "unknown"
    else:
        state = "complete"
    return {
        "state": state,
        "present": len(receipts),
        "unique": len(seen),
        "deduplicated": deduplicated,
        "sequence_gaps": seq_gaps,
    }


def aggregate_evidence_gaps(
    *,
    scope: str,
    as_of: str,
    planfile_journals: Sequence[Mapping[str, Any]] = (),
    urg_gaps: Sequence[Mapping[str, Any]] = (),
    urg_evidence: Sequence[Mapping[str, Any]] = (),
    accepted_sources: Sequence[str] = (),
    scope_readbacks: Sequence[Mapping[str, Any]] = (),
    bus_receipts: Sequence[Mapping[str, Any]] = (),
    max_items_per_source: int = MAX_ITEMS_PER_SOURCE,
    require_complete: bool = True,
) -> dict[str, Any]:
    """Aggregate Planfile, URG, Scope, and URI Bus/URTLog readbacks read-only."""
    if type(require_complete) is not bool:
        raise TypeError("require_complete must be a bool")

    findings: list[str] = []
    if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
        _add_finding(findings, "invalid_scope")
    if not isinstance(as_of, str) or not (
        _RFC3339_UTC_RE.fullmatch(as_of) or _URT_INSTANT_RE.fullmatch(as_of)
    ):
        _add_finding(findings, "invalid_as_of")
    if type(max_items_per_source) is not int or max_items_per_source <= 0:
        _add_finding(findings, "invalid_limits")
        max_items_per_source = MAX_ITEMS_PER_SOURCE

    for collection in (planfile_journals, urg_gaps, urg_evidence, scope_readbacks, bus_receipts):
        _scan_input(collection, findings)

    planfile_cov = _check_planfile(
        planfile_journals,
        max_items=max_items_per_source,
        require_complete=require_complete,
        findings=findings,
    )
    urg_cov, urg_assessments = _check_urg(
        urg_gaps,
        urg_evidence,
        accepted_sources,
        as_of=as_of,
        max_items=max_items_per_source,
        require_complete=require_complete,
        findings=findings,
    )
    scope_cov = _check_scope_readbacks(
        scope_readbacks,
        root_scope=scope if isinstance(scope, str) else "",
        max_items=max_items_per_source,
        require_complete=require_complete,
        findings=findings,
    )
    bus_cov = _check_bus_receipts(
        bus_receipts,
        max_items=max_items_per_source,
        require_complete=require_complete,
        findings=findings,
    )

    coverage = {
        "planfile": planfile_cov,
        "urg": urg_cov,
        "scope": scope_cov,
        "uribus": bus_cov,
    }
    hard = [code for code in findings if code not in _UNKNOWN_FINDINGS]
    if hard:
        status = "FAIL"
    elif findings:
        status = "UNKNOWN"
    else:
        status = "PASS"

    digest_payload = {
        "schema": EVIDENCE_READBACK_SCHEMA,
        "status": status,
        "scope": scope,
        "as_of": as_of,
        "coverage": coverage,
        "urg_assessments": urg_assessments,
        "findings": findings,
    }
    return {
        "schema": EVIDENCE_READBACK_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        "scope": scope,
        "as_of": as_of,
        "coverage": coverage,
        "urg_assessments": urg_assessments,
        "findings": tuple(findings),
        "readback_digest": _canonical_sha256(digest_payload),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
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


def render_evidence_gaps_markdown(report: Mapping[str, Any]) -> dict[str, Any]:
    """Render an evidence-gaps readback report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != EVIDENCE_READBACK_SCHEMA:
        raise ValueError("invalid_evidence_readback_schema")
    if (
        report.get("authority") is not False
        or report.get("auto_import") is not False
        or report.get("execution_allowed") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")
    scan_findings: list[str] = []
    _scan_input(report, scan_findings)
    if scan_findings:
        raise ValueError(",".join(scan_findings))

    lines = [
        "# Evidence Gaps Readback",
        "",
        f"- `readback_digest`: `{_md_cell(report.get('readback_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `scope`: `{_md_cell(report.get('scope'))}` | `as_of`: `{_md_cell(report.get('as_of'))}`",
        (
            "- `authority`: `false`"
            " | `auto_import`: `false`"
            " | `execution_allowed`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
        ),
        "",
        "## Coverage",
        "",
        "| Source | State | Present | Details |",
        "| --- | --- | --- | --- |",
    ]
    cov = report.get("coverage") if isinstance(report.get("coverage"), Mapping) else {}
    for source_name in ("planfile", "urg", "scope", "uribus"):
        entry = cov.get(source_name)
        if not isinstance(entry, Mapping):
            lines.append(f"| `{source_name}` | `-` | `-` | `-` |")
            continue
        state = _md_cell(entry.get("state"))
        present = _md_cell(entry.get("present"))
        details = ", ".join(
            f"{k}={_md_cell(entry.get(k))}"
            for k in sorted(entry.keys())
            if k not in {"state", "present"}
        ) or "-"
        lines.append(f"| `{source_name}` | `{state}` | `{present}` | {details} |")

    lines.extend(["", "## URG Assessments", ""])
    assessments = report.get("urg_assessments")
    if isinstance(assessments, (list, tuple)) and assessments:
        lines.extend(
            [
                "| Gap ID | Status | Evidence Count | Reason |",
                "| --- | --- | --- | --- |",
            ]
        )
        for row in assessments:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('gap_id') or row.get('id'))}`"
                f" | `{_md_cell(row.get('status'))}`"
                f" | `{_md_cell(row.get('evidence_count'))}`"
                f" | {_md_cell(row.get('reason'))} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    findings = report.get("findings")
    if isinstance(findings, (list, tuple)) and findings:
        for item in findings:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": EVIDENCE_READBACK_MARKDOWN_SCHEMA,
        "valid": True,
        "status": _md_cell(report.get("status")),
        "readback_digest": _md_cell(report.get("readback_digest")),
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
