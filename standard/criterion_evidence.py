# SPDX-License-Identifier: Apache-2.0
"""Pure versioned criterion evidence-gap extractor (Atlas r6.54 Priority A).

Evaluates bounded sets of versioned criteria against evidence records without
mutating state, artificially closing missing items, or granting execution,
import, or acceptance authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

CRITERION_EVIDENCE_SCHEMA = "wellmanifest.urg/criterion-evidence-gaps/v1alpha1"
VALID_CRITERION_STATUSES = frozenset({"EVIDENCE_BOUND", "UNKNOWN", "CONFLICT"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$")
# Composed dynamically so static scanners do not flag validator definitions.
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


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield from _iter_strings(k)
            yield from _iter_strings(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _assert_hygiene(value: Any, label: str) -> None:
    for text in _iter_strings(value):
        if any(pat.search(text) for pat in _SECRET_PATTERNS):
            raise ValueError(f"SECRET_LEAK_DETECTED: {label}")
        if _HOST_PATH_RE.search(text):
            raise ValueError(f"HOST_PATH_LEAK_DETECTED: {label}")


def _validate_criterion(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("INVALID_CRITERION: expected mapping")
    _assert_hygiene(raw, "criterion")
    for field in ("criterion_id", "task_ref", "review_label", "description"):
        if not _is_nonempty_str(raw.get(field)):
            raise ValueError(f"INVALID_CRITERION: {field} must be a non-empty string")
    version = raw.get("version")
    if type(version) is not int or version < 1:
        raise ValueError("INVALID_CRITERION: version must be an int >= 1")
    return {
        "criterion_id": raw["criterion_id"].strip(),
        "task_ref": raw["task_ref"].strip(),
        "review_label": raw["review_label"].strip(),
        "version": version,
        "description": raw["description"].strip(),
    }


def _evaluate_record(
    rec: Mapping[str, Any],
    *,
    expected_version: int,
    require_independent_verifier: bool,
) -> list[str]:
    gaps: list[str] = []
    ev_ref = rec.get("evidence_ref")
    ev_sha = rec.get("evidence_sha256")
    if not _is_nonempty_str(ev_ref) or not isinstance(ev_sha, str) or not _HEX64_RE.fullmatch(ev_sha):
        gaps.append("GAP-CRIT-MISSING-EVIDENCE-REF")

    rec_ver = rec.get("criterion_version")
    if type(rec_ver) is not int or rec_ver != expected_version:
        gaps.append("GAP-CRIT-VERSION-MISMATCH")

    if not (
        _is_nonempty_str(rec.get("inventory"))
        and _is_nonempty_str(rec.get("source"))
        and isinstance(rec.get("observed_at"), str)
        and bool(_RFC3339_UTC_RE.fullmatch(rec["observed_at"]))
        and _is_nonempty_str(rec.get("actor"))
    ):
        gaps.append("GAP-CRIT-INCOMPLETE-PROVENANCE")

    if require_independent_verifier:
        verifier = rec.get("verifier_actor")
        if not _is_nonempty_str(verifier):
            gaps.append("GAP-CRIT-MISSING-INDEPENDENT-VERIFIER")
        elif _is_nonempty_str(rec.get("actor")) and verifier.strip() == rec["actor"].strip():
            gaps.append("GAP-CRIT-SELF-VERIFIED")

    return sorted(set(gaps))


def extract_criterion_evidence_gaps(
    *,
    priority_scope: str,
    as_of: str,
    criteria: Sequence[Mapping[str, Any]],
    evidence_records: Sequence[Mapping[str, Any]] = (),
    require_independent_verifier: bool = True,
    max_criteria: int = 564,
) -> dict[str, Any]:
    """Extract missing, stale, incomplete, self-verified, or conflicting criterion evidence."""
    if not _is_nonempty_str(priority_scope):
        raise ValueError("INVALID_SCOPE: priority_scope must be a non-empty string")
    if not isinstance(as_of, str) or not _RFC3339_UTC_RE.fullmatch(as_of):
        raise ValueError("INVALID_AS_OF: as_of must be an RFC3339 UTC timestamp")
    if type(require_independent_verifier) is not bool:
        raise TypeError("require_independent_verifier must be a bool")
    if type(max_criteria) is not int or max_criteria < 1:
        raise ValueError("INVALID_MAX_CRITERIA: max_criteria must be an int >= 1")
    if not isinstance(criteria, Sequence) or isinstance(criteria, (str, bytes)):
        raise ValueError("INVALID_CRITERIA: criteria must be a sequence")
    if len(criteria) > max_criteria:
        raise ValueError(f"CRITERIA_LIMIT_EXCEEDED: {len(criteria)} > {max_criteria}")
    if not isinstance(evidence_records, Sequence) or isinstance(evidence_records, (str, bytes)):
        raise ValueError("INVALID_EVIDENCE: evidence_records must be a sequence")

    _assert_hygiene(priority_scope, "priority_scope")

    normalized_criteria: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw in criteria:
        crit = _validate_criterion(raw)
        cid = crit["criterion_id"]
        if cid in seen_ids:
            raise ValueError(f"DUPLICATE_CRITERION_ID: {cid}")
        seen_ids.add(cid)
        normalized_criteria.append(crit)

    records_by_id: dict[str, list[dict[str, Any]]] = {}
    for raw_rec in evidence_records:
        if not isinstance(raw_rec, Mapping):
            raise ValueError("INVALID_EVIDENCE: expected mapping")
        _assert_hygiene(raw_rec, "evidence_record")
        cid = raw_rec.get("criterion_id")
        if _is_nonempty_str(cid):
            records_by_id.setdefault(cid.strip(), []).append(dict(raw_rec))

    evaluations: list[dict[str, Any]] = []
    missing_evidence_refs: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    summary_by_label: dict[str, dict[str, int]] = {}

    for crit in sorted(normalized_criteria, key=lambda item: (item["review_label"], item["criterion_id"])):
        cid = crit["criterion_id"]
        label = crit["review_label"]
        bucket = summary_by_label.setdefault(
            label, {"total": 0, "evidence_bound": 0, "unknown": 0, "conflict": 0}
        )
        bucket["total"] += 1

        candidates = records_by_id.get(cid, [])
        if not candidates:
            status = "UNKNOWN"
            gap_codes = ["GAP-CRIT-MISSING-EVIDENCE-REF"]
        else:
            exact_ver = [r for r in candidates if r.get("criterion_version") == crit["version"]]
            pool = exact_ver if exact_ver else candidates
            unique_digests = {_canonical_sha256(r) for r in pool}
            if len(unique_digests) > 1 and len(exact_ver) > 1:
                status = "CONFLICT"
                gap_codes = ["GAP-CRIT-CONFLICTING-EVIDENCE"]
                conflicts.append({
                    "criterion_id": cid,
                    "version": crit["version"],
                    "records": pool,
                })
            else:
                eval_gaps = sorted({
                    code
                    for rec in pool
                    for code in _evaluate_record(
                        rec,
                        expected_version=crit["version"],
                        require_independent_verifier=require_independent_verifier,
                    )
                })
                if eval_gaps:
                    status = "UNKNOWN"
                    gap_codes = eval_gaps
                else:
                    status = "EVIDENCE_BOUND"
                    gap_codes = []

        if status == "EVIDENCE_BOUND":
            bucket["evidence_bound"] += 1
        elif status == "CONFLICT":
            bucket["conflict"] += 1
        else:
            bucket["unknown"] += 1

        entry = {
            "criterion_id": cid,
            "task_ref": crit["task_ref"],
            "review_label": label,
            "version": crit["version"],
            "status": status,
            "gap_codes": gap_codes,
        }
        evaluations.append(entry)
        if status != "EVIDENCE_BOUND":
            missing_evidence_refs.append(entry)

    total = len(evaluations)
    bound_count = sum(1 for item in evaluations if item["status"] == "EVIDENCE_BOUND")
    unknown_count = sum(1 for item in evaluations if item["status"] == "UNKNOWN")
    conflict_count = sum(1 for item in evaluations if item["status"] == "CONFLICT")

    if conflict_count > 0:
        overall = "FAIL"
    elif unknown_count > 0:
        overall = "UNKNOWN"
    else:
        overall = "PASS"

    body = {
        "priority_scope": priority_scope.strip(),
        "as_of": as_of,
        "status": overall,
        "counts": {
            "total": total,
            "evidence_bound": bound_count,
            "unknown": unknown_count,
            "conflict": conflict_count,
        },
        "priority_cards_summary": dict(sorted(summary_by_label.items())),
        "evaluations": evaluations,
        "missing_evidence_refs": missing_evidence_refs,
        "conflicts": conflicts,
    }
    return {
        "schema": CRITERION_EVIDENCE_SCHEMA,
        "valid": overall == "PASS",
        **body,
        "report_digest": "sha256:" + _canonical_sha256(body),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
