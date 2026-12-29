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
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

CRITERION_EVIDENCE_SCHEMA = "wellmanifest.urg/criterion-evidence-gaps/v1alpha1"
CRITERION_EVIDENCE_FILE_AUDIT_SCHEMA = "wellmanifest.urg/criterion-evidence-file-audit/v1alpha1"
CRITERION_EVIDENCE_FILE_AUDIT_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/criterion-evidence-file-audit-markdown/v1alpha1"
)
CRITERION_EVIDENCE_GAPS_MARKDOWN_SCHEMA = (
    "wellmanifest.urg/criterion-evidence-gaps-markdown/v1alpha1"
)
VALID_CRITERION_STATUSES = frozenset({"EVIDENCE_BOUND", "UNKNOWN", "CONFLICT"})
MAX_EVIDENCE_FILE_BYTES = 1 * 1024 * 1024
_FAIL_FILE_STATUSES = frozenset({
    "PATH_TRAVERSAL_FORBIDDEN",
    "SYMLINK_FORBIDDEN",
    "FILE_TOO_LARGE",
    "INVALID_JSON",
    "HYGIENE_VIOLATION",
    "NON_REGULAR_FILE",
})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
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


def _parse_strict_json_bytes(raw: bytes) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {c}")),
    )


def _resolve_safe_regular_file(
    root: Path,
    rel_ref: str,
    *,
    max_file_bytes: int,
) -> tuple[str, bytes | None, str | None, int | None]:
    if (
        not rel_ref
        or rel_ref.startswith("/")
        or "\\" in rel_ref
        or _WIN_ABS_RE.match(rel_ref)
        or "\x00" in rel_ref
    ):
        return "PATH_TRAVERSAL_FORBIDDEN", None, None, None
    raw_segments = rel_ref.split("/")
    if any(seg in ("", ".", "..") for seg in raw_segments):
        return "PATH_TRAVERSAL_FORBIDDEN", None, None, None
    parts = PurePosixPath(rel_ref).parts
    if not parts:
        return "PATH_TRAVERSAL_FORBIDDEN", None, None, None

    cur = root
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return "SYMLINK_FORBIDDEN", None, None, None

    try:
        st = cur.lstat()
    except FileNotFoundError:
        return "ABSENT_FILE", None, None, None
    except OSError:
        return "NON_REGULAR_FILE", None, None, None

    if not stat.S_ISREG(st.st_mode):
        return "NON_REGULAR_FILE", None, None, None
    if st.st_size > max_file_bytes:
        return "FILE_TOO_LARGE", None, None, st.st_size

    data = cur.read_bytes()
    if len(data) > max_file_bytes:
        return "FILE_TOO_LARGE", None, None, len(data)
    return "OK", data, hashlib.sha256(data).hexdigest(), len(data)


def audit_criterion_evidence_files(
    *,
    priority_scope: str,
    as_of: str,
    criteria: Sequence[Mapping[str, Any]],
    task_evidence_refs: Mapping[str, str | None],
    workspace_root: str | Path,
    require_independent_verifier: bool = True,
    max_criteria: int = 564,
    max_file_bytes: int = MAX_EVIDENCE_FILE_BYTES,
) -> dict[str, Any]:
    """Audit workspace evidence files referenced by versioned criteria read-only and fail-closed."""
    if not _is_nonempty_str(priority_scope):
        raise ValueError("INVALID_SCOPE: priority_scope must be a non-empty string")
    if not isinstance(as_of, str) or not _RFC3339_UTC_RE.fullmatch(as_of):
        raise ValueError("INVALID_AS_OF: as_of must be an RFC3339 UTC timestamp")
    if type(require_independent_verifier) is not bool:
        raise TypeError("require_independent_verifier must be a bool")
    if type(max_criteria) is not int or max_criteria < 1:
        raise ValueError("INVALID_MAX_CRITERIA: max_criteria must be an int >= 1")
    if type(max_file_bytes) is not int or max_file_bytes < 1:
        raise ValueError("INVALID_MAX_FILE_BYTES: max_file_bytes must be an int >= 1")
    if not isinstance(criteria, Sequence) or isinstance(criteria, (str, bytes)):
        raise TypeError("INVALID_CRITERIA: criteria must be a sequence")
    if len(criteria) > max_criteria:
        raise ValueError(f"CRITERIA_LIMIT_EXCEEDED: {len(criteria)} > {max_criteria}")
    if not isinstance(task_evidence_refs, Mapping):
        raise TypeError("INVALID_TASK_EVIDENCE_REFS: expected mapping")

    _assert_hygiene(priority_scope, "priority_scope")

    root = Path(workspace_root)
    if root.is_symlink() or not root.exists() or not root.is_dir():
        raise ValueError("INVALID_WORKSPACE_ROOT: workspace_root must be an existing non-symlink directory")

    normalized_criteria: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    criteria_by_task: dict[str, list[dict[str, Any]]] = {}
    for raw in criteria:
        crit = _validate_criterion(raw)
        cid = crit["criterion_id"]
        if cid in seen_ids:
            raise ValueError(f"DUPLICATE_CRITERION_ID: {cid}")
        seen_ids.add(cid)
        normalized_criteria.append(crit)
        criteria_by_task.setdefault(crit["task_ref"], []).append(crit)

    task_audits: list[dict[str, Any]] = []
    task_file_status_counts: dict[str, int] = {}
    records_by_criterion: dict[str, list[dict[str, Any]]] = {}
    task_default_gaps: dict[str, list[str]] = {}
    digest_mismatch_cids: set[str] = set()

    for task_ref in sorted(criteria_by_task):
        _assert_hygiene(task_ref, "task_ref")
        raw_ref = task_evidence_refs.get(task_ref)
        file_sha256: str | None = None
        size_bytes: int | None = None
        rel_ref: str | None = None
        task_gaps: list[str] = []

        if raw_ref is None or not _is_nonempty_str(raw_ref):
            file_status = "MISSING_REF"
            task_gaps = ["GAP-CRIT-MISSING-EVIDENCE-REF"]
        else:
            candidate_ref = raw_ref.strip().removeprefix("github.com/")
            try:
                _assert_hygiene(candidate_ref, "task_evidence_ref")
            except ValueError:
                file_status = "HYGIENE_VIOLATION"
                rel_ref = "<redacted>"
                task_gaps = ["GAP-CRIT-EVIDENCE-HYGIENE-VIOLATION"]
            else:
                rel_ref = candidate_ref
                probe_status, data, file_sha256, size_bytes = _resolve_safe_regular_file(
                    root, rel_ref, max_file_bytes=max_file_bytes
                )
                if probe_status != "OK":
                    file_status = probe_status
                    gap_map = {
                        "PATH_TRAVERSAL_FORBIDDEN": "GAP-CRIT-UNSAFE-EVIDENCE-PATH",
                        "SYMLINK_FORBIDDEN": "GAP-CRIT-SYMLINK-FORBIDDEN",
                        "ABSENT_FILE": "GAP-CRIT-ABSENT-EVIDENCE-FILE",
                        "NON_REGULAR_FILE": "GAP-CRIT-INVALID-EVIDENCE-FILE",
                        "FILE_TOO_LARGE": "GAP-CRIT-FILE-TOO-LARGE",
                    }
                    task_gaps = [gap_map[probe_status]]
                elif not rel_ref.lower().endswith(".json"):
                    file_status = "NON_JSON_EVIDENCE"
                    task_gaps = ["GAP-CRIT-NON-JSON-EVIDENCE"]
                else:
                    assert data is not None and file_sha256 is not None
                    try:
                        doc = _parse_strict_json_bytes(data)
                    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
                        file_status = "INVALID_JSON"
                        task_gaps = ["GAP-CRIT-INVALID-EVIDENCE-JSON"]
                    else:
                        try:
                            _assert_hygiene(doc, "evidence_file")
                        except ValueError:
                            file_status = "HYGIENE_VIOLATION"
                            task_gaps = ["GAP-CRIT-EVIDENCE-HYGIENE-VIOLATION"]
                        else:
                            if not isinstance(doc, Mapping):
                                file_status = "INVALID_JSON"
                                task_gaps = ["GAP-CRIT-INVALID-EVIDENCE-JSON"]
                            else:
                                if isinstance(doc.get("evidence_records"), list):
                                    raw_candidates = doc["evidence_records"]
                                elif isinstance(doc.get("criteria_evidence"), list):
                                    raw_candidates = doc["criteria_evidence"]
                                elif _is_nonempty_str(doc.get("criterion_id")):
                                    raw_candidates = [doc]
                                else:
                                    raw_candidates = []

                                task_cids = {c["criterion_id"] for c in criteria_by_task[task_ref]}
                                matched_any = False
                                for item in raw_candidates:
                                    if not isinstance(item, Mapping):
                                        continue
                                    cid_raw = item.get("criterion_id")
                                    if not _is_nonempty_str(cid_raw):
                                        continue
                                    cid = cid_raw.strip()
                                    if cid not in task_cids:
                                        continue
                                    matched_any = True
                                    norm = dict(item)
                                    if not _is_nonempty_str(norm.get("evidence_ref")):
                                        norm["evidence_ref"] = rel_ref
                                    declared_sha = norm.get("evidence_sha256")
                                    if declared_sha is None:
                                        norm["evidence_sha256"] = file_sha256
                                    elif declared_sha != file_sha256:
                                        digest_mismatch_cids.add(cid)
                                    records_by_criterion.setdefault(cid, []).append(norm)

                                file_status = "UNVERSIONED_OR_INCOMPLETE_EVIDENCE"
                                if not matched_any:
                                    task_gaps = ["GAP-CRIT-MISSING-EVIDENCE-REF"]

        task_default_gaps[task_ref] = sorted(set(task_gaps))
        task_file_status_counts[file_status] = task_file_status_counts.get(file_status, 0) + 1
        task_audits.append({
            "task_ref": task_ref,
            "evidence_ref": rel_ref,
            "file_status": file_status,
            "file_sha256": file_sha256,
            "size_bytes": size_bytes,
            "criteria_count": len(criteria_by_task[task_ref]),
            "gap_codes": sorted(set(task_gaps)),
        })

    # Second pass: evaluate criteria & promote file_status to VALID_JSON_BOUND when all task criteria bind.
    evaluations: list[dict[str, Any]] = []
    missing_evidence_refs: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    summary_by_label: dict[str, dict[str, int]] = {}
    task_statuses: dict[str, list[str]] = {}

    for crit in sorted(normalized_criteria, key=lambda item: (item["review_label"], item["criterion_id"])):
        cid = crit["criterion_id"]
        label = crit["review_label"]
        tref = crit["task_ref"]
        bucket = summary_by_label.setdefault(
            label, {"total": 0, "evidence_bound": 0, "unknown": 0, "conflict": 0}
        )
        bucket["total"] += 1

        candidates = records_by_criterion.get(cid, [])
        if not candidates:
            status = "UNKNOWN"
            gap_codes = task_default_gaps.get(tref) or ["GAP-CRIT-MISSING-EVIDENCE-REF"]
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
                eval_gaps = {
                    code
                    for rec in pool
                    for code in _evaluate_record(
                        rec,
                        expected_version=crit["version"],
                        require_independent_verifier=require_independent_verifier,
                    )
                }
                if cid in digest_mismatch_cids:
                    eval_gaps.add("GAP-CRIT-DIGEST-MISMATCH")
                gap_codes = sorted(eval_gaps)
                status = "UNKNOWN" if gap_codes else "EVIDENCE_BOUND"

        if status == "EVIDENCE_BOUND":
            bucket["evidence_bound"] += 1
        elif status == "CONFLICT":
            bucket["conflict"] += 1
        else:
            bucket["unknown"] += 1

        task_statuses.setdefault(tref, []).append(status)
        entry = {
            "criterion_id": cid,
            "task_ref": tref,
            "review_label": label,
            "version": crit["version"],
            "status": status,
            "gap_codes": gap_codes,
        }
        evaluations.append(entry)
        if status != "EVIDENCE_BOUND":
            missing_evidence_refs.append(entry)

    # Upgrade UNVERSIONED_OR_INCOMPLETE_EVIDENCE -> VALID_JSON_BOUND if every criterion bound cleanly.
    rebuilt_counts: dict[str, int] = {}
    for ta in task_audits:
        if (
            ta["file_status"] == "UNVERSIONED_OR_INCOMPLETE_EVIDENCE"
            and task_statuses.get(ta["task_ref"])
            and all(s == "EVIDENCE_BOUND" for s in task_statuses[ta["task_ref"]])
        ):
            ta["file_status"] = "VALID_JSON_BOUND"
        rebuilt_counts[ta["file_status"]] = rebuilt_counts.get(ta["file_status"], 0) + 1

    total = len(evaluations)
    bound_count = sum(1 for item in evaluations if item["status"] == "EVIDENCE_BOUND")
    unknown_count = sum(1 for item in evaluations if item["status"] == "UNKNOWN")
    conflict_count = sum(1 for item in evaluations if item["status"] == "CONFLICT")
    has_hard_fail = any(status in _FAIL_FILE_STATUSES for status in rebuilt_counts)

    if conflict_count > 0 or has_hard_fail:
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
        "task_counts": {
            "total_tasks": len(task_audits),
            "by_file_status": dict(sorted(rebuilt_counts.items())),
        },
        "priority_cards_summary": dict(sorted(summary_by_label.items())),
        "task_audits": task_audits,
        "evaluations": evaluations,
        "missing_evidence_refs": missing_evidence_refs,
        "conflicts": conflicts,
    }
    _assert_hygiene(body, "audit_output")
    return {
        "schema": CRITERION_EVIDENCE_FILE_AUDIT_SCHEMA,
        "valid": overall == "PASS",
        **body,
        "report_digest": "sha256:" + _canonical_sha256(body),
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


def render_criterion_evidence_file_audit_markdown(
    report: Mapping[str, Any],
) -> dict[str, Any]:
    """Render a criterion evidence file-audit report as deterministic read-only Markdown."""
    if (
        not isinstance(report, Mapping)
        or report.get("schema") != CRITERION_EVIDENCE_FILE_AUDIT_SCHEMA
    ):
        raise ValueError("invalid_criterion_evidence_file_audit_schema")
    if (
        report.get("authority") is not False
        or report.get("auto_import") is not False
        or report.get("execution_allowed") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")
    _assert_hygiene(report, "render_input")

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    task_counts = (
        report.get("task_counts") if isinstance(report.get("task_counts"), Mapping) else {}
    )
    by_status = (
        task_counts.get("by_file_status")
        if isinstance(task_counts.get("by_file_status"), Mapping)
        else {}
    )
    status_summary = ", ".join(
        f"{_md_cell(k)}={_md_cell(by_status[k])}" for k in sorted(by_status)
    ) or "-"

    lines = [
        "# Criterion Evidence File Audit",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `priority_scope`: `{_md_cell(report.get('priority_scope'))}` | `as_of`: `{_md_cell(report.get('as_of'))}`",
        (
            f"- `counts`: total=`{_md_cell(counts.get('total'))}`"
            f" | evidence_bound=`{_md_cell(counts.get('evidence_bound'))}`"
            f" | unknown=`{_md_cell(counts.get('unknown'))}`"
            f" | conflict=`{_md_cell(counts.get('conflict'))}`"
        ),
        f"- `task_counts`: total_tasks=`{_md_cell(task_counts.get('total_tasks'))}` | by_file_status: {status_summary}",
        (
            "- `authority`: `false`"
            " | `auto_import`: `false`"
            " | `execution_allowed`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
        ),
        "",
        "## Task Audits",
        "",
    ]
    task_audits = report.get("task_audits")
    if isinstance(task_audits, (list, tuple)) and task_audits:
        lines.extend(
            [
                "| Task Ref | File Status | Evidence Ref | Criteria | File SHA256 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for ta in task_audits:
            if not isinstance(ta, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(ta.get('task_ref'))}`"
                f" | `{_md_cell(ta.get('file_status'))}`"
                f" | `{_md_cell(ta.get('evidence_ref'))}`"
                f" | `{_md_cell(ta.get('criteria_count'))}`"
                f" | `{_md_cell(ta.get('file_sha256'))}` |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Missing Evidence Refs", ""])
    missing = report.get("missing_evidence_refs")
    if isinstance(missing, (list, tuple)) and missing:
        lines.extend(
            [
                "| Criterion ID | Task Ref | Ver | Status | Gap Codes |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for row in missing:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}`"
                f" | `{_md_cell(row.get('task_ref'))}`"
                f" | `{_md_cell(row.get('version'))}`"
                f" | `{_md_cell(row.get('status'))}`"
                f" | {_md_cell(row.get('gap_codes') or [])} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Conflicts", ""])
    conflicts = report.get("conflicts")
    if isinstance(conflicts, (list, tuple)) and conflicts:
        for item in conflicts:
            if not isinstance(item, Mapping):
                continue
            lines.append(
                f"- `{_md_cell(item.get('criterion_id'))}`"
                f" (v`{_md_cell(item.get('version'))}`,"
                f" records=`{len(item.get('records') or [])}`)"
            )
    else:
        lines.append("_none_")

    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": CRITERION_EVIDENCE_FILE_AUDIT_MARKDOWN_SCHEMA,
        "valid": True,
        "status": _md_cell(report.get("status")),
        "report_digest": _md_cell(report.get("report_digest")),
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def render_criterion_evidence_gaps_markdown(
    report: Mapping[str, Any],
) -> dict[str, Any]:
    """Render a criterion evidence-gaps report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != CRITERION_EVIDENCE_SCHEMA:
        raise ValueError("invalid_criterion_evidence_gaps_schema")
    if (
        report.get("authority") is not False
        or report.get("auto_import") is not False
        or report.get("execution_allowed") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")
    _assert_hygiene(report, "render_input")

    counts = report.get("counts") if isinstance(report.get("counts"), Mapping) else {}
    lines = [
        "# Criterion Evidence Gaps",
        "",
        f"- `report_digest`: `{_md_cell(report.get('report_digest'))}`",
        f"- `status`: `{_md_cell(report.get('status'))}` | `valid`: `{_md_cell(report.get('valid'))}`",
        f"- `priority_scope`: `{_md_cell(report.get('priority_scope'))}` | `as_of`: `{_md_cell(report.get('as_of'))}`",
        (
            f"- `counts`: total=`{_md_cell(counts.get('total'))}`"
            f" | evidence_bound=`{_md_cell(counts.get('evidence_bound'))}`"
            f" | unknown=`{_md_cell(counts.get('unknown'))}`"
            f" | conflict=`{_md_cell(counts.get('conflict'))}`"
        ),
        (
            "- `authority`: `false`"
            " | `auto_import`: `false`"
            " | `execution_allowed`: `false`"
            " | `acceptance_granted`: `false`"
            " | `production_gate`: `HOLD`"
        ),
        "",
        "## Evaluations",
        "",
    ]
    evals = report.get("evaluations")
    if isinstance(evals, (list, tuple)) and evals:
        lines.extend(
            [
                "| Criterion ID | Task Ref | Label | Ver | Status | Gap Codes |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for row in evals:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}`"
                f" | `{_md_cell(row.get('task_ref'))}`"
                f" | `{_md_cell(row.get('review_label'))}`"
                f" | `{_md_cell(row.get('version'))}`"
                f" | `{_md_cell(row.get('status'))}`"
                f" | {_md_cell(row.get('gap_codes') or [])} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Missing Evidence Refs", ""])
    missing = report.get("missing_evidence_refs")
    if isinstance(missing, (list, tuple)) and missing:
        lines.extend(
            [
                "| Criterion ID | Task Ref | Ver | Status | Gap Codes |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for row in missing:
            if not isinstance(row, Mapping):
                continue
            lines.append(
                f"| `{_md_cell(row.get('criterion_id'))}`"
                f" | `{_md_cell(row.get('task_ref'))}`"
                f" | `{_md_cell(row.get('version'))}`"
                f" | `{_md_cell(row.get('status'))}`"
                f" | {_md_cell(row.get('gap_codes') or [])} |"
            )
    else:
        lines.append("_none_")

    lines.extend(["", "## Conflicts", ""])
    conflicts = report.get("conflicts")
    if isinstance(conflicts, (list, tuple)) and conflicts:
        for item in conflicts:
            if not isinstance(item, Mapping):
                continue
            lines.append(
                f"- `{_md_cell(item.get('criterion_id'))}`"
                f" (v`{_md_cell(item.get('version'))}`,"
                f" records=`{len(item.get('records') or [])}`)"
            )
    else:
        lines.append("_none_")

    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": CRITERION_EVIDENCE_GAPS_MARKDOWN_SCHEMA,
        "valid": True,
        "status": _md_cell(report.get("status")),
        "report_digest": _md_cell(report.get("report_digest")),
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
