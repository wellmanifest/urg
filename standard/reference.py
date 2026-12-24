"""Dependency-free reference for URG gap records. Evaluation has no side effects."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Iterable

GAP_SCHEMA = "wellmanifest.urg/gap/v1alpha2"
EVIDENCE_SCHEMA = "wellmanifest.urg/evidence/v1alpha1"
ASSESSMENT_SCHEMA = "wellmanifest.urg/assessment/v1alpha1"
REVIEW_SCHEMA = "wellmanifest.urg/hypothesis-review/v1alpha1"

STATES = ("unknown", "access_denied", "partial", "resolved", "contradicted")
VERDICTS = ("untested", "supported", "confirmed", "refuted", "disputed")
SUBJECT_FIELDS = ("scope", "target", "property", "unit", "frame")
ADDRESS_FIELDS = (*SUBJECT_FIELDS, "phenomenon", "region", "conditions")

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = r"(?![a-z0-9.-]*\.\.)[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?"
_SCOPE = re.compile(rf"scope://{_DOMAIN}(?:/{_LABEL}){{2,4}}")
_GAP_ID = re.compile(r"urn:uritime:gap:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[!#-;=?-\[\]_a-z~]+")
_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_DECIMAL = re.compile(r"(?!-0\Z)-?(?:0|[1-9][0-9]{0,30})(?:\.[0-9]{0,30}[1-9])?")
_STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{0,5}[1-9])?Z"
_INSTANT = re.compile(rf"urt:v1:instant:({_STAMP})")
_INTERVAL = re.compile(rf"urt:v1:interval:({_STAMP})/({_STAMP})")


class UrgError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _match(pattern: re.Pattern[str], value: Any, code: str, field: str) -> re.Match[str]:
    found = pattern.fullmatch(value) if isinstance(value, str) and len(value) <= 2048 else None
    if not found:
        raise UrgError(code, f"invalid {field}")
    return found


def _closed(value: Any, fields: Iterable[str], where: str) -> dict:
    fields = set(fields)
    if not isinstance(value, dict) or set(value) != fields:
        raise UrgError("URG-SHAPE-001", f"{where} must have exactly these fields: {', '.join(sorted(fields))}")
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 2000:
        raise UrgError("URG-SHAPE-001", f"{field} must be non-empty text of at most 2000 characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise UrgError("URG-SHAPE-001", f"{field} is not valid Unicode text") from exc
    return value


@dataclass(frozen=True)
class Time:
    """A point (``start == end``) or the half-open interval ``[start, end)``."""

    start: datetime
    end: datetime

    @property
    def point(self) -> bool:
        return self.start == self.end

    def covers(self, other: "Time") -> bool:
        if self.point:
            return other.point and self.start == other.start
        if other.point:
            return self.start <= other.start < self.end
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other: "Time") -> bool:
        if self.point or other.point:
            return self.covers(other) or other.covers(self)
        return max(self.start, other.start) < min(self.end, other.end)


def _stamp(text: str) -> datetime:
    try:
        return datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as exc:
        raise UrgError("URG-TIME-001", "invalid date or time") from exc


def parse_instant(value: Any, field: str = "instant") -> datetime:
    return _stamp(_match(_INSTANT, value, "URG-TIME-001", field)[1])


def parse_time(value: Any, field: str = "phenomenon") -> Time:
    if isinstance(value, str) and value.startswith("urt:v1:interval:"):
        found = _match(_INTERVAL, value, "URG-TIME-001", field)
        start, end = _stamp(found[1]), _stamp(found[2])
        if start >= end:
            raise UrgError("URG-TIME-001", f"{field} interval must end after it starts")
        return Time(start, end)
    at = parse_instant(value, field)
    return Time(at, at)


Box = dict[str, tuple[Decimal, Decimal]]


def _region(value: Any) -> Box:
    """No region (``null``) is a subject without a spatial dimension."""
    if value is None:
        return {}
    if not isinstance(value, dict) or not value:
        raise UrgError("URG-REGION-001", "region must be null or name at least one axis")
    box: Box = {}
    for axis, bounds in value.items():
        _match(_NAME, axis, "URG-REGION-001", "axis name")
        if not isinstance(bounds, list) or len(bounds) != 2:
            raise UrgError("URG-REGION-001", f"axis {axis} must be [minimum, maximum]")
        low, high = (Decimal(_match(_DECIMAL, item, "URG-REGION-001", axis)[0]) for item in bounds)
        if low > high:
            raise UrgError("URG-REGION-001", f"axis {axis} minimum is above its maximum")
        box[axis] = (low, high)
    return box


def _box_covers(outer: Box, inner: Box) -> bool:
    return all(outer[a][0] <= inner[a][0] and inner[a][1] <= outer[a][1] for a in inner)


def _box_overlaps(left: Box, right: Box) -> bool:
    return all(max(left[a][0], right[a][0]) <= min(left[a][1], right[a][1]) for a in left)


def _value(value: Any, field: str) -> None:
    _closed(value, ("type", "value"), field)
    kind, content = value["type"], value["value"]
    if kind == "decimal":
        _match(_DECIMAL, content, "URG-VALUE-001", field)
    elif kind == "text":
        _text(content, field)
    elif kind != "boolean" or not isinstance(content, bool):
        raise UrgError("URG-VALUE-001", f"invalid {field}")


def _subject(record: dict) -> None:
    _match(_SCOPE, record["scope"], "URG-ADDRESS-001", "scope")
    _match(_URI, record["target"], "URG-ADDRESS-001", "target")
    _match(_NAME, record["property"], "URG-SHAPE-001", "property")
    _text(record["unit"], "unit")
    _text(record["frame"], "frame")
    _region(record["region"])
    if not isinstance(record["conditions"], dict):
        raise UrgError("URG-SHAPE-001", "conditions must be an object")
    for name, value in record["conditions"].items():
        _match(_NAME, name, "URG-SHAPE-001", "condition name")
        _value(value, f"condition {name}")


def validate_gap(gap: Any) -> dict:
    _closed(gap, ("schema", "id", "revision", "previous", *SUBJECT_FIELDS, "phenomenon", "region",
                  "conditions", "recognized_at", "recorded_at", "hypothesis", "expected_evidence"), "gap")
    if gap["schema"] != GAP_SCHEMA:
        raise UrgError("URG-SHAPE-001", "unsupported gap schema")
    _match(_GAP_ID, gap["id"], "URG-ADDRESS-001", "gap id")
    if type(gap["revision"]) is not int or not 1 <= gap["revision"] <= 2**53 - 1:
        raise UrgError("URG-REVISION-001", "revision must be a positive integer")
    if (gap["revision"] == 1) != (gap["previous"] is None):
        raise UrgError("URG-REVISION-001", "only revision 1 has no previous digest")
    if gap["previous"] is not None:
        _match(_DIGEST, gap["previous"], "URG-REVISION-001", "previous")
    _subject(gap)
    parse_time(gap["phenomenon"])
    recognized = parse_instant(gap["recognized_at"], "recognized_at")
    if parse_instant(gap["recorded_at"], "recorded_at") < recognized:
        raise UrgError("URG-TIME-004", "a gap cannot be recorded before it was recognized")
    if gap["hypothesis"] is not None:
        _closed(gap["hypothesis"], ("value", "basis"), "hypothesis")
        _value(gap["hypothesis"]["value"], "hypothesis value")
        _text(gap["hypothesis"]["basis"], "hypothesis basis")
    _text(gap["expected_evidence"], "expected_evidence")
    return gap


def validate_evidence(evidence: Any) -> dict:
    _closed(evidence, ("schema", "id", "source", *SUBJECT_FIELDS, "phenomenon", "region", "conditions",
                       "known_at", "outcome", "value"), "evidence")
    if evidence["schema"] != EVIDENCE_SCHEMA:
        raise UrgError("URG-SHAPE-001", "unsupported evidence schema")
    _match(_URI, evidence["id"], "URG-ADDRESS-001", "evidence id")
    _match(_URI, evidence["source"], "URG-ADDRESS-001", "source")
    _subject(evidence)
    when = parse_time(evidence["phenomenon"])
    if evidence["outcome"] == "observed":
        _value(evidence["value"], "value")
        if parse_instant(evidence["known_at"], "known_at") < when.end:
            raise UrgError("URG-TIME-002", "an observation cannot be known before it happened")
    elif evidence["outcome"] == "access_denied":
        parse_instant(evidence["known_at"], "known_at")
        if evidence["value"] is not None:
            raise UrgError("URG-VALUE-001", "a refusal carries no value")
    else:
        raise UrgError("URG-SHAPE-001", "outcome must be observed or access_denied")
    return evidence


def digest(record: dict) -> str:
    """SHA-256 of the canonical JSON form. Records hold no floats, so RFC 8785 gives the same bytes."""
    raw = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_revision(previous: Any, current: Any) -> dict:
    """A later revision continues one exact earlier record of the same gap."""
    validate_gap(previous)
    validate_gap(current)
    if current["revision"] != previous["revision"] + 1 or current["previous"] != digest(previous):
        raise UrgError("URG-REVISION-001", "revision does not continue the given record")
    for field in ("id", "scope", "recognized_at"):
        if current[field] != previous[field]:
            raise UrgError("URG-REVISION-002", f"a revision cannot change {field}")
    if parse_instant(current["recorded_at"]) <= parse_instant(previous["recorded_at"]):
        raise UrgError("URG-REVISION-003", "a revision must be recorded after the earlier record")
    return current


def _mismatch(gap: dict, evidence: dict) -> str | None:
    for field in SUBJECT_FIELDS:
        if gap[field] != evidence[field]:
            return f"{field}_mismatch"
    if gap["conditions"] != evidence["conditions"]:
        return "conditions_mismatch"
    wanted, given = _region(gap["region"]), _region(evidence["region"])
    if set(wanted) != set(given):
        return "axes_mismatch"
    if not parse_time(gap["phenomenon"]).overlaps(parse_time(evidence["phenomenon"])):
        return "outside_time"
    if not _box_overlaps(wanted, given):
        return "outside_region"
    return None


def assess(gap: Any, evidence: Iterable[Any], *, as_of: str, accepted_sources: Iterable[str]) -> dict:
    """Assess a gap from what was known at ``as_of``. The gap record is not changed.

    ``accepted_sources`` comes from the caller. A record cannot declare itself trusted.
    """
    validate_gap(gap)
    moment = parse_instant(as_of, "as_of")
    if moment < parse_instant(gap["recorded_at"]):
        raise UrgError("URG-TIME-003", "this gap revision was not recorded yet at as_of")
    accepted = frozenset(accepted_sources)
    when, where = parse_time(gap["phenomenon"]), _region(gap["region"])

    seen: dict[str, dict] = {}
    used: list[tuple[Time, Box, dict]] = []
    denied: list[str] = []
    ignored: list[dict] = []
    for item in evidence:
        validate_evidence(item)
        if item["id"] in seen:
            if seen[item["id"]] != item:
                raise UrgError("URG-EVIDENCE-001", f"two different records use the id {item['id']}")
            continue
        seen[item["id"]] = item
        if parse_instant(item["known_at"]) > moment:
            continue  # Naming it here would leak later knowledge into an earlier view.
        reason = "source_not_accepted" if item["source"] not in accepted else _mismatch(gap, item)
        if reason:
            ignored.append({"id": item["id"], "reason": reason})
        elif item["outcome"] == "access_denied":
            denied.append(item["id"])
        else:
            used.append((parse_time(item["phenomenon"]), _region(item["region"]), item))

    full = [item for time, box, item in used if time.covers(when) and _box_covers(box, where)]
    conflict = any(
        a[2]["value"] != b[2]["value"] and a[0].overlaps(b[0]) and _box_overlaps(a[1], b[1])
        for i, a in enumerate(used) for b in used[i + 1:]
    )
    if conflict:
        state = "contradicted"
    elif full:
        state = "resolved"
    elif used:
        state = "partial"
    else:
        state = "access_denied" if denied else "unknown"
    return {
        "schema": ASSESSMENT_SCHEMA,
        "gap": gap["id"],
        "gap_digest": digest(gap),
        "as_of": as_of,
        "state": state,
        "value": full[0]["value"] if state == "resolved" else None,
        "evidence": sorted(item["id"] for _, _, item in used),
        "denied": sorted(denied),
        "ignored": sorted(ignored, key=lambda entry: entry["id"]),
    }


def review_hypothesis(gap: Any, evidence: Iterable[Any], *, as_of: str, accepted_sources: Iterable[str]) -> dict:
    """Compare the hypothesis of one exact gap revision with what was known at ``as_of``."""
    evidence = list(evidence)
    assessment = assess(gap, evidence, as_of=as_of, accepted_sources=accepted_sources)
    if gap["hypothesis"] is None:
        raise UrgError("URG-HYPOTHESIS-001", "this gap revision has no hypothesis")
    expected = gap["hypothesis"]["value"]
    recorded = parse_instant(gap["recorded_at"])
    used = {item["id"]: item for item in evidence if item["id"] in assessment["evidence"]}
    if assessment["state"] == "contradicted":
        verdict = "disputed"
    elif any(item["value"] != expected for item in used.values()):
        verdict = "refuted"  # The hypothesis claims one value everywhere, so one counterexample is enough.
    elif assessment["state"] == "resolved":
        verdict = "confirmed"
    else:
        verdict = "supported" if used else "untested"
    late = {name for name, item in used.items() if parse_instant(item["known_at"]) > recorded}
    return {
        "schema": REVIEW_SCHEMA,
        "gap": gap["id"],
        "revision": gap["revision"],
        "gap_digest": assessment["gap_digest"],
        "as_of": as_of,
        "hypothesis": gap["hypothesis"],
        "forecast": recorded < parse_time(gap["phenomenon"]).start,
        "state": assessment["state"],
        "verdict": verdict,
        "late_evidence": sorted(late),
        "prior_evidence": sorted(set(used) - late),
    }


def replay(history: Iterable[Any], evidence: Iterable[Any], *, as_of: str, accepted_sources: Iterable[str]) -> dict:
    """Rebuild the view at ``as_of`` from every revision of one gap, oldest first."""
    history, evidence, accepted = list(history), list(evidence), frozenset(accepted_sources)
    if not history or validate_gap(history[0])["revision"] != 1:
        raise UrgError("URG-REVISION-001", "history must start with revision 1")
    for previous, current in zip(history, history[1:]):
        validate_revision(previous, current)
    moment = parse_instant(as_of, "as_of")
    known = [gap for gap in history if parse_instant(gap["recorded_at"]) <= moment]
    if not known:
        raise UrgError("URG-TIME-003", "the gap was not recorded yet at as_of")
    current = known[-1]
    return {
        "revision": current["revision"],
        "assessment": assess(current, evidence, as_of=as_of, accepted_sources=accepted),
        "reviews": [
            {
                "changed_address": [field for field in ADDRESS_FIELDS if gap[field] != current[field]],
                "review": review_hypothesis(gap, evidence, as_of=as_of, accepted_sources=accepted),
            }
            for gap in known if gap["hypothesis"] is not None
        ],
    }
