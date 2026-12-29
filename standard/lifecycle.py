"""Deterministic binding of URG assessments to DOCS-014 and URI Bus lifecycle events."""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from reference import (
    _GAP_ID,
    _URI,
    ASSESSMENT_SCHEMA,
    STATES,
    UrgError,
    _closed,
    _match,
    _text,
    digest,
    parse_instant,
    replay,
)

LIFECYCLE_EVIDENCE_SCHEMA = "wellmanifest.urg/lifecycle-evidence/v1alpha1"
LIFECYCLE_SUMMARY_SCHEMA = "wellmanifest.urg/lifecycle-summary/v1alpha1"
LIFECYCLE_STATES = ("opened", "resolved", "reopened")

DOCS_TO_PLAN = {
    "opened": "plan.gap.opened",
    "resolved": "plan.gap.resolved",
    "reopened": "plan.gap.reopened",
}
PLAN_TO_DOCS = {value: key for key, value in DOCS_TO_PLAN.items()}
TRANSITION_EVENTS = frozenset(DOCS_TO_PLAN) | frozenset(PLAN_TO_DOCS)

ASSESSMENT_FIELDS = (
    "schema",
    "gap",
    "gap_digest",
    "as_of",
    "state",
    "value",
    "evidence",
    "denied",
    "ignored",
)
TRANSITION_FIELDS = (
    "id",
    "gap",
    "event",
    "recorded_at",
    "as_of",
    "source_revision",
    "actor",
    "verifier",
    "assessment_digest",
)
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def normalize_event(event: Any) -> tuple[str, str]:
    """Normalize a DOCS-014 or URI Bus gap lifecycle event into ``(docs_event, plan_event)``."""
    if isinstance(event, str):
        if event in DOCS_TO_PLAN:
            return event, DOCS_TO_PLAN[event]
        if event in PLAN_TO_DOCS:
            docs_event = PLAN_TO_DOCS[event]
            return docs_event, event
    raise UrgError("URG-LIFECYCLE-001", f"unsupported lifecycle event: {event!r}")


def _validate_assessment(assessment: Any) -> dict[str, Any]:
    record = _closed(assessment, ASSESSMENT_FIELDS, "assessment")
    if record["schema"] != ASSESSMENT_SCHEMA:
        raise UrgError("URG-SHAPE-001", "unsupported assessment schema")
    _match(_GAP_ID, record["gap"], "URG-ADDRESS-001", "gap id")
    _match(_DIGEST_RE, record["gap_digest"], "URG-LIFECYCLE-004", "gap_digest")
    parse_instant(record["as_of"], "as_of")
    if record["state"] not in STATES:
        raise UrgError("URG-SHAPE-001", f"invalid assessment state: {record['state']!r}")
    return record


def _check_independence(actor: str, verifier: str, evidence_sources: frozenset[str]) -> None:
    _match(_URI, actor, "URG-ADDRESS-001", "actor")
    _match(_URI, verifier, "URG-ADDRESS-001", "verifier")
    if actor == verifier:
        raise UrgError("URG-LIFECYCLE-002", "recording actor and verifier must differ")
    if actor in evidence_sources:
        raise UrgError("URG-LIFECYCLE-002", "evidence source cannot act as lifecycle actor")
    if verifier in evidence_sources:
        raise UrgError("URG-LIFECYCLE-002", "evidence source cannot verify lifecycle transition")


def derive_lifecycle_evidence(
    assessment: Any,
    *,
    prior_lifecycle_state: str,
    source_revision: str,
    actor: str,
    verifier: str,
    evidence_sources: Iterable[str] = (),
    value_only_criterion: bool = True,
) -> dict[str, Any]:
    """Derive DOCS-014 / URI Bus lifecycle evidence from one URG assessment.

    An assessment never closes a gap by itself and grants no authority.
    """
    record = _validate_assessment(assessment)
    if prior_lifecycle_state not in LIFECYCLE_STATES:
        raise UrgError(
            "URG-LIFECYCLE-001", f"invalid prior_lifecycle_state: {prior_lifecycle_state!r}"
        )
    _text(source_revision, "source_revision")
    sources = frozenset(evidence_sources)
    _check_independence(actor, verifier, sources)

    state = record["state"]
    evidence_result = "none"
    eligible_transition: str | None = None
    if state == "resolved" and value_only_criterion is True:
        evidence_result = "met"
        if prior_lifecycle_state in {"opened", "reopened"}:
            eligible_transition = "resolved"
    elif state == "contradicted" and prior_lifecycle_state == "resolved":
        evidence_result = "invalidated"
        eligible_transition = "reopened"

    docs_event = eligible_transition
    plan_event = DOCS_TO_PLAN[docs_event] if docs_event is not None else None
    return {
        "schema": LIFECYCLE_EVIDENCE_SCHEMA,
        "gap": record["gap"],
        "gap_digest": record["gap_digest"],
        "assessment_digest": digest(record),
        "as_of": record["as_of"],
        "source_revision": source_revision,
        "actor": actor,
        "verifier": verifier,
        "assessment_state": state,
        "prior_lifecycle_state": prior_lifecycle_state,
        "evidence_result": evidence_result,
        "eligible_transition": eligible_transition,
        "docs_event": docs_event,
        "plan_event": plan_event,
        "auto_closed": False,
        "grants_authority": False,
    }


def _validate_transition(raw: Any) -> tuple[dict[str, Any], str, str]:
    item = _closed(raw, TRANSITION_FIELDS, "transition")
    _match(_URI, item["id"], "URG-ADDRESS-001", "transition id")
    _match(_GAP_ID, item["gap"], "URG-ADDRESS-001", "gap id")
    docs_event, plan_event = normalize_event(item["event"])
    parse_instant(item["recorded_at"], "recorded_at")
    parse_instant(item["as_of"], "as_of")
    _text(item["source_revision"], "source_revision")
    _match(_URI, item["actor"], "URG-ADDRESS-001", "actor")
    _match(_URI, item["verifier"], "URG-ADDRESS-001", "verifier")
    if item["assessment_digest"] is not None:
        _match(_DIGEST_RE, item["assessment_digest"], "URG-LIFECYCLE-004", "assessment_digest")
    return item, docs_event, plan_event


def verify_lifecycle_history(
    gap_history: Iterable[Any],
    evidence: Iterable[Any],
    transitions: Iterable[Any],
    *,
    accepted_sources: Iterable[str],
    value_only_criterion: bool = True,
) -> dict[str, Any]:
    """Verify an append-only DOCS-014 / URI Bus lifecycle stream against URG replay."""
    history_list = list(gap_history)
    evidence_list = list(evidence)
    transitions_list = list(transitions)
    if not history_list:
        raise UrgError("URG-REVISION-001", "gap history must not be empty")
    if not transitions_list:
        raise UrgError("URG-LIFECYCLE-001", "transitions must not be empty")

    evidence_sources = frozenset(
        item["source"]
        for item in evidence_list
        if isinstance(item, dict) and isinstance(item.get("source"), str)
    )
    accepted = frozenset(accepted_sources)

    seen: dict[str, dict[str, Any]] = {}
    unique: list[tuple[dict[str, Any], str, str]] = []
    deduped_count = 0
    for raw in transitions_list:
        item, docs_event, plan_event = _validate_transition(raw)
        tid = item["id"]
        if tid in seen:
            if seen[tid] != item:
                raise UrgError(
                    "URG-LIFECYCLE-003", f"conflicting transition records share id {tid}"
                )
            deduped_count += 1
            continue
        seen[tid] = item
        unique.append((item, docs_event, plan_event))

    first_gap = history_list[0]
    gap_id = first_gap.get("id") if isinstance(first_gap, dict) else None
    if not isinstance(gap_id, str):
        raise UrgError("URG-ADDRESS-001", "invalid gap id in history")
    for record in history_list:
        if not isinstance(record, dict) or record.get("id") != gap_id:
            raise UrgError("URG-LIFECYCLE-001", "gap history must contain one gap URN")
    for item, _, _ in unique:
        if item["gap"] != gap_id:
            raise UrgError("URG-LIFECYCLE-001", "transition gap URN does not match history")

    previous_recorded = None
    for item, _, _ in unique:
        recorded_at = parse_instant(item["recorded_at"], "recorded_at")
        if previous_recorded is not None and recorded_at < previous_recorded:
            raise UrgError("URG-TIME-003", "transition recorded_at must be non-decreasing")
        previous_recorded = recorded_at

    current_state: str | None = None
    summary_events: list[dict[str, Any]] = []
    latest_assessment_digest: str | None = None
    latest_source_revision: str | None = None

    for index, (item, docs_event, plan_event) in enumerate(unique):
        _check_independence(item["actor"], item["verifier"], evidence_sources)
        replayed = replay(
            history_list,
            evidence_list,
            as_of=item["as_of"],
            accepted_sources=accepted,
        )
        assessment = replayed["assessment"]
        computed_digest = digest(assessment)

        if index == 0:
            if docs_event != "opened":
                raise UrgError("URG-LIFECYCLE-001", "first transition must be opened")
            if item["assessment_digest"] is not None and (
                item["assessment_digest"] != computed_digest
            ):
                raise UrgError(
                    "URG-LIFECYCLE-004",
                    "opened assessment_digest does not match replayed assessment",
                )
            current_state = "opened"
            latest_assessment_digest = item["assessment_digest"] or computed_digest
            latest_source_revision = item["source_revision"]
            summary_events.append(
                {
                    "id": item["id"],
                    "docs_event": docs_event,
                    "plan_event": plan_event,
                    "as_of": item["as_of"],
                    "assessment_digest": latest_assessment_digest,
                    "evidence_result": "none",
                }
            )
            continue

        assert current_state is not None
        if docs_event == "opened":
            raise UrgError("URG-LIFECYCLE-001", "gap already opened")

        if item["assessment_digest"] is None:
            raise UrgError(
                "URG-LIFECYCLE-004",
                f"{docs_event} transition requires assessment_digest",
            )
        if item["assessment_digest"] != computed_digest:
            raise UrgError(
                "URG-LIFECYCLE-004",
                f"{docs_event} assessment_digest does not match replayed assessment",
            )

        derived = derive_lifecycle_evidence(
            assessment,
            prior_lifecycle_state=current_state,
            source_revision=item["source_revision"],
            actor=item["actor"],
            verifier=item["verifier"],
            evidence_sources=evidence_sources,
            value_only_criterion=value_only_criterion,
        )
        if docs_event == "resolved":
            if current_state not in {"opened", "reopened"}:
                raise UrgError(
                    "URG-LIFECYCLE-001",
                    f"cannot transition to resolved from {current_state}",
                )
            if (
                derived["evidence_result"] != "met"
                or derived["eligible_transition"] != "resolved"
            ):
                raise UrgError(
                    "URG-LIFECYCLE-004",
                    f"assessment state {assessment['state']!r} cannot close gap",
                )
            current_state = "resolved"
        elif docs_event == "reopened":
            if current_state != "resolved":
                raise UrgError(
                    "URG-LIFECYCLE-001",
                    f"cannot transition to reopened from {current_state}",
                )
            if (
                derived["evidence_result"] != "invalidated"
                or derived["eligible_transition"] != "reopened"
            ):
                raise UrgError(
                    "URG-LIFECYCLE-004",
                    f"assessment state {assessment['state']!r} cannot refute closed gap",
                )
            current_state = "reopened"

        latest_assessment_digest = computed_digest
        latest_source_revision = item["source_revision"]
        summary_events.append(
            {
                "id": item["id"],
                "docs_event": docs_event,
                "plan_event": plan_event,
                "as_of": item["as_of"],
                "assessment_digest": computed_digest,
                "evidence_result": derived["evidence_result"],
            }
        )

    assert current_state is not None
    return {
        "schema": LIFECYCLE_SUMMARY_SCHEMA,
        "gap": gap_id,
        "current_state": current_state,
        "transitions_verified": len(unique),
        "deduped_count": deduped_count,
        "latest_assessment_digest": latest_assessment_digest,
        "latest_source_revision": latest_source_revision,
        "events": summary_events,
        "grants_authority": False,
    }
