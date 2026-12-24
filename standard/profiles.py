"""Goal, competence, contradiction and research profiles on top of URG gap records.

A goal view is computed. It names candidates, but it assigns nobody and starts no work.
"""
from __future__ import annotations

from typing import Any, Iterable

from reference import (
    _DIGEST, _GAP_ID, _NAME, _SCOPE, _URI, Time, UrgError, _closed, _match, _text, _value,
    digest, parse_instant, parse_time, replay, validate_evidence,
)

GOAL_SCHEMA = "wellmanifest.urg/goal/v1alpha1"
VIEW_SCHEMA = "wellmanifest.urg/goal-view/v1alpha1"

COMPETENCE_STATES = (
    "verified", "failed", "untested_environment", "insufficient_contexts", "access_denied", "unknown")
MIN_CONTEXTS = 2


def _items(value: Any, field: str) -> list:
    if not isinstance(value, list):
        raise UrgError("URG-SHAPE-001", f"{field} must be an array")
    return value


def _unique(keys: Iterable[Any], field: str) -> None:
    keys = list(keys)
    if len(set(keys)) != len(keys):
        raise UrgError("URG-GOAL-001", f"duplicate entry in {field}")


def _side(value: Any, where: str) -> tuple[str, str]:
    _closed(value, ("target", "property"), where)
    _match(_URI, value["target"], "URG-ADDRESS-001", f"{where} target")
    _match(_NAME, value["property"], "URG-SHAPE-001", f"{where} property")
    return value["target"], value["property"]


def _contradiction(item: Any) -> str:
    _closed(item, ("id", "kind", "action", "improves", "worsens", "basis", "evidence"), "contradiction")
    _match(_NAME, item["id"], "URG-SHAPE-001", "contradiction id")
    _text(item["action"], "contradiction action")
    _text(item["basis"], "contradiction basis")
    same = _side(item["improves"], "improves") == _side(item["worsens"], "worsens")
    if item["kind"] not in ("technical", "physical"):
        raise UrgError("URG-SHAPE-001", "contradiction kind must be technical or physical")
    if same != (item["kind"] == "physical"):
        raise UrgError(
            "URG-GOAL-002", "a technical contradiction has two parameters and a physical one has a single parameter")
    for name in _items(item["evidence"], "contradiction evidence"):
        _match(_URI, name, "URG-ADDRESS-001", "contradiction evidence")
    _unique(item["evidence"], "contradiction evidence")
    return item["id"]


def validate_goal(goal: Any) -> dict:
    _closed(goal, ("schema", "id", "revision", "previous", "scope", "recorded_at", "outcome", "environment",
                   "gaps", "requirements", "contradictions", "research"), "goal")
    if goal["schema"] != GOAL_SCHEMA:
        raise UrgError("URG-SHAPE-001", "unsupported goal schema")
    _match(_URI, goal["id"], "URG-ADDRESS-001", "goal id")
    if type(goal["revision"]) is not int or not 1 <= goal["revision"] <= 2**53 - 1:
        raise UrgError("URG-REVISION-001", "revision must be a positive integer")
    if (goal["revision"] == 1) != (goal["previous"] is None):
        raise UrgError("URG-REVISION-001", "only revision 1 has no previous digest")
    if goal["previous"] is not None:
        _match(_DIGEST, goal["previous"], "URG-REVISION-001", "previous")
    _match(_SCOPE, goal["scope"], "URG-ADDRESS-001", "scope")
    parse_instant(goal["recorded_at"], "recorded_at")
    _text(goal["outcome"], "outcome")
    if not isinstance(goal["environment"], dict) or not goal["environment"]:
        raise UrgError("URG-SHAPE-001", "environment must name at least one condition")
    for name, value in goal["environment"].items():
        _match(_NAME, name, "URG-SHAPE-001", "environment name")
        _value(value, f"environment {name}")
    for name in _items(goal["gaps"], "gaps"):
        _match(_GAP_ID, name, "URG-ADDRESS-001", "gap id")
    _unique(goal["gaps"], "gaps")
    for item in _items(goal["requirements"], "requirements"):
        _closed(item, ("competence", "frame", "min_contexts"), "requirement")
        _match(_NAME, item["competence"], "URG-SHAPE-001", "competence")
        _text(item["frame"], "competence frame")
        if type(item["min_contexts"]) is not int or not MIN_CONTEXTS <= item["min_contexts"] <= 100:
            raise UrgError("URG-GOAL-003", f"min_contexts must be from {MIN_CONTEXTS} to 100")
    _unique(((item["competence"], item["frame"]) for item in goal["requirements"]), "requirements")
    _unique([_contradiction(item) for item in _items(goal["contradictions"], "contradictions")], "contradictions")
    for item in _items(goal["research"], "research"):
        _closed(item, ("gap", "method", "refuted_by", "review_at"), "research")
        _match(_GAP_ID, item["gap"], "URG-ADDRESS-001", "research gap")
        if item["gap"] not in goal["gaps"]:
            raise UrgError("URG-GOAL-001", "research must answer a gap of this goal")
        _text(item["method"], "research method")
        _text(item["refuted_by"], "research refuted_by")
        parse_instant(item["review_at"], "review_at")
    _unique((item["gap"] for item in goal["research"]), "research")
    return goal


def validate_goal_revision(previous: Any, current: Any) -> dict:
    """A changed environment is a new revision, so the earlier plan stays readable."""
    validate_goal(previous)
    validate_goal(current)
    if current["revision"] != previous["revision"] + 1 or current["previous"] != digest(previous):
        raise UrgError("URG-REVISION-001", "revision does not continue the given record")
    for field in ("id", "scope"):
        if current[field] != previous[field]:
            raise UrgError("URG-REVISION-002", f"a revision cannot change {field}")
    if parse_instant(current["recorded_at"]) <= parse_instant(previous["recorded_at"]):
        raise UrgError("URG-REVISION-003", "a revision must be recorded after the earlier record")
    return current


def _known(evidence: list, moment: Any) -> list[dict]:
    seen: dict[str, dict] = {}
    for item in evidence:
        validate_evidence(item)
        if seen.setdefault(item["id"], item) != item:
            raise UrgError("URG-EVIDENCE-001", f"two different records use the id {item['id']}")
    return [item for item in seen.values() if parse_instant(item["known_at"]) <= moment]


def _refusal(goal: dict, requirement: dict, item: dict, accepted: frozenset) -> str | None:
    """Why a record about this performer and competence does not count."""
    if item["source"] == item["target"]:
        return "self_verified"
    if item["source"] not in accepted:
        return "source_not_accepted"
    if item["scope"] != goal["scope"]:
        return "scope_mismatch"
    if item["frame"] != requirement["frame"]:
        return "frame_mismatch"
    if item["unit"] != "1" or item["region"] is not None:
        return "not_a_competence_record"
    if item["outcome"] == "observed" and item["value"]["type"] != "boolean":
        return "not_a_competence_record"
    return None


def _competence(goal: dict, requirement: dict, performer: str, known: list[dict], accepted: frozenset) -> dict:
    contexts: list[tuple[dict, Time, bool]] = []  # the newest result in each environment
    used, denied, ignored = [], [], []
    for item in known:
        if item["target"] != performer or item["property"] != requirement["competence"]:
            continue
        reason = _refusal(goal, requirement, item, accepted)
        if reason:
            ignored.append({"id": item["id"], "reason": reason})
            continue
        if item["outcome"] == "access_denied":
            denied.append(item["id"])
            continue
        used.append(item["id"])
        when, passed = parse_time(item["phenomenon"]), item["value"]["value"]
        for index, (environment, newest, result) in enumerate(contexts):
            if environment == item["conditions"]:
                if when.end > newest.end:
                    contexts[index] = (environment, when, passed)
                elif when.end == newest.end:
                    contexts[index] = (environment, newest, result and passed)
                break
        else:
            contexts.append((item["conditions"], when, passed))
    current = next((result for environment, _, result in contexts if environment == goal["environment"]), None)
    demonstrated = sum(result for _, _, result in contexts)
    if current is False:
        state = "failed"
    elif current is None:
        state = "untested_environment" if contexts else "access_denied" if denied else "unknown"
    else:
        state = "verified" if demonstrated >= requirement["min_contexts"] else "insufficient_contexts"
    return {
        "competence": requirement["competence"],
        "frame": requirement["frame"],
        "state": state,
        "contexts": demonstrated,
        "evidence": sorted(used),
        "denied": sorted(denied),
        "ignored": sorted(ignored, key=lambda entry: entry["id"]),
    }


def _supported(goal: dict, side: dict, listed: list[str], known: list[dict], accepted: frozenset) -> bool:
    return any(
        item["id"] in listed and item["outcome"] == "observed" and item["source"] in accepted
        and item["scope"] == goal["scope"]
        and (item["target"], item["property"]) == (side["target"], side["property"])
        for item in known
    )


def _tension(goal: dict, item: dict, known: list[dict], accepted: frozenset) -> dict:
    """Records about both parameters support a contradiction; they do not prove its cause."""
    open_sides = [side for side in ("improves", "worsens")
                  if not _supported(goal, item[side], item["evidence"], known, accepted)]
    return {"id": item["id"], "state": "assumed" if open_sides else "supported", "open_sides": open_sides}


def view_goal(goal: Any, *, gaps: Iterable[Iterable[Any]], evidence: Iterable[Any], performers: Iterable[str],
              as_of: str, accepted_sources: Iterable[str]) -> dict:
    """Show the facts, unknowns, contradictions and competences of one goal at ``as_of``.

    ``gaps`` holds the full history of each gap, oldest revision first. A performer cannot
    verify itself, also when the caller accepts it as a source.
    """
    validate_goal(goal)
    moment = parse_instant(as_of, "as_of")
    if moment < parse_instant(goal["recorded_at"]):
        raise UrgError("URG-TIME-003", "this goal revision was not recorded yet at as_of")
    evidence, performers, accepted = list(evidence), list(performers), frozenset(accepted_sources)
    known = _known(evidence, moment)
    for performer in performers:
        _match(_URI, performer, "URG-ADDRESS-001", "performer")
    _unique(performers, "performers")

    histories: dict[str, list] = {}
    for history in gaps:
        history = list(history)
        view = replay(history, evidence, as_of=as_of, accepted_sources=accepted)
        name = view["assessment"]["gap"]
        if name in histories or name not in goal["gaps"] or history[0]["scope"] != goal["scope"]:
            raise UrgError("URG-GOAL-001", f"gap {name} is repeated or does not belong to this goal")
        histories[name] = view["assessment"]
    missing = [name for name in goal["gaps"] if name not in histories]
    if missing:
        raise UrgError("URG-GOAL-001", f"no record of gap {missing[0]}")

    matches = [
        {"performer": performer, "requirements": [
            _competence(goal, requirement, performer, known, accepted) for requirement in goal["requirements"]]}
        for performer in sorted(performers)
    ]
    resolved = {name for name, item in histories.items() if item["state"] == "resolved"}
    return {
        "schema": VIEW_SCHEMA,
        "goal": goal["id"],
        "revision": goal["revision"],
        "goal_digest": digest(goal),
        "as_of": as_of,
        "facts": [{"gap": name, "value": histories[name]["value"]} for name in sorted(resolved)],
        "unknowns": [{"gap": name, "state": histories[name]["state"]} for name in sorted(set(histories) - resolved)],
        "contradictions": [_tension(goal, item, known, accepted) for item in goal["contradictions"]],
        "research": [
            {"gap": item["gap"], "state": "answered" if item["gap"] in resolved
             else "review_due" if moment >= parse_instant(item["review_at"]) else "open"}
            for item in goal["research"]
        ],
        "performers": matches,
        # Without a requirement there is nothing to verify, so nobody is a candidate.
        "candidates": [entry["performer"] for entry in matches if entry["requirements"]
                       and all(item["state"] == "verified" for item in entry["requirements"])],
    }
