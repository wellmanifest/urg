# URG specification

Status: experimental. The reference implementation is `standard/reference.py`
and, for goals, `standard/profiles.py`.

## 1. Records

A **gap** says what is not known. An **evidence** record says what one source
observed, or that access was refused. An **assessment** and a **hypothesis review**
are computed from both and are never stored inside the gap.

The gap record is `v1alpha2`; the other records are `v1alpha1`. Gap `v1alpha1` had no
`recorded_at` and is not accepted.

| Need | Field | Form |
| --- | --- | --- |
| Identity | `id` | `urn:uritime:gap:<id>` |
| Version | `revision`, `previous` | integer from 1; digest of the earlier record |
| Owner project | `scope` | `scope://` address from `wellmanifest/scope` |
| Subject and parameter | `target`, `property` | URI and name |
| Unit and frame of reference | `unit`, `frame` | text, compared exactly |
| Time of the phenomenon | `phenomenon` | `urt:v1:instant:` or `urt:v1:interval:` in UTC |
| Point or area | `region` | `null`, or `[minimum, maximum]` for each axis |
| Conditions | `conditions` | named typed values |
| When the gap was noticed | `recognized_at` | URT instant |
| When this revision was written | `recorded_at` | URT instant |
| Assumption | `hypothesis` | `null`, or a value and its basis |
| What would settle it | `expected_evidence` | text |

URG adds no URI scheme and no time grammar. It accepts only the inline, canonical
UTC forms of URT, which need no lookup. Decimal numbers are canonical strings such as
`"12.5"`, so equal numbers have equal bytes.

## 2. Assessment

The caller supplies `as_of` and the accepted sources. Evidence cannot declare itself
trusted. Evidence with `known_at` after `as_of` is left out completely.

Evidence applies only when scope, target, property, unit, frame, conditions and axes
are equal and its time and region overlap the gap. URG does not convert units or
frames. Evidence that does not apply is listed in `ignored` with a reason.

The first matching row gives the state:

| State | Rule |
| --- | --- |
| `contradicted` | Two observations with different values share a place and time |
| `resolved` | One observation covers the whole time and region of the gap |
| `partial` | At least one observation applies, but none covers the whole gap |
| `access_denied` | No observation applies, and access was refused |
| `unknown` | Nothing applies |

- A refusal is not evidence that something does not exist.
- A point never closes an area or an interval. Several partial observations stay
  `partial`, also when together they would cover the gap.
- Intervals are half-open, `[start, end)`. Regions include their boundaries.
- `value` is set only for `resolved`.

## 3. Revisions

A revision has a number one higher than the earlier record and carries its digest.
It keeps `id`, `scope` and `recognized_at`, and its `recorded_at` is later. Other
fields can be corrected, including the address. The digest is SHA-256 over RFC 8785
canonical JSON.

## 4. Hypothesis review

A hypothesis claims one value for the whole time and region of the gap. A review
compares it with the evidence that applies at `as_of`. It is tied by `gap_digest` to
the revision that states the hypothesis, not to the newest one.

| Verdict | Rule |
| --- | --- |
| `disputed` | The assessment is `contradicted` |
| `refuted` | An applicable observation has another value, also for a part of the gap |
| `confirmed` | The assessment is `resolved` with the same value |
| `supported` | The assessment is `partial` and every observation has the same value |
| `untested` | No observation applies |

- Refusals and ignored evidence never support or refute a hypothesis.
- Values are compared exactly. A tolerance is not part of this version.
- `forecast` is true when the revision was recorded before the phenomenon started.
- `late_evidence` became known after the revision was recorded. `prior_evidence` was
  already known, so agreement with it is not a successful prediction.

## 5. Replay

`replay` takes every revision of one gap and rebuilds the view at `as_of`. It uses the
newest revision recorded by then and reviews each earlier hypothesis on its own terms.
`changed_address` lists the address fields that differ from the revision in force.

Later revisions and later evidence do not change the view of an earlier `as_of`. This
holds when records are added with true `recorded_at` and `known_at` values. The caller
must protect those values; URG does not verify them.

## 6. Goals

A **goal** (`goal/v1alpha1`) states a required outcome and the environment in which it must
hold. It lists the gaps that matter, the required competences, the known contradictions and
the planned research. It has revisions like a gap: a changed environment is a new revision.

`view_goal` computes a **goal view** at `as_of` from the goal, the full history of its gaps
and the evidence. It shows facts (`resolved` gaps) and unknowns (all other gaps) separately.

### 6.1 Competence

A competence result is an ordinary evidence record. `target` is the performer, `property`
the competence, `frame` the taxonomy and its version, `conditions` the environment of the
trial, `unit` is `"1"`, `region` is `null` and `value` is boolean. `source` is the verifier.

In each environment only the newest result counts. If results of the same time differ, the
failure counts. The first matching row gives the state of a requirement:

| State | Rule |
| --- | --- |
| `failed` | The result in the environment of the goal is a failure |
| `verified` | It is a success, and at least `min_contexts` environments have a success |
| `insufficient_contexts` | It is a success, but too few environments have one |
| `untested_environment` | There are results, but none in the environment of the goal |
| `access_denied` | There are no results, and access was refused |
| `unknown` | Nothing applies |

- `min_contexts` is at least 2, and environments are compared exactly.
- A performer cannot verify itself, even if the caller accepts it as a source.
- `candidates` lists performers with every requirement `verified`. A goal without
  requirements has no candidates.

### 6.2 Contradictions

A contradiction says that one action improves one parameter and worsens another. In TRIZ
terms it is `technical` with two parameters and `physical` with opposite demands on one.
It is `supported` when its listed evidence has an accepted observation for both sides, and
`assumed` otherwise. Support does not prove that the action is the cause.

### 6.3 Research

A research entry names the gap, the method, the signal that would refute the hypothesis and
a review time. It is `answered` when the gap is resolved, `review_due` from `review_at`, and
`open` before that.

## 7. Closing and reopening

URG has no event for closing a gap. An assessment is computed again at any `as_of`, so its
state can change when evidence is added. A decision that a gap is closed is a separate,
append-only fact in an existing format, and it uses the same `urn:uritime:gap:` identifier:

| Place | Format | Events |
| --- | --- | --- |
| Documentation of a repository | DOCS-014 in [`wellmanifest/docs`](https://github.com/wellmanifest/docs/blob/main/docs/standard/POLICY.md) | `opened`, `resolved`, `reopened` |
| Event stream | [`uribus.plan_events`](https://github.com/uritime/uribus/blob/main/docs/information/plan-events.md) | `plan.gap.opened`, `plan.gap.resolved`, `plan.gap.reopened` |

An assessment can be the source of the evidence that such a record needs:

| Assessment | Evidence result |
| --- | --- |
| `resolved` | `met`, if the closing criterion asks only for the value of the gap |
| `contradicted`, after the gap was closed | `invalidated` |
| `partial`, `unknown` or `access_denied` | none: missing knowledge does not refute a closed gap |

- The evidence is recorded by an actor and checked by another verifier. A sensor or the
  `source` of a URG record cannot close a gap, and `resolved` does not close it by itself.
- Name the assessment by its digest and `as_of`, and give the revision of the examined source.
  Without them the result cannot be repeated.
- A repeated observation keeps its `id` and counts once. The same `id` with other content is an
  error, not new evidence.
- A corrected target, unit or region is a new URG revision. In DOCS-014 another context or
  criterion is a new gap.

## 8. Limits

- An assessment grants no authority and starts no work.
- The JSON Schemas check shape. Date validity, order of bounds and time order are
  checked by the reference implementation.
- A goal view assigns nobody. A proposal and an owner need a separate decision.
- URG does not detect that a verifier and a performer are related under different URIs.
