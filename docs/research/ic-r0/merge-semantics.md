<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 Merge semantic preflight

**Status:** `SIMULATION_ONLY / EXTERNAL_VALIDATION_PENDING`.

Disjoint local IDs do not prove that two communities have disjoint real-world
resources or obligations. The preflight reports semantic candidates and refuses to
resolve them automatically.

## Scenario `merge_semantic_preflight`

- left and right both contain resources of kind `tool`;
- `merge_preflight` returns `REQUIRES_HUMAN_DECISION`, with
  `automatic_merge = false`;
- the scenario records that rejection;
- supplying explicit `keep_separate` decisions changes the result to
  `READY_FOR_EXPLICIT_MERGE`;
- no merge state is created automatically.

## What it does not do

- It does not decide whether two tools are the same physical asset.
- It does not prove two members are the same person.
- It does not compare obligations by content, value or receipt.
- It does not replace signatures, identity verification or legal review.
- A `keep_separate` decision is a research input, not a fact about the world.

## Explicit member/obligation claims

The caller may register claims such as:

```json
{"kind": "member", "left_id": "alice", "right_id": "frank"}
{"kind": "obligation", "left_id": "commitment-1", "right_id": "commitment-1"}
```

These become explicit candidates (`claim:member:...`, `claim:obligation:...`) and
still require a `keep_separate` or `merge_after_review` decision. The preflight
validates that the referenced ids exist; invalid claims return
`REJECTED_INVALID_SEMANTIC_CLAIM`. It does not infer that the claim is true.

In the scenario, the left and right communities each have an open obligation before
preflight, and the caller explicitly claims Alice/Frank may be the same person and
`commitment-1`/`commitment-1` may be the same obligation. The result remains
`REQUIRES_HUMAN_DECISION` until every candidate is decided.

## Auditable decisions

`record_merge_decision(actor, candidate_id, decision, rationale)` writes a
`merge_decision_recorded` event and a state record. It rejects invalid decision values
and blank rationales. In `merge_semantic_decision_record`, Alice records explicit
`keep_separate` decisions for all candidates, then the preflight becomes ready.

The decision record is audit evidence: it shows who decided what and why. It is not a
signature, not proof that the decision is correct, and not a substitute for external
review.

## v1 schema

`institution-ir-1-draft` declares `merge_decisions[]` with candidate id, decision,
rationale, recorder and sequence. The compiler rejects missing candidate ids, invalid
decision values, blank rationales and recorders outside membership. The v1 simulation
plan includes a `validate_merge_decision_records` step.

## Candidate example

```text
candidate_id: resource-kind:tool
question: are the tool resources the same real assets?
decision: keep_separate | merge_after_review
```
