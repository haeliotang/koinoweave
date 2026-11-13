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

## Candidate example

```text
candidate_id: resource-kind:tool
question: are the tool resources the same real assets?
decision: keep_separate | merge_after_review
```
