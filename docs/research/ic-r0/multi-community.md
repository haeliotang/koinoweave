<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 multi-community combined experiment

**Status:** `SIMULATION_ONLY`.

`multi_community_cycle` exercises several mechanisms together:

1. Two communities form independently.
2. Each records an obligation and a dispute.
3. They merge with explicit consents and a bootstrap compact.
4. The merged community uses a use-limited borrow grant.
5. It proposes and activates a collective threshold grant.
6. It fissions into three successors.

Assertions:

- local ids are namespaced and unique after merge;
- open obligations from both sides survive the merge and fission;
- private ownership survives;
- successors inherit no authority;
- active collective grants are terminated by fission.

## Why this matters

Unit scenarios can pass while their composition fails: obligations may be re-keyed,
authorities may survive a lifecycle transition, or a collective grant may remain
“active” after its institution dissolves. The combined scenario checks those seams.

## Limits

- The sequence is a deterministic model script, not a real multi-community trial.
- It does not resolve semantic identity between members of different communities.
- It does not test real network partition, storage loss or user behavior.
