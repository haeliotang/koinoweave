<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 rejection and blocking codes

**Status:** `SIMULATION_ONLY`.

Every observed rejection or blocking code in the 33 scenarios is listed here.

| Code | Meaning |
|---|---|
| `BLOCKED_CORRUPT_HISTORY` | replay refuses a tampered event history |
| `BLOCKED_CORRUPT_IMPORT` | snapshot/IR import refuses corrupt or inconsistent state |
| `REJECTED_ADMIN_EXIT_GATE` | exit cannot be gated indefinitely by an administrator |
| `REJECTED_DUPLICATE_MEMBER` | duplicate member id in merge/import |
| `REJECTED_DUPLICATE_RESOURCE` | duplicate resource id in merge/import |
| `REJECTED_FEDERATION_MERGE_UNSUPPORTED` | merging federated institutions is not modeled |
| `REJECTED_FORGED_CONSENT` | consent claim without a recorded consent event |
| `REJECTED_HISTORY_REWRITE` | recorded dispute/conflict cannot be erased or rewritten |
| `REJECTED_INVALID_DECISION` | conflict decision not one of the allowed outcomes |
| `REJECTED_MISSING_RATIONALE` | conflict/merge decision without rationale |
| `REJECTED_NOT_ACTIVE` | institution or member is not active for the operation |
| `REJECTED_NO_AUTHORITY` | actor lacks the authority required by the operation |
| `REJECTED_UNAUTHORIZED` | no matching resource/action authorization |
| `REQUIRES_HUMAN_DECISION` | the compiler refuses to decide and returns a human-decision status |

The machine-readable check is `check_rejection_codes.py`; artifact:
[evidence/rejection-codes.json](evidence/rejection-codes.json).
