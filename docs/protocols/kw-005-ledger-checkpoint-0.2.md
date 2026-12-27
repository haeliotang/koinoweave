<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-005 Ledger checkpoint 0.2.0

Schema `specs/kw005-ledger-checkpoint/0.2.0/schema.json`; pipeline `validation-0.2.md`. A checkpoint is a device's signed statement of how
long its own event ledger is and which hash it ends in. A copy kept elsewhere makes a later rewrite or truncation visible.

| Member | Meaning |
|---|---|
| `protocol`, `version` | `kw-ledger-checkpoint`, `0.2.0` |
| `identity_id` | owner of the ledger; MUST equal `signature.identity_id` (KW-1211) |
| `first_event_hash` | hash of event 1; names the ledger |
| `seq` | number of the last covered event, >= 1 (equals the number of covered events) |
| `head_hash` | hash of event `seq` |
| `created_at` | timestamp, information only |
| `signature` | `{identity_id, key_epoch, key_id, suite, value}`, purpose `ledger-checkpoint` |

## Event hashing (generation 2)

Events are numbered from 1 without gaps. `LE64` is a 64-bit little-endian integer (two's complement for `created_at_unix`), `lp(x)` = LE64(byte length of x) || x,
and all strings are UTF-8. `event_id` and hashes are written, and hashed, in the `sha256:<hex>` text form.

```
event_id = SHA-256( "kw-event-id-v2" || LE64(seq) || lp(kind) || lp(payload_json) || LE64(created_at_unix) )
hash     = SHA-256( "kw-event-hash-v2" || LE64(seq) || lp(event_id) || lp(prev_hash) || lp(kind) || lp(payload_json)
                    || LE64(created_at_unix) )
```

`prev_hash` of event 1 is `sha256:` followed by 64 zeros, otherwise the previous event's `hash`.

## Creation and replay

A checkpoint covering events 1..n is stored in event n+1 (kind `ledger_checkpoint_created`) and does not cover itself. In a `rotate` or `recover`
transaction the identity event is appended first, then the **new** key signs a checkpoint covering it. A checkpoint can also be made on demand.

Replay requires for each stored checkpoint in event e: the signature verifies under usage `History` with the registry as of event e; the signer is
the key in force of the device's own identity as of event e, not of any other identity; `seq` = e - 1;
`head_hash` and `first_event_hash` equal the ledger's. Any difference is KW-4006.

## Checking an exported checkpoint

First match in this order:

| Step | Finding | Outcome |
|---|---|---|
| 1 | P1..P8 fails | error with that code |
| 2 | the signature cannot be judged here: P9 (usage `New`) gives KW-1006 (unknown identity or epoch) or KW-8002 (suite not permitted), or P5 gives KW-8001 (unknown suite) and nothing else of P1..P8 fails | `NOT_VERIFIABLE` with that code, never KW-4006 |
| 3 | P9 fails otherwise: other key, purpose, bad signature | `MISMATCH`, KW-4006, detail names the P9 code |
| 4 | `first_event_hash` differs from the local event 1 | `OTHER_LEDGER` |
| 5 | local event `seq` does not exist, or its hash is not `head_hash` | `MISMATCH`, KW-4006 |
| 6 | otherwise | `MATCH` |

`NOT_VERIFIABLE` proves nothing about the ledger, good or bad, and is not to be shown as if the ledger had passed. If the unverified hashes contradict the ledger (steps 4 and 5), the
detail says so. A `rotate` or `recover` that is given such a checkpoint refuses with its code.

Only `MATCH` is success (exit status zero). The state of the signing key (`retired`, `compromised`) does not change the outcome and is shown beside it, because `MATCH` compares
the ledger with a copy the operator kept. A checkpoint says nothing about events after `seq`, and a rewrite by a holder of the key is visible only against a copy made earlier.
