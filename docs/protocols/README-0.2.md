<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave — Protocol Documents Index, generation 0.2

**Status:** specification. Implementation and evidence status are tracked elsewhere; nothing here is
acceptance evidence. The 0.1 documents, schemas and fixtures are unchanged and historical: generation
0.2 has no runtime path that accepts 0.1 artifacts. Design source: `security/DESIGN.md`.

MUST, MUST NOT, SHOULD and MAY are requirements words. `||` is byte concatenation, `\n` is the single
byte 0x0A, and text in `code` used as bytes is ASCII without a terminator.

| Document | Subject | Schema |
|---|---|---|
| `signatures-0.2.md` | suites, key ids, purposes, composite signatures, policy | — |
| `canonical-encoding-0.2.md` | strict JSON, base64, timestamps, KW-CJ, digests | — |
| `kw-001-capability-0.2.md` | capability envelope | `specs/kw001-capability/0.2.0/schema.json` |
| `kw-002-receipt-0.2.md` | execution receipt | `specs/kw002-receipt/0.2.0/schema.json` |
| `kw-004-identity-0.2.md` | identity records, state machine, recovery file | `specs/kw004-identity-record/0.2.0/schema.json`, `specs/kw-recovery-key/1/schema.json` |
| `kw-005-ledger-checkpoint-0.2.md` | ledger checkpoint, event hashing | `specs/kw005-ledger-checkpoint/0.2.0/schema.json` |
| `interop-key-binding-0.2.md` | binding of a weave-record key, sidecar | `specs/kw-interop-key-binding/0.2.0/schema.json` |
| `receipt-bundle-0.2.md` | bundle, identity-records file, import order | `specs/kw-receipt-bundle/2/schema.json`, `specs/kw-identity-records/1/schema.json` |
| `validation-0.2.md` | pipeline P1..P9, input-to-code table, fixture manifest | all |
| `error-codes-0.2.md` | codes added or changed in use | — |

`kw-003-transport.md` (framing) stays in force unchanged; its payloads are now the 0.2 objects.
Rationale: ADR 0009 (signatures), ADR 0010 (identity), ADR 0011 (weave boundary), ADR 0015 (`weave-record/2`).

A change of canonical bytes, signature coverage, member set, suite set or purpose set needs a new
version. Versions are matched exactly; there is no patch-level compatibility and no negotiation.
