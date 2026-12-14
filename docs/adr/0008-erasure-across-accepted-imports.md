<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0008 — Erasure across accepted imports: grant derivation fails closed

**Status:** implemented candidate (KW-Q34); non-normative with respect to the Hyphaweave
specification. Builds on ADR 0007, whose text is not edited: this ADR replaces its row
"F9 erasure | not in this slice" for the grant view, derivation and carrying, adds derivation
check 13 and code `KWW-3018`, and narrows what check 12 counts. Everything else in ADR 0007
stands.

## Context

Hyphaweave H1 v1.0.2 resolves a reference to `erased` when one verification context holds both
a `weave.erased` placeholder of a record and the record itself, "placeholder first" (open
question Q34, section 10.1). Each import is one H1 context, and the import decision is
unchanged by that rule: a container is accepted exactly when H1 judges it `valid`.

Derivation (`kw weave grant derive`, ADR 0007) reads across several accepted imports, which is
not one H1 context. A probe through the `kw` binary (KW-Q34, two accepted containers, A with a
record live and B with its placeholder and `weave.erasure` attestation, both H1 `valid`) found:

- grant erased in B: refused, but only because check 12 read the placeholder, which shares the
  grant's (origin, id), as a second byte string of the grant (`KWW-3013`); the reason never
  named the erasure;
- evidence erased in B: derived (live evidence found in A); when B also held the grant, the
  outcome followed which import check 1 read (the later chain link): refused with `KWW-3004` in
  one order, derived in the other;
- revocation erased in B: still refused by check 4 (live revocation found elsewhere).

None of this broke a rule ADR 0007 wrote down; ADR 0007 had left erasure out. Three fixes were
weighed: (A) apply placeholder first across imports, which also makes an erased revocation stop
refusing; (B) refuse at import a container that erases a record held by another import, which
depends on arrival order and can lose an erasure attestation for good; (C) refuse derivation
whenever an erasure is attested in any accepted import. C was decided (decision 2026-12-14 #21).

## Decision

### The erasure set

- An erasure is **attested** when an accepted import holds a record of kind `weave.erased`
  whose `digest` member is the WR digest of the record concerned. Pending and rejected imports
  do not count (as for revocations in check 4); a placeholder counts once its import is
  promoted.
- A placeholder is in an accepted import only because H1 judged that container `valid`; it is
  not re-verified at derivation, and a later keyset change does not lift it.
- The set is read from the stored originals on every call (the `digest` member of each
  placeholder file); the schema is not changed. A placeholder file that cannot be read, does
  not parse as a `weave.erased` record with a `sha256:<64 hex>` `digest` member, or whose bytes
  no longer have the digest its index row records, leaves erasures undecided: every grant is
  then refused and carrying is refused, naming that placeholder.
- Cost, measured on the debug build: see "Measurement" below. Reading the set is one indexed
  query plus one record file read per placeholder in accepted imports.

### Check 13: no attested erasure of the grant, its evidence or a revocation of it

Added to the twelve checks of ADR 0007, evaluated right after the grant is loaded (checks 1 and
12) and before check 2:

| # | Check | Code |
|---|---|---|
| 13 | no accepted import attests the erasure of the grant itself, of the record its evidence reference names (by the reference's `digest`), or of any revocation of this (origin, id, digest) that an accepted import holds (whatever that revocation's verdict now) | KWW-3018 |

Because it is evaluated before check 3 and does not depend on which import check 1 read, every
arrival and chain order of the same accepted imports gives the same answer.

**Revocations.** An erased revocation keeps refusing: an erasure is never read as lifting a
revocation, so a grant is never made derivable again by erasing what revoked it (option A's
consequence, not taken). A revocation is connected to a grant through the index of a live copy
of the revocation; a placeholder of a revocation never received live cannot be connected to
any grant and refuses nothing.

### Check 12 narrowed

A placeholder shares the (origin, id) of the record it stands for but is not a copy of it. In
check 12, a placeholder whose `digest` member is the digest of an accepted live copy of that
(origin, id) is not counted (check 13 decides it); a placeholder for a digest no accepted live
copy has stands for another record under the same id and still counts as one more byte string
(`KWW-3013`); an unreadable placeholder counts as an unreadable copy. Check 12 is therefore no
longer what refuses an erased grant.

### Grant view and carrying

- `kw weave grants` prints one line per attested erasure,
  `erasure attested: <grant|evidence|revocation> <digest> erased in accepted import <id>`
  (JSON field `erasure_attested`), next to "same id, different bytes", and the grant is
  `derivable: no [KWW-3018] ...`. When the grant cannot be loaded at all, only an erasure of the
  grant itself is listed.
- `kw weave export --carry-received` refuses the whole export (`KWW-1006`) when an erasure is
  attested for a derived grant, its evidence, a revocation of it, or the human key declaration
  that would be carried with it. The export without carrying is unaffected.

### Import

Unchanged. The accepted set stays equal to the H1-valid set; the vector run (G5a) is not
affected.

### What stays outside (F9 remainder)

- Stored originals keep every record as received, including the bytes of a record another
  accepted import erases (for example personal Axioweave evidence); nothing is deleted or
  rewritten.
- A KW-001 derived before the erasure arrived stays issued and admitted; withdrawing issued
  capabilities belongs to the revocation slice. Its grant view row shows both the derivation
  and the erasure, and the grant is no longer carried.
- Exports never write an erasure, a placeholder or a reference to one (ADR 0006); not
  affected.

### Error code

`KWW-3018` (`DERIVE_ERASURE_ATTESTED`), registered in `codes::ALL`
(`crates/kw-bridge-weave/src/error.rs`) after `KWW-3017`; the `KWW-3xxx` row of ADR 0007's
table is not edited, this section registers the code. Printed on stderr as
`kw error: [KWW-3018] ...`. Carrying uses the existing `KWW-1006`.

## Measurement

Wall-clock time of the `kw` debug binary through `kw weave grants` (three runs) and one
`kw weave derive`, with one grant and N placeholders (each with its erasure declaration) in a
second accepted import. Measured 2026-12-14 on an 8-core laptop under a load average of
about 8 to 10 from other work, so the numbers are an upper bound rather than a benchmark:

| placeholders | `weave grants` (ms) | `weave derive` (ms) |
|---|---|---|
| 0 | 188, 198, 194 | 49 |
| 100 | 273, 308, 263 | 56 |
| 400 | 1182, 979, 655 | 216 |

The erasure set reads every placeholder file on every call (no index, no schema change). The
cost grows with the number of placeholders in accepted imports, not with the number of grants.
If it ever matters, caching the set per import is a follow-up; it does not change the rule.

## Consequences

- An erasure attested anywhere wins over a live copy elsewhere for the grant, its evidence and
  its revocations, as placeholder first does inside one H1 context; the refusal names the
  erasure.
- One placeholder in any accepted import refuses every grant that depends on the erased record,
  including a grant received in an unrelated chain; that is the fail-closed direction chosen.
- Tests: `apps/kw-cli/tests/weave_erasure_probe.rs` drives all of the above through the `kw`
  binary (both arrival orders, both chain orders, the carry export, an unrelated erasure as
  control, a placeholder of another record under the same id for check 12).
