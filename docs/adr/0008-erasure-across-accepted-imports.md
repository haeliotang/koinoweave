<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0008 — Erasure across accepted imports: grant derivation fails closed

**Status:** implemented candidate (KW-Q34; check 13 extended to the granter's declarations by
KW-DECL-ERASED and KW-DECL-ERASED-FIX1); non-normative with respect to the Hyphaweave
specification. Builds on ADR 0007, whose text is not edited: this ADR replaces its row "F9
erasure | not in this slice" for the grant view, derivation and carrying, adds derivation check
13 and code `KWW-3018`, and narrows what check 12 counts. Everything else in ADR 0007 stands.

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
  whose `digest` member is the WR digest of the record concerned. Only the digest member is
  compared (stricter than H1's origin/id/digest match; the direction is fail-closed): a
  placeholder under another origin or id whose digest member equals a grant's digest still
  refuses that grant. Pending and rejected imports do not count (as for revocations in check
  4); a placeholder counts once its import is promoted.
- A placeholder is in an accepted import only because H1 judged that container `valid`; it is
  not re-verified at derivation, and a later keyset change does not lift it.
- The set is read from the stored originals once per command (the `digest` member of each
  placeholder file); the schema is not changed.
- A placeholder is **unreadable** when its file cannot be read, does not parse as a
  `weave.erased` record, has no `digest` member that is a digest string (H1 section 2.7:
  algorithm name `^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$` of at most 32 bytes, `:`, 1 to 128 lower-case
  hex digits), or its bytes no longer have the digest its index row records. An unreadable
  placeholder leaves erasures undecided: every grant is then refused and carrying is refused,
  naming that placeholder.
- A placeholder whose `digest` member is a well-formed digest string other than
  `sha256:<64 hex>` (another algorithm, or another number of digits) is neither in the erasure
  set nor unreadable, and the grant view does not list it: every record digest on this device
  is SHA-256, so it cannot name a grant, evidence, revocation or declaration here. H1 judges a
  container holding one `valid`, so counting it as unreadable would let one valid container
  refuse every grant for good (accepted imports are never removed). Check 12 still counts it
  under its own (origin, id) (see below).
- Cost, measured on the debug build: see "Measurement" below. Reading the set is one indexed
  query plus one record file read per placeholder in accepted imports.

### Check 13: no attested erasure of the grant, its evidence, a revocation of it or the granter's declaration

Added to the twelve checks of ADR 0007, evaluated right after the grant is loaded (checks 1 and
12) and before check 2:

| # | Check | Code |
|---|---|---|
| 13 | no accepted import attests the erasure of the grant itself, of the record its evidence reference names (by the reference's `digest`), of any revocation of this (origin, id, digest) that an accepted import holds (whatever that revocation's verdict now), or of a human key declaration of the granter in an accepted original holding the grant (see below) | KWW-3018 |

Because it is evaluated before check 2 (and so before the validity windows) and does not depend
on which import check 1 read, every arrival and chain order of the same accepted imports gives
the same answer. The records it names (grant, evidence, revocations, declarations) are listed in
a fixed order, by role in that order and then by digest, in the grant view, its JSON and the
refusal, so their text does not follow the arrival order either.

**The granter's declaration.** A granter declaration is a record of kind `weave.key.declared`
whose `body.key` is the grant's `actor.key` and whose `body.key_type` is `human`. Check 13 takes
**every** such record in **every** accepted original holding the grant
(`derive::granter_declarations`, called by `derive::check_13_targets`), each digest once:

- Within one original, H1 verifies the grant with one of them, which is not necessarily the
  first in record order (H1 takes the earliest by `(recorded_at, digest)`); taking them all puts
  the one H1 used among the targets whichever it is (KW-DECL-ERASED-FIX1, review jia M1).
- Across originals, taking every holder keeps the answer independent of arrival and chain
  order, like the rest of check 13: when the same key is declared twice (for example with
  another `recorded_at`) in two originals that both hold the grant, an erasure of either refuses.
  This is wider than "the declaration carrying passes on" (ratified on 2026-12-15 as
  KW-DECL-ERASED deviation 1): taking only the original check 1 reads would let the answer
  follow which import arrived later. The direction is narrowing.

Carrying passes on one declaration, the first such record in record order in the original check
1 reads (the latest accepted import holding the grant; `derive::granter_declaration`); it is
among the targets. Carrying refuses for the same set of targets (`check_13_targets`). An
original holding no such declaration adds nothing; check 2 and carrying decide such a grant.
Another granter's declaration, or a placeholder under the declaration's (origin, id) whose
`digest` member is of another form than `sha256:<64 hex>`, refuses nothing. A declaration of
the same key with another `key_type` (or a key written differently) adds nothing either: H1
already refuses a container holding one next to the grant (`KWW-2001` / `KWW-2002` at import),
so no accepted original holds such a pair. A declaration that exists only in the local keyset
(not in any original holding the grant) is outside check 13; covering it is a candidate, not
decided.

**A declaration file that cannot be read.** The original check 1 reads is checked against its
content id; the other holders' record files are only checked against their digests when check
13 reads them. A declaration file of another holder that is deleted, or whose bytes no longer
have its digest, therefore does reach check 13 (KW-DECL-ERASED's report called this path
practically unreachable; it is not). Check 13 reads every `weave.key.declared` record of a
holding original before it compares keys, so this holds for any declaration file of that
original, whichever key it declares. Each place refuses rather than guesses:

- derivation refuses with `KWW-3002` (as when the grant file cannot be read), naming the file;
- carrying refuses with `KWW-1005` (its existing code for stored bytes that do not match);
- the grant view says `derivable: no [KWW-3002] ...` and lists only the erasures of the grant,
  its evidence and its revocations: while the file cannot be read it lists no declaration line,
  not even for an attested erasure of a readable holder's declaration.

Restoring the file restores the previous answers.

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
(`KWW-3013`), and so does a placeholder whose digest member is of another form than
`sha256:<64 hex>` (it cannot be compared with the live copy); an unreadable placeholder counts
as an unreadable copy. Check 12 is therefore no longer what refuses an erased grant.

### Grant view and carrying

- `kw weave grants` prints one line per attested erasure,
  `erasure attested: <grant|evidence|revocation|declaration> <digest> erased in accepted import <id>`
  (JSON field `erasure_attested`), next to "same id, different bytes", and the grant is
  `derivable: no [KWW-3018] ...`. When the grant cannot be loaded at all, only an erasure of the
  grant itself is listed; when a holder's declaration file cannot be read, no declaration is
  listed (see "A declaration file that cannot be read").
- `kw weave export --carry-received` refuses the whole export (`KWW-1006`) when an erasure is
  attested for a derived grant, its evidence, a revocation of it, or the granter's declaration
  of any accepted original holding it (the targets of check 13, the carried declaration among
  them). The export without carrying is unaffected.
- Derivation and carrying cover the same records: the grant, its evidence, its revocations and
  the granter's human key declarations in the originals holding it. The first version of this
  ADR (KW-Q34) left the declaration to carrying only; KW-DECL-ERASED (decision 2026-12-15) made
  check 13 cover it too, for the same reason carrying refuses it: an erasure only narrows what
  may be used, never widens it, so derivation and carrying both take the conservative
  direction, and a grant whose granter's declaration has been erased is neither derived again
  nor carried.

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
- Exports never write an erasure, a placeholder or a reference to one (ADR 0006 leaves erasure
  out of scope; the exporter writes none); not affected.

### Error code

`KWW-3018` (`DERIVE_ERASURE_ATTESTED`), registered in `codes::ALL`
(`crates/kw-bridge-weave/src/error.rs`) after `KWW-3017`; the `KWW-3xxx` row of ADR 0007's
table is not edited, this section registers the code. Printed on stderr as
`kw error: [KWW-3018] ...`. Carrying uses the existing `KWW-1006`.

## Measurement

Wall-clock time of the `kw` debug binary through `kw weave grants` (five runs, median given)
and one `kw weave grant derive`, with G grants listed (the two sample grants plus G - 2 crafted
ones in one accepted import) and N placeholders of unrelated records (each with its erasure
attestation) in a second accepted import. Measured 2026-12-15 on an 8-core laptop, the 4-grant
rows under a one-minute load average of about 4 to 10 from other work and the 20-grant rows
under about 6 to 7, so the numbers are an upper bound rather than a benchmark:

| G | N | `weave grants` (ms, median of 5) | `weave grant derive` (ms) |
|---|---|---|---|
| 4 | 0 | 233 | 35 |
| 4 | 400 | 297 | 95 |
| 20 | 0 | 2197 / 2593 (two runs) | 75 / 70 |
| 20 | 400 | 2317 / 2338 (two runs) | 149 / 139 |

The view reads the erasure set once and decides check 13 of every grant against it; one
derivation (and one carrying export) reads its own. Reading the set is therefore O(placeholders)
for the view and for one derivation: 400 placeholders add about 0.1 s to the view at either
grant count. Before this was settled the view re-read the set once per grant, O(placeholders x
grants): measured the same way, 400 placeholders added about 0.33 s at 4 grants (249 to 582 ms)
and about 1.4 s at 20 grants (about 2.2 s to 3.6 s). The rest of the 20-grant view time is the
other checks of each grant (re-running the embedded verifier), not erasure. If it ever matters,
caching the set per import is a follow-up; it does not change the rule.

The table predates KW-DECL-ERASED and was not measured again. Since then check 13 also reads,
for each grant, the `weave.key.declared` record files of every accepted original holding it:
(holders x declarations in each holder) file reads per grant, linear in both. The view computes
these targets twice per grant: once for its erasure lines and once inside the derivability
check, which also loads the grant again. The derivability check is the shared derivation entry
point, so this was left as is rather than threaded through.

## Consequences

- An erasure attested anywhere wins over a live copy elsewhere for the grant, its evidence,
  its revocations and the granter's declaration, comparing the digest member only (where H1's
  placeholder first, inside one context, also matches origin and id); the refusal names the
  erasure.
- One placeholder in any accepted import refuses every grant that depends on the erased record,
  including a grant received in an unrelated chain; that is the fail-closed direction chosen.
- Tests: `apps/kw-cli/tests/weave_erasure_probe.rs` drives all of the above through the `kw`
  binary (both arrival orders, both chain orders, the carry export, an unrelated erasure as
  control, a placeholder of another record under the same id for check 12, placeholders with a
  digest member of another algorithm or length that refuse nothing, a changed or deleted
  placeholder file that refuses every grant, an erased organization-signed grant refused by
  check 13 before check 2, and the granter's declaration erased in either arrival order and in
  either of two originals holding the grant with two declarations of one key, one original with
  two declarations of one key (the one H1 uses not first in record order), carrying after the
  erasure of a declaration it does not pass on, both holders' declarations erased (the same text
  in both orders), one declaration held by two originals (listed once), a holder's declaration
  file deleted or changed (`KWW-3002` / `KWW-1005`, the view falls back), with controls for
  a placeholder of another digest form under the declaration's id and for another granter's
  declaration).
