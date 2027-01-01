<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# kw-weave-intake

`src/v2/` reads `weave-record/2` and keeps the operator's own weave identities
(`docs/adr/0015-weave-record-2.md`). Its verifier is `hyphaweave-verify` 2.0.0, `HYPHAWEAVE_2_REV`, commit
`b8f313a13791b89541ceac30b378e8863ac54d73`. `tests/vectors_2.rs` runs all public cases of that commit.

Everything below is about the retired `weave-record/1`. This crate has code that writes it only with the
feature `retired-weave-1-writer`, for tests.

Imports `weave-record/1` containers byte for byte, verified by the embedded Hyphaweave H1
verifier, and derives KW-001 capabilities from human-signed `weave.grant` records
(`docs/adr/0007-weave-record-import-and-grant-derivation.md`).

## Generation 0.2

`docs/adr/0011-weave-boundary-for-generation-0.2.md` replaces parts of ADR 0007: the issuer is an
identity of its own in a directory (`src/issuer.rs`: init, adopt, rotate, recover), a derivation
can be repeated after a crash and signs at most once, a revoked granter key refuses (check 14,
`KWW-3019`), and a revocation that cannot be verified any more keeps refusing (check 4,
`KWW-3005`).

`docs/adr/0013-signers-of-accepted-containers.md` narrows the import: besides H1 `valid`, every
signer of a record or of the manifest must be declared or linked by rotations to a declared key,
in the class of that key (`src/rooted.rs`, `KWW-2017`). Statements below that the accepted set
equals the H1-valid set are about the vectors, where it still holds.

`docs/adr/0014-retired-weave-format-off-by-default.md`: the format is retired. Import, promotion
and derivation refuse (`KWW-2018`) unless the operator gives `--accept-retired-weave-1` for that
call (`src/retired.rs`).

## Erasure across imports

The former known gap (erasure across accepted imports, ADR 0007 F9) is closed by
`docs/adr/0008-erasure-across-accepted-imports.md`: derivation fails closed. An erasure of a
grant, of its evidence, of a revocation of it or of any human key declaration of its granter
in an accepted original holding the grant (the one carried with it and the one H1 verified the
grant with among them), attested by a `weave.erased` placeholder in any accepted import,
refuses derivation (check 13, `KWW-3018`), is listed by `kw weave grants`, and refuses
`kw weave export --carry-received` (`KWW-1006`); an erased revocation keeps refusing. A
declaration file of a holder that cannot be read (deleted, or bytes changed; any key's) refuses
derivation with `KWW-3002` and carrying with `KWW-1005`, and the grant view then says
`derivable: no [KWW-3002] ...` and lists no declaration line (ADR 0008, "A declaration file that
cannot be read"). Stored originals keep the erased bytes and a KW-001 derived before the
erasure arrived stays issued (ADR 0008, "What stays outside").
`apps/kw-cli/tests/weave_erasure_probe.rs` tests it through the `kw` binary.

## Hyphaweave pin history

The verifier is the library `hyphaweave-verify`, pinned to one full commit in `Cargo.toml`,
`HYPHAWEAVE_REV` in `src/lib.rs` and `Cargo.lock` together. ADR 0007 is not edited when the
pin moves (its text records the pin of the J2b slice, `61244db`); this section is the record.

| Pin | Hyphaweave | Notes |
| --- | --- | --- |
| `61244dbd08da0ea9f85b86f48f39fb4c0acfcf8d` | S6 / B6 draft state (crate version 0.1.0) | J2b |
| `0a417e33487594ccd460faa7f6a2e56c89576a48` | v1.0.0, `weave-record/1` version 1.0 | KW-V1 |
| `7748caf40757b5ceec3d821cf0986b67e58e2e46` | v1.0.1, verifier release 1.0.1 of version 1.0 | KW-V101 |
| `7353a1fa3a38a01b28ea92abecd0821ce3043679` | v1.0.2, verifier release 1.0.2 of version 1.0 | KW-V102 |

### 7748caf to 7353a1f

The range has 15 commits. Compared heading by heading, `CHANGELOG.md` at `7353a1f` adds
exactly one section, **v1.0.2** (2026-12-13), and leaves every older section (v1.0.1, v1.0.0,
B6, S6 and below) byte for byte as it was. The specification text, the error-code registry,
`report_version` (`"1"`) and the frozen set do not change; both verifiers change the order in
which they resolve a reference (Hyphaweave open question Q34). Every change concerns only an
input whose verification context holds one record both as a `weave.erased` placeholder (in the
container) and live (in the keyset, or also in the container, which is `E_ERASE_CONTRADICTION`).
What v1.0.2 changes for Koinoweave, item by item:

- **Placeholder first (section 10.1, Q34).** Such a reference now resolves to `erased`; 1.0.1
  tried the live record first and, on six of the twelve vectors whose result changes, the
  embedded library panicked ("a pass lost a positive fact"). Import (J2b): the weave keyset of
  `kw` holds only human and organization `weave.key.declared` records (`kw weave keyset add`
  refuses anything else, `KWW-2008`), so through `kw weave import` the "live in the keyset"
  case arises only for a container that erases one of those declarations; a container that
  holds a record next to its own placeholder is `invalid` (`E_ERASE_CONTRADICTION`, `KWW-2001`).
  The G5a vector run (`tests/vectors.rs`) feeds each vector its own keyset, which can carry
  other kinds: on the six cases where the old pin's library panicked, five are now `valid` and
  accepted (`erasure/erased-and-live-in-keyset-claim-other-kind`, `-claim-weave-erased`,
  `-propagation-unchecked`, `-consent-claim-other-kind`, `-consent-withdrawn`) and one is
  `invalid` (`erasure/contradiction-ref-claim-other-kind`, `KWW-2001`). Export (J1a): the
  exporter writes no erasure, placeholder or reference to one; not affected.
- **Positive reads through such a reference.** A check that needs a valid target no longer
  finds one. On the vectors: an `actor.grant` naming such a grant, `valid` (accepted) under the
  old pin, is now `unverifiable` `E_GRANT_UNRESOLVED`, rejected with `KWW-2002`
  (`erasure/erased-and-live-in-keyset-actor-grant`); a consent withdrawal naming such a consent,
  `valid` (accepted) under the old pin, is now `invalid` `E_CONSENT_REVOKE_REF`, `KWW-2001`
  (`-consent-revocation`). An erasure `basis` and a grant revocation's `revokes` follow the
  same rule (not pinned by a vector). When the erased record is a `weave.key.revoked` held by
  the keyset, a contradicting `kind` claim goes from `invalid` `E_REF_KIND_MISMATCH`
  (`KWW-2001`) to `valid` (accepted; `-rung-claim-weave-erased`) and an `actor.grant` naming the
  revocation from `invalid` `E_GRANT_GRANTER` (`KWW-2001`) to `unverifiable`
  `E_GRANT_UNRESOLVED` (`KWW-2002`; `-rung-actor-grant`); the `kw` keyset cannot hold a
  `weave.key.revoked`, so this pair is reached only by the vector run. The derivation (`kw weave
  derive`) reads what the embedded library reports for one stored original under the current
  keyset (checks 1, 3 and 4 require a `valid` record), so it follows the new order without a
  change of its own; it derives only root grants, which carry no `actor.grant`, and the `kw`
  keyset cannot hold a grant, so a revocation's `revokes` cannot meet a live keyset copy here.
- **Negative reads through such a reference.** The `kind` claim is not checked, a
  `derived_from` reference adds `N_LABEL_PROPAGATION_UNCHECKED` and a `labels.consent`
  reference `N_CONSENT_UNRESOLVED`. Neither notice changes a verdict, and the import decision
  reads no notice other than `N_KEY_UNDECLARED`; such cases are accepted when `valid`. Two
  cases that were `valid` and accepted under the old pin stay so, with the reference now
  reported as `erased` (`-claim-original-kind`, `-no-claim`).
- **The absent `kind` claim of a placeholder's `attestation`.** No change of behaviour; the new
  vector `erasure/attestation-kind-claim-absent` is `valid` and accepted under both pins.
- **Vectors and the import decision.** 15 main vectors are added (959 to 974), all of them
  container vectors under `erasure/` (745 to 760: 10 `valid`, 3 `unverifiable`, 2 `invalid`);
  no existing vector changes (every file of the 959 old cases is byte-identical). The import
  decision on all 760 accepts exactly the 153 H1-valid ones (143 + the 10 new) and leaves the
  same six cases pending; the three new `unverifiable` cases carry `E_GRANT_UNRESOLVED` and
  are rejected (`KWW-2002`), not pending. The Rust and Python verifiers at `7353a1f` give
  identical reports on all 760; the old pin's command line gives identical reports to the new
  one on the 745 old cases and on 3 of the new ones, and differs on 12 (6 panics, 4 verdicts,
  2 with the same verdict and a reference now `erased`). The accepted set stays equal to the
  H1-valid set ("read back within H1 valid").
- **Export (J1a) and the samples.** J1 and J2 samples give byte-identical reports (apart from
  `verifier`) and exit codes under the Rust command line and the Python verifier at `7748caf`
  and `7353a1f`, 28 sample / keyset / `--previous` combinations; the verifier lines of
  `fixtures/weave-record/j1/expected.md` and `j2/expected.md` now name `7353a1f`.
- **Stored imports and `kw weave verify`.** `verifier.version` in the report goes from `1.0.1`
  to `1.0.2`, so, exactly as at the previous pin changes (below), every import stored by a
  binary built at `7748caf` answers `KWW-2014` (stored bytes match, report differs) under
  `kw weave verify` with a binary built at `7353a1f`; importing the same bytes again is a
  duplicate and keeps the old report; `kw weave derive` is not affected. Nothing is added for
  it by this pin change.
- **dalek and toolchain.** `Cargo.lock` changes only the `hyphaweave-verify` entry;
  `curve25519-dalek` stays a single 5.1.0 and `ed25519-dalek` 3.0. `hyphaweave-verify` still
  declares `rust-version` 1.88, below the workspace's 1.89.

### 0a417e3 to 7748caf

The range has 16 commits. Compared heading by heading, `CHANGELOG.md` at `7748caf` adds
exactly one section, **v1.0.1** (2026-12-09), and leaves every older section (v1.0.0, B6,
S6 and below) byte for byte as it was. The specification text, the error-code registry and
`report_version` (`"1"`) do not change; both verifiers fix how they read `kind` claims and
kind names. What v1.0.1 changes for Koinoweave, item by item:

- **A `kind` claim on a reference resolved to `erased` is not checked (section 6.3).** Less
  strict. Import (J2b): a container whose record names an erased record's original kind in
  `refs[]` was `invalid` (`E_REF_KIND_MISMATCH`, so `KWW-2001`) or made the embedded 1.0.0
  library panic ("a pass lost a positive fact"); it is now `valid` unless another check
  fails, and is accepted. On the container vectors the old pin's command line answered
  `invalid` for `erasure/ref-kind-claim-to-erased-original-kind` and exited 101 on
  `-other-kind`; both are `valid` and accepted now. Export (J1a): the exporter writes no
  erasure, placeholder or reference to one; not affected.
- **A `labels.consent` reference resolved to `erased` (section 8.6).** Less strict, same
  reading: `N_CONSENT_UNRESOLVED` instead of `E_REF_KIND_MISMATCH` (or a panic); the
  record's verdict does not change for it. Import: such containers can now be accepted.
  Export: the exporter writes only `labels.sensitivity`, never `labels.consent`.
- **The `attestation` claim of a placeholder (decided by principle).** More strict: a
  placeholder whose `attestation` claims a kind other than `weave.erasure` is now the
  container error `E_REF_KIND_MISMATCH`, so the container is `invalid` (`KWW-2001`) where
  1.0.0 found it `valid` (accepted). Export: the exporter writes no placeholder (its
  `signatures/manifest.sig.json` attestation is the manifest attestation, not a
  placeholder's reference); not affected.
- **Kind claims on `actor.grant`, an erasure `basis`, a grant `evidence` and a consent
  `data_subject` (section 6.3).** More strict: a claim that contradicts a valid target is
  `E_REF_KIND_MISMATCH` (`invalid`, `KWW-2001`), one on a target only possibly valid is
  `E_DEPENDENCY_UNDECIDED` (`unverifiable`, `KWW-2002`). The one that touches the J2b grant
  path is `evidence`: the derivation check 3 (`derive.rs` `check_evidence`) already requires
  the claim to be `axioweave.ticket-handoff` and to match a valid record of that kind in the
  same stored original, so a grant whose evidence claim contradicts its target was refused
  at derivation (`DERIVE_EVIDENCE`) and is now refused one step earlier, at import
  (`KWW-2001`; vector `grant/evidence-kind-claim-mismatch`, `valid` under the old pin). Two
  tests asserted the old place of that refusal and now assert the import refusal with
  `E_REF_KIND_MISMATCH`: the `evidence-kind` cases of `derive_refusals` (`tests/intake.rs`)
  and of `derive_refusals_print_their_kww_code` (`apps/kw-cli/tests/weave_intake.rs`); the
  latter reaches `KWW-3004` through the binary with an evidence record of another kind
  claimed as that kind, as `tests/intake.rs` already did. The four `-undecided` vectors stay `unverifiable` and are rejected (`KWW-2002`), not pending.
  Export: Koinoweave records carry no `actor.grant`, and the exporter writes no erasure,
  grant or consent record; not affected.
- **Kind names without a dot (section 7.1), Rust only.** More strict in the embedded
  library: a kind name with `-` and no dot (envelope `kind`, a reference's claim, a grant's
  `kinds` entry, a manifest entry's `kind`) is malformed (`E_ENV_KIND_SYNTAX` for an envelope
  kind), as the Python verifier already judged. Import: such containers are now `invalid`
  (`KWW-2001`); vectors `stage/kind-without-dot` (a record target, not run by the import
  test) and `erasure/attestation-kind-without-dot` (`valid` under the old pin, now
  `invalid`). Export: every kind Koinoweave writes or requires has a dot
  (`koinoweave.ledger-event`, `weave.key.declared`, `weave.grant`,
  `axioweave.ticket-handoff`).
- **Vectors and the import decision.** 20 main vectors are added (939 to 959), 19 of them
  container vectors (726 to 745: 8 `invalid`, 7 `valid`, 4 `unverifiable`); no existing
  vector changes (every file of the 939 old cases is byte-identical). The import decision on
  all 745 accepts exactly the 143 H1-valid ones (136 + the 7 new) and leaves the same six
  cases pending (`tests/vectors.rs`). The Rust and Python verifiers at `7748caf` give
  identical reports on all 745; the old pin's command line gives identical reports to the
  new one on the 726 old cases and differs only on 15 new ones (11 verdicts, 3 of them a
  panic). The accepted set therefore grows by the less strict items and shrinks by the
  more strict ones, and stays equal to the H1-valid set ("read back within H1 valid").
- **Export (J1a) and the samples.** J1 and J2 samples give byte-identical reports (apart
  from `verifier`) and exit codes under the Rust command line and the Python verifier at
  `0a417e3` and `7748caf`, 28 sample / keyset / `--previous` combinations; the verifier lines
  of `fixtures/weave-record/j1/expected.md` and `j2/expected.md` now name `7748caf`.
- **Stored imports and `kw weave verify`.** `verifier.version` in the report goes from
  `1.0.0` to `1.0.1`, so, exactly as at the previous pin change (below), every import stored
  by a binary built at `0a417e3` answers `KWW-2014` (stored bytes match, report differs)
  under `kw weave verify` with a binary built at `7748caf`; importing the same bytes again is
  a duplicate and keeps the old report; `kw weave derive` is not affected. Nothing is added
  for it by this pin change.
- **dalek and toolchain.** `Cargo.lock` changes only the `hyphaweave-verify` entry;
  `curve25519-dalek` stays a single 5.1.0 and `ed25519-dalek` 3.0. `hyphaweave-verify` still
  declares `rust-version` 1.88, below the workspace's 1.89.

### 61244db to 0a417e3

The range has 16 commits. Compared heading by heading, `CHANGELOG.md` at `61244db` already
holds B6 (curve25519-dalek 5.1.0, 2026-12-02), S6 (the three-valued ladder and the H1
families, 2026-11-28) and every S5 and earlier section; at `0a417e3` exactly one section is
new: **v1.0.0** (2026-12-06). So S6 and B6 are part of the old pin and do not change here.
What v1.0.0 changes for Koinoweave:

- **Import (J2b).** No registered code is added and `report_version` stays `"1"`. No
  expectation of the 897 old main vectors or of the 202 frozen vectors changes; 42 main
  vectors are added (939). Of the container vectors 41 are new (685 to 726): 11 are `valid`
  (8 grant, 3 integrity-level), 28 `invalid`, 2 `unverifiable`. No old container vector
  changes its verdict. The import decision on all 726 container vectors accepts exactly the
  136 H1-valid ones (125 + the 11 new) and leaves the same six cases pending
  (`tests/vectors.rs`); the Python and Rust verifiers agree on all 726 verdicts.
- **P4 (section 5.5.4, 6.4).** A rotation successor that may revoke a grant is any key
  reachable through 1 to 8 valid explicit rotations. The embedded Rust library already judged
  this way at `61244db` (the old pin's command line agrees with the expectation on all 18
  new grant vectors, and the range does not touch grant code in the library); the new
  vectors only pin it. Six of the new `valid` grant vectors, `grant/revocation-successor-*`,
  are P4; the two `grant/sub-grant-scope-*` ones are P9 (section 5.5.2 step 5). P5, P9 and
  P12 (chain-code precedence, exact `scope` comparison, actor classes of delegated granters)
  are normative as the verifiers already behaved; they affect the derivation checks only
  through the H1 verdict.
- **P6, renewal chain (section 11.3, 12.2, 12.4, 14.6).** This one can change a verdict in
  the embedded Rust library (`timestamp.rs`, `container.rs`). It now verifies and lists
  `container.timestamps[]` in chain order (it used the array order), and adds three checks:
  receipt numbers must strictly increase along the chain (else `E_TS_RENEWAL`); digests are
  unique within the whole array and `renews` must be a well-formed path (else
  `E_MANIFEST_SCHEMA`); the array order no longer has to equal the chain order. The old
  pin's command line, run on the 939 v1.0.0 vectors, differs from the expectation on 7
  (all `integrity-levels/l2-renewal-*`): 4 change verdict (`number-decreases` and
  `three-receipts-in-path-order` were `valid`, now `invalid`; `numbers-cross-digit-count` and
  `three-receipts-chain-order` were `invalid`, now `valid`) and 3 keep the verdict with a
  different code. Koinoweave imports without TSA trust anchors, so for a container with a
  renewal chain the verdict can move between `invalid` and `unverifiable` (with
  `E_TS_UNTRUSTED`): for the four cases above the old pin gave `unverifiable E_TS_UNTRUSTED`
  and the new one `invalid E_TS_RENEWAL` (`number-decreases`, `in-path-order`), or the old
  gave `invalid E_TS_RENEWAL` and the new one `unverifiable E_TS_UNTRUSTED`
  (`cross-digit-count`, `chain-order`). The import rejection code therefore moves between
  `KWW-2001` (invalid) and `KWW-2002` (unverifiable, not awaiting trust). The accepted set
  does not change: without a trust anchor such a container reaches `valid` under neither pin,
  and what is read back stays within the H1-valid set. Koinoweave exports L0 containers
  without timestamps, so the shipped samples are not affected.
- **V1/H (section 0.2).** The records of a container's verification context are the
  `records/<64 hex>.json` files within `MAX_RECORD_BYTES` that parse as canonical JSON
  objects, listed or not. Both verifiers already behaved so; seven container vectors pin it.
- **P7 (vectors target exit 2), the Python integer guard, the runner checks and the
  tooling changes** concern the command-line `vectors` target, not the library used here.
- **Export (J1a).** Nothing in the exporter changes. J1 and J2 samples give byte-identical
  reports (apart from `verifier`) under the Rust command line and the Python verifier at
  both pins, 28 sample / keyset / `--previous` combinations (see
  `fixtures/weave-record/j1/expected.md` and `j2/expected.md`, whose verifier lines now name
  `0a417e3`).
- **Stored imports and `kw weave verify`.** The report carries `verifier.version`, which is
  the crate version: `0.1.0` at `61244db`, `1.0.0` at `0a417e3`. `kw weave verify` compares
  the stored report byte for byte, so an import stored by a binary built at `61244db`
  answers `KWW-2014` (not reproduced; stored bytes match, report differs) under a binary
  built at `0a417e3`. The three J2 imports were checked: the stored reports differ from the
  fresh ones in that one field and nowhere else. This cannot be repaired by the user: every
  import stored before the upgrade reports `KWW-2014` under `kw weave verify` with the new
  binary, and importing the same bytes again answers `already imported (identical bytes)`
  (`decision: duplicate`) and keeps the old report instead of refreshing it. `kw weave derive`
  is not affected: it re-verifies from the stored original and does not compare reports. An
  import first made by the new binary reproduces. There is no tolerance for the field and no
  re-verification migration; neither is added by the pin change.
- **Everything else in the range** (CHANGELOG V1/R, the P11 entry, notes-only edits to 37
  main vectors, the renamed frozen vector set) has no effect here: the repository does not
  refer to the frozen paths.
- **dalek.** `curve25519-dalek` is 5.1.0 in `Cargo.lock` (RUSTSEC-2026-0620 is gone);
  `ed25519-dalek` stays 3.0. The workspace `rust-version` is 1.89, above the 1.88 that
  `hyphaweave-verify` declares.
