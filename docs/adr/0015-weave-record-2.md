<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0015 — `weave-record/2`, and no more exports of version 1

**Status:** Accepted by the maintainer on 2027-01-02; implemented. This accepts the design and is no independent review. The maintainer asked for support of version 2 and for an end of version 1 exports on 2026-12-31. **Date:** 2027-01-01. Non-normative with respect to
the Hyphaweave specification. The texts of ADR 0006, 0007 and 0008 are not edited. This ADR replaces ADR 0014 where it says that the export of version 1 stays on, and decision 1 of ADR 0011 for version 2.

## Context

`weave-record/1` was retired on 2026-12-29. It allows Ed25519 only, so ADR 0011 marks everything derived from it `CLASSICAL_ONLY`. Hyphaweave 2.0.0 defines `weave-record/2`: composite signatures `id-MLDSA65-Ed25519-SHA512`, recovery
by SLH-DSA-SHA2-192s, identities with a log of key events, and a policy file as the only source of trust. The versions share no signature, digest or trust model.

## Decisions

1. **Containers of version 1 are not written any more.** `kw weave export` refuses with **KWW-1008** `WEAVE_V1_EXPORT`, whatever options it gets. The code that wrote it stays for tests of the importer, behind the feature
   `retired-weave-1-writer`, which no program enables (gate `no-test-hooks`). Import and derivation of version 1 stay as in ADR 0014.
2. **Separate commands**, `kw weave2 …`. Nothing detects a version, and no command tries the other one.
3. **The verifier decides.** `hyphaweave-verify` 2.0.0 is pinned beside 1.0.2. It judges every received container, every exported container before it is written, every change of an own identity log before it is used, and whether a
   grant authorises this issuer. Koinoweave does not repeat its rules.
4. **Signing** is in `kw_crypto::weave2`, with types of its own and the statement of section 3.2 of the format as the only message. These signatures have the application context that the format requires, and every KW signature has
   another one, so neither counts as the other. Key halves are fresh.
5. **Own identities** are directories outside the database, built like the issuer directory: `log.jsonl`, a control key, and a manifest key (`--use export`, class `device`) or a record key (`--use issuer`, class `agent`). One
   identity never has both uses. The control key may be kept elsewhere between rotations. A reported compromise cuts off every manifest or record key that was in the directory since
   then, also those replaced in the meantime. The recovery key is in a file `kw-weave-recovery-key/1`: the construction of `kw-recovery-key/1` with a domain of its own.
6. **Trust comes from the policy file named in each command** and is stored nowhere. Its evaluation time is replaced by the device clock unless it is later: a time left in the past would switch cutoffs off.
7. **Import.** A container is accepted if the verifier calls it `valid` and its publisher is authenticated. Everything with a kind `weave.*` that was accepted before is context for the verdict, so an old copy of a log does not hide
   a recovery that came another way. If an accepted original is missing or changed, nothing is decided (KWW-2014). The predecessor must have been accepted (KWW-2004); a fork is accepted and reported (KWW-2007, exit 4).
   A refused container gives nothing. But signed identity events, revocations and erasures in it, by parties that the policy trusts, are kept in the intake audit: a derivation has to hold without them and with them. So a container that is
   refused because of a recovery still ends the grants of the old key. What the verifier cannot judge at all is not kept.
8. **Derivation.** Only a root grant signed by exactly one person, with an end, and with evidence of the kind `axioweave.ticket-handoff` that is valid in the same container now. The issuer signs a `koinoweave.capability` record under
   the grant; the verifier judges it now, at the last instant of the capability, and whenever a known revocation of the grant takes effect in between; the record is thrown away. So revocation, expiry, cutoffs, pins and the grantee are
   judged by section 7.3 of the format. Checked here, because the
   format leaves it open: the scope (ADR 0007), one capability for each ticket of an origin or of a person, one record for each id, no attested erasure (ADR 0008). A ticket used in one version is used in both. What is about to be
   admitted is written into the intake audit first, so
   an interrupted derivation uses up grant and ticket, too, whatever issuer directory the next command names.
9. **The capability** says `contract_version: weave-record/2` and `assurance: POST_QUANTUM`. KW-001 has room for a SHA-256 digest only, so `source.record_digest` is SHA-256 over `koinoweave/2/weave-record-2-digest\n` and the
   SHA-384 digest string of the grant.
10. **Export** signs the manifest only; receipts, capabilities and events are records without signers that the manifest vouches for. A device that exported version 1 names its last manifest as predecessor. `--carry-received` adds the
    grants of exported capabilities, the received logs of granter and grantee and the received revocations, if they are labelled `public`; it needs a policy, because the result is judged like any other container.
11. **No database migration.** Chains, salts and derivations of both versions share the tables of schema 6; identity ids and digests of the versions cannot be equal. An accepted import is a row of the intake audit, written last.

## Codes

KWW-1008 `WEAVE_V1_EXPORT`, KWW-2019 `POLICY_REFUSED`, KWW-3020 `WEAVE_IDENTITY`, KWW-3021 `DERIVE_NOT_AUTHORISED`. The others keep their meaning.

## What this does not do

- It does not bind a weave identity to a KW identity. The sidecar of ADR 0011 belongs to version 1.
- It writes no time stamps, seals, consents, erasures, grants or revocations, and needs none to read them.
- It does not convert anything of version 1.
- It does not move an identity from the SLH-DSA suite back to the composite suite.

The limits are R-10 to R-19 in `security/RESIDUAL-RISKS.md`.

## Alternatives

| Alternative | Why rejected |
|---|---|
| One command for both versions | The version would come from the message. A sender could choose the weaker one |
| Own code for the grant rules of section 7.3 | A second reading of the same text, which can differ from the verifier's |
| Keys of version 2 in the database | The identity would end with the device, and the grantee has to outlive it |
| One identity for exports and for the issuer | The format lets grants authorise agents only, and a stolen export key could then use grants |
| The KW identity key as weave key | Use of one key in two protocols |
| A stored policy | It would be written once and forgotten; verdicts would depend on a hidden state |
| Keep the export of version 1 behind an option | A retired format that is still produced keeps its receivers from moving |

## Agreed afterwards

2027-01-02, by the maintainer for both projects: the rule for `source.record_digest` in decision 9, and the start of a capability at `recorded_at` of its grant, without grants that begin later. Test value in `docs/protocols/kw-001-capability-0.2.md`.
A producer should set `recorded_at` right before the signature. It is the signer's claim: an earlier one makes the capability begin earlier.

## Evidence

`crates/kw-weave-intake/tests/v2*.rs`, `crates/kw-weave-intake/tests/vectors_2.rs` (all 662 public cases of the pinned commit), `apps/kw-cli/tests/weave2.rs`, samples in `fixtures/weave-record-2`. This is producer evidence (ADR 0005). No independent review
has looked at it.

Trial, 2027-01-02: two containers from an Axioweave trial program (`hyphaweave-write` at `874f0d5`), with throwaway keys and fictional data, run through `kw weave2` by hand.

| Case | Result |
|---|---|
| grant imported, then derived | capability with the agreed `record_digest` and `not_before`; a second derivation is KWW-3011 |
| device without a time anchor | `QUARANTINED`, `SUSPENDED`; `ADMITTED`, `ACTIVE` after `kw time anchor` and `kw capability recheck` |
| revocation imported, then derived | KWW-3005 |
| revocation first (refused, KWW-2004), then the grant, then derived | KWW-3005 |
| revocation after the derivation | `kw weave2 grants` shows it; the capability stays `ACTIVE` until `kw trust revoke` for its issuer (R-18) |
| changed record | KWW-2001 |
| granter not anchored in the policy | KWW-2002 |

The Axioweave product does not write version 2 yet; the trial says nothing about it.
