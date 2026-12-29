<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0013 — signers of accepted containers

**Status:** Proposed; implemented on branch `crypto/pq-agility`, not accepted by the maintainer. **Date:** 2026-12-29. Non-normative with respect to the Hyphaweave specification. The texts of ADR 0007 and 0008
are not edited; this ADR narrows the import rule of ADR 0007 as named below. Everything else in them stands.

## Context

ADR 0007 accepts a container exactly when H1 judges it `valid`. In H1 a valid `weave.key.rotated` record supplies the material of both its keys without declaring either. Records and a manifest signed by such a
key are `valid`, with a notice at most, and the key has no class: H1 takes the one that the record claims. This was reported for the pinned verifier 1.0.2 as finding S-20.

Two fresh keys and one rotation between them therefore make a container that is accepted on every device, with an empty keyset too. Derivation relies on what accepted imports attest and does not ask who signed it.
Tests through the import and derivation functions showed five ways to stop a grant of somebody else, by a sender whom nobody trusts:

| Content of the container | Refusal of the grant |
|---|---|
| erasure of the granter's declaration, of the grant or of its evidence | KWW-3018 (check 13) |
| another record under the origin and id of the grant | KWW-3013 (check 12) |
| another grant with the origin and ticket of the grant | KWW-3012 (check 11) |

An accepted import is never removed, so the refusal is permanent; an erased declaration stops every grant that rests on it. The sender has to know the digest, id or ticket, and somebody has to import the file.
No capability can be gained this way: check 2 refuses a grant by an undeclared key (KWW-3003), and H1 refuses a revocation by one.

## Decision

A container that H1 judges `valid` is accepted only if also (`crates/kw-weave-intake/src/rooted.rs`):

1. **Every signer is covered.** Each key that signed a record or the manifest is declared in the container or in the keyset, or is linked to such a key by rotations in the container. A link counts in both directions:
   both keys sign a rotation, so the declared key vouches for the other one, be it the older or the newer.
2. **The class stays.** A key that is not declared itself acts only in the class of the declared keys it is linked to. Otherwise a declared device could rotate to a new key and act as a human.

Otherwise the container is refused with **KWW-2017** `IMPORT_SIGNER_UNROOTED` and nothing is stored. The same check runs before a container is held for trust and again when it is promoted. A signature of an
algorithm that H1 ignores counts for nothing here either.

Accepted containers remain a subset of the `valid` ones. All 153 `valid` container vectors of the pinned commit pass the check; the gate `weave-vectors` asserts it.

## Alternatives

- **Check the signer in checks 11 to 13.** Three places to get right, and each later check that reads accepted imports would have to think of it again.
- **Require a declaration of every signer.** Simpler, but it refuses a grant revocation by an undeclared successor of the granter, which H1 allows (section 5.5.4). Losing a revocation is the unsafe direction.
- **Wait for a corrected verifier.** The defect belongs there as well, but the device should not depend on it.

## What stays open

- A sender with a declared key can still stop grants of others in the same five ways. Checks 11 to 13 fail closed on purpose (ADR 0008).
- Imports accepted before this change are not checked again.
- The pinned verifier is unchanged.

These are R-14 in `security/RESIDUAL-RISKS.md`.
