<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0010: Logical identity and key epochs

**Status:** Proposed; implemented on branch `crypto/pq-agility`, not accepted by the maintainer · **Date:** v0.2 — 2026-12-26 · **Scope:** identity, rotation, recovery, revocation, trust registration.

---

## Context

In 0.1 a key id *is* the identity. A key cannot be rotated, revoked or recovered; registering a key id again silently replaces the key; losing the device ends the identity. Changing an algorithm would
change every identity. Devices are offline and receive records in different orders, so any rule that depends on arrival order makes them disagree for ever.

## Decision

1. **Identity, key, suite, epoch, key state and authorization are separate concepts.** `identity_id` is the hash of a genesis record and never changes.
2. **Append-only signed records** (KW-004): `genesis`, `rotate`, `recover`, `revoke`. Validity depends only on a record's ancestors. State is a pure function of the set of valid records, whatever their order of arrival.
3. **Conflicts are visible.** Two competing branches give CONFLICT and nothing new is accepted; never first-seen-wins.
4. **An offline recovery key outranks the operational key.** `recover` supersedes everything a thief did with an operational key; a recovery `revoke` is final. Two unrelated recoveries are a permanent CONFLICT.
5. **Retired is not compromised.** `rotate` retires a key with an `accept_until` for first acceptance. Only `recover` declares compromise, which is final.
6. **Creation is explicit** and requires a passphrase-protected recovery file outside the device. Opening a device never creates one.
7. **Pinning is by full identity id**, compared out of band. Bundles and record files never create trust. Trust and peer rows cannot be overwritten; revocation is final.
8. **Accepted history stays valid.** Later rotation, revocation or policy tightening never breaks replay.

Normative text: `docs/protocols/kw-004-identity-0.2.md`.

## Consequences

**Positive.** Algorithm change, key rotation, device loss and compromise are ordinary records; offline devices converge once they hold the same records.

**Negative.** The operator must keep a recovery file and its passphrase; losing both means a new identity. A stolen recovery key can take over the identity or force a permanent CONFLICT.
Replacing it (`recover --new-recovery-key`) does not take this power from the old one: it can still cause a permanent CONFLICT or a final `revoke`. If it was stolen, a new identity is needed.
Receipts that were not handed over before a `recover` are refused by peers, because their key is then compromised.
A device that has not received a `recover` keeps accepting the stolen key; an operational key holder can stop an identity until the owner recovers. Restoring an old
database can bring back a retired key; only a comparison with an exported checkpoint or later records shows it. These are listed in `security/RESIDUAL-RISKS.md`.

**Evidence does not carry over.** Existing sign-offs and acceptance evidence concern key-id identities of generation 0.1. They say nothing about this model; new gate records and reviews are needed. Schema 1 to 5 databases are refused, not migrated.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| First record seen wins | Two devices keep different owners permanently |
| Epoch above every epoch seen | Depends on the observer; a thief can block recovery |
| X.509 or another certificate system | Needs authorities and online status that offline devices do not have |
| Recovery key on the device | Lost or stolen with the device |
| Rotation signed by the new key only | Anyone could take over an identity |

## Compliance and verification

- All permutations of a fork/recover/revoke set, delivered parent-closed, give the same state in Rust and Python.
- Fault injection between recovery file, database commit and export leaves a recoverable identity.

## References

- `security/DESIGN.md` sections 3, 5 and 6; ADR-0005; ADR-0009.
