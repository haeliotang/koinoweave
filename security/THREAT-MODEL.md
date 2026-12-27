<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Threat model of generation 0.2: cryptography, identity and keys

This covers what changed with generation 0.2. People, radio, coercion, anonymity and the claims register are in
[`docs/security/threat-model.md`](../docs/security/threat-model.md). How the design works is in [`DESIGN.md`](DESIGN.md); what stays open is in [`RESIDUAL-RISKS.md`](RESIDUAL-RISKS.md) (numbers R-..).
It was written by the producers and has not been reviewed independently.

## What is protected

| Asset | Property |
|---|---|
| Authority to issue, execute and witness | nobody without the key can sign for an identity |
| Control over an identity | only its owner can rotate, recover or end it |
| Ledger and what is derived from it | a change is noticed; accepted history stays readable |
| Secret keys | not readable from the database alone; never in logs, exports or messages |
| Local decisions (trust, roles, policy) | change only by an explicit command on the device |

Confidentiality of bundles and of the database is **not** a goal of this generation.

## Attackers

| # | Attacker | Can | Is met by | Remains |
|---|---|---|---|---|
| T1 | Later owner of a quantum computer | forge Ed25519 and ECDSA from public keys | both halves of a composite signature must verify; SLH-DSA for recovery | R-01, R-03, R-10 |
| T2 | Finder of a flaw in one algorithm or library | forge one half | the other half; policy per suite and purpose; `recover --reason algorithm-failure`; two code bases in tests | R-01, R-02, R-04 |
| T3 | Sender of files | choose every byte of a bundle, frame, record, container | strict JSON, size limits, closed suites, fixed order of checks, keys only from the local registry | R-45 |
| T4 | Attacker who mixes contexts | move a signature to another purpose, suite, epoch or identity | one purpose per signature, inside the signed bytes; block members signed; separate WR key | - |
| T5 | Attacker who asks for something weaker | offer old versions, unknown or forbidden suites | no negotiation, no fallback; default deny; a device can only tighten | - |
| T6 | Thief of an operational key | sign until the news arrives | `recover` from an offline key; `compromised` is final | R-23, R-24 |
| T7 | Thief of a recovery file | attack the passphrase offline; then take over or end the identity | Argon2id, at least 12 characters, kept off the device | R-20, R-21 |
| T8 | Dishonest partner with a valid key | sign false receipts or capabilities, reuse ids, sign two branches | roles, limits, reconciliation, CONFLICT instead of first-seen-wins | R-30 to R-33 |
| T9 | Writer of the database without the key file | change rows, events, drafts | hash chain, replay, comparison of rows with events, signature checks before every use, sealed secrets bound to their place | R-40 |
| T10 | Full control over the running device | everything the device can do | nothing in this software | R-43 |
| T11 | Supplier of a dependency or a change | add weak or hostile code | exact versions with hashes, inventory, licence and source rules, checks with controls | R-11, R-60, R-61 |
| T12 | Accidents: crash, full disk, power loss | interrupt any step | durable recovery file before the database, one transaction, KEK rotation in two stages, fault tests | power loss itself was not tested |

## Assumptions

- The system's random source works, the operating system isolates accounts, SQLite is atomic.
- Identity ids are compared over a channel the attacker does not control.
- SHA-256 stays collision resistant; ML-DSA or the classical partner of the suite stays unforgeable; SLH-DSA stays unforgeable.
- The operator keeps the recovery file and its passphrase and hands records on.
