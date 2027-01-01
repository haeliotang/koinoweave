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
| T3 | Sender of files | choose every byte of a bundle, frame, record, container | strict JSON, size limits, closed suites, fixed order of checks, keys only from the local registry; one event for everything unverified in an import; the list of unaccepted receipts is not copied into the ledger | R-13, R-45 |
| T4 | Attacker who mixes contexts | move a signature to another purpose, suite, epoch or identity | one purpose per signature, inside the signed bytes; block members signed; separate WR key | - |
| T5 | Attacker who asks for something weaker (downgrade) | offer old versions, unknown or forbidden suites, one half of a signature | no negotiation, no fallback; default deny; a device can only tighten; exact versions | `weave-record/1` is classical by format and off by default, R-10; no command takes both versions |
| T6 | Thief of an operational key | sign until the news arrives; stop the identity or make a second branch | `recover` from an offline key; `compromised` is final | R-23, R-24, R-27 |
| T7 | Thief of a recovery file | attack the passphrase offline; then take over or end the identity | Argon2id, at least 12 characters, kept off the device | R-20, R-21 |
| T8 | Dishonest peer (executor) with a valid key | sign false receipts, deliver too much, reuse a receipt id, hold receipts back | roles, limits, reconciliation by content digest; a reused id is a conflict, a refused signed receipt is kept and listed | R-24, R-30, R-32, R-33 |
| T9 | Dishonest issuer | sign several or false capabilities, reuse ids | trust, policy digest and assurance chosen on the device; ids count for their issuer only; final `kw trust revoke` | R-31, R-33 |
| T10 | Dishonest witness | confirm what did not happen, together with the executor | distinct identities, never the executor, role checked again at reconciliation | R-33, R-34 |
| T11 | Owner of an identity who signs two histories | make two branches or two recoveries | CONFLICT instead of first-seen-wins; same state in any order of arrival | R-22 |
| T12 | Writer of the database without the key file | change rows, events, drafts | hash chain, replay, comparison of rows with events, signature checks before every use, sealed secrets bound to their place | R-40 |
| T13 | Finder or thief of a device that is switched off | read the whole directory, also the KEK, and use the keys | nothing here beyond file modes; full-disk encryption of the system; `recover` with `key-compromise` | R-43, R-44 |
| T14 | Full control over the running device | everything the device can do | nothing in this software | R-43 |
| T15 | Somebody who puts an old state back (rollback) | restore a consistent old directory; cut the end of the ledger | exported checkpoints; `rotate` refuses if a checkpoint or newer record contradicts the ledger; `recover` after a restore | R-40, R-41, R-42 |
| T16 | Supplier of a dependency, tool or change (supply chain) | add weak or hostile code | exact versions with hashes, bundled AWS-LC, inventory, licence and source rules, pinned actions, checks with controls | R-11, R-60, R-61 |
| T17 | Accidents: crash, full disk, power loss | interrupt any step | durable recovery file before the database, one transaction, KEK rotation in two stages, fault tests | power loss itself was not tested, R-48 |

## Recording today, breaking later

| Kept by the attacker | After a break of classical cryptography |
|---|---|
| Bundles, frames, containers | nothing to decrypt: they were readable from the start. **Harvest now, decrypt later applies to nothing that is sent, because nothing is sent encrypted and no key establishment exists** |
| A copy of the database | its rows are readable at once. The sealed keys use a symmetric 256-bit key and stay sealed without the KEK file |
| A copy of a recovery file | symmetric encryption; the passphrase is the weak point, with or without a quantum computer |
| Public keys of KW identities | one half of each signature can be forged, not both |
| Public Ed25519 keys of weave records and of generation 0.1 | records can be forged, also with an old date. A time in a record proves nothing then (R-10) |

A future encryption to recipients would be the first target of this kind. It has to start with a standardized hybrid KEM.

## Assumptions

- The system's random source works, the operating system isolates accounts, SQLite is atomic.
- Identity ids are compared over a channel the attacker does not control.
- SHA-256 stays collision resistant; ML-DSA or the classical partner of the suite stays unforgeable; SLH-DSA stays unforgeable.
- The operator keeps the recovery file and its passphrase and hands records on.

## Limits of what may be claimed

May be said, with this document as reference: "Koinoweave 0.2 signs its own artifacts with standardized hybrid post-quantum signatures; forging one needs a break of ML-DSA and of its classical partner."

Must not be said, because it is not true or not shown:

- *quantum-safe*, *fully post-quantum* or *secure* without a scope: records of `weave-record/1` are classical, and there is no confidentiality between devices;
- *encrypted*, *confidential* or *forward secret* for exchange or storage: only secret keys and the recovery file are encrypted;
- *certified*, *FIPS-validated* or *independently audited*: none of this has happened;
- *resistant to side channels* or *to theft of the device*: the first was not measured, the second is not given;
- *prevents over-use*: offline it is found later, when records meet;
- *proves delivery*: a receipt proves who signed;
- anything about Linux, Windows, phones or power loss that [`VERIFICATION-REPORT.md`](VERIFICATION-REPORT.md) lists as not run.
