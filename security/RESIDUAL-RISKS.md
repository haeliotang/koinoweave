<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Residual risks of generation 0.2

What the design and the code do **not** solve. Each entry says what can happen and what an operator can do. The list was made by its producers; there has been no independent review, so it may be
incomplete. Normative texts are in `docs/protocols`; the threats are in [`THREAT-MODEL.md`](THREAT-MODEL.md).

"Needs a ruling" means that the fix would change a protocol document or a frozen fixture.

## Algorithms

| # | Risk | What to do |
|---|---|---|
| R-01 | **Both operational suites share ML-DSA** (87 and 65) and the ML-DSA code of AWS-LC. A change of suite helps against a failure of one parameter set or of one classical half, not of ML-DSA itself or of that code. Then both suites rest on their classical half only. | A new suite and a new protocol version (ADR 0012) |
| R-02 | **One recovery suite.** `SLH-DSA-SHA2-192s` is the only one for `identity-recovery`, and its name is fixed in the recovery file format. | A new format version |
| R-03 | **A break of lattices and curves together.** The recovery signature does not depend on either, so it can still end an identity for good (`revoke`). A `recover` installs a composite key that could then be forged, so resuming needs a new operational suite. | `kw identity revoke --authority recovery` |
| R-04 | **SHA-256, XChaCha20-Poly1305 and Argon2id are fixed in formats** (digests, identity and key ids, ledger chain; `KWS2`; `kw-recovery-key/1`). No policy can replace them. | New format versions |
| R-05 | **P-384 is not exempt from new results on curves.** BSI wrote on 2026-12-18 that results on 256-bit curves are not scientifically validated and that P-384 could fall below its 120-bit target too if they are confirmed. The suite still needs a break of ML-DSA-87 as well. | Watch the advice of BSI, NSA and NIST |
| R-06 | **Entropy failure inside AWS-LC aborts the process.** The ECDSA nonce and the ML-DSA hedge are drawn there. `sign` draws 32 bytes from the system first and returns KW-8005 if that fails, so an abort needs a failure between the two. An abort during a transaction rolls it back. | None; do not catch or replace it |
| R-07 | **Not certified, not audited.** The AWS-LC build is not the FIPS module. `slh-dsa` and the libraries used in tests have no independent audit that we know of. Side channels were not measured; memory of secrets is zeroized, but copies made by the compiler or the system cannot be excluded. | Independent review before any use in the field |

## The weave boundary

| # | Risk | What to do |
|---|---|---|
| R-10 | **It stays classical.** `weave-record/1` accepts Ed25519 only. Whoever breaks Ed25519 can forge weave records and grants, and through a grant the *source* of a capability. | An issuer has to be trusted with `--accept-classical-provenance`; the capability says `CLASSICAL_ONLY` (ADR 0011) |
| R-11 | **The verifier is an external crate** at a pinned commit. It brings `curve25519-dalek`, `p256`, `p384` and `rsa` into the build. It verifies only. | Review the pinned commit when it changes |
| R-12 | WR key ids are 128-bit truncated hashes, fixed by the external format. | None here |
| R-13 | **The cost of the external verifier grows with the square of the number of revocations** in a container, and `kw weave grants` runs it once for each grant. The sender chooses both numbers. | Import containers only from senders you know |
| R-14 | **A sender with a declared key can stop grants of others.** A signed erasure, a second record under the same id or a second grant with the same ticket refuses the derivation for good, whoever signed it, because accepted imports are never removed. Senders without a declared key are refused at import (KWW-2017, ADR 0013). Containers accepted by an earlier build are not checked again. | Trust and import only senders you know; have a new grant issued. After an import by an earlier build start with a new data directory |
| R-15 | **The weave format is retired and still in use here.** `weave-record/1` gets no more fixes. `--accept-retired-weave-1` brings back import and derivation with every limit in this table; the export still writes the format. Capabilities derived earlier stay usable (ADR 0014). | Do not use the option for real grants. To stop capabilities derived earlier, revoke the trust in their issuer |

## Identity and recovery

| # | Risk | What to do |
|---|---|---|
| R-20 | **Losing the recovery file or its passphrase** makes the identity unrecoverable. A stolen file with its passphrase gives the identity away. | Store them apart from each other and from the device |
| R-21 | **A replaced recovery key keeps some power.** After `recover --new-recovery-key` the old key can still sign a second recovery, which is a permanent CONFLICT on every device, or a final `revoke`. | If it was stolen, make a new identity and have it pinned again |
| R-22 | **An outdated chain in `recover`** gives two unrelated recoveries and a permanent CONFLICT. | Pass every newer public chain that can be found |
| R-23 | **News travels with people.** A device that has not received a `recover` or `revoke` goes on accepting the stolen key. | Hand over identity records first |
| R-24 | **`recover` devalues receipts that were not handed over.** The old key becomes `compromised`; a peer that does not have its receipts yet refuses them (KW-8009). Its reconciliation lists them as unaccepted receipts, with the signed receipt as evidence in the ledger, but does not count them: an over-delivery behind them is no conflict. An honest device loses the standing of its evidence. A dishonest executor can recover on purpose to withdraw receipts of an over-delivery. A receipt that never reaches the peer is not listed. | Export and hand over receipts before `recover` if the device still allows it. `recover` and `receipt export` name the receipts concerned, also those that peers already have, because deliveries of bundles are not acknowledged. Review the list of unaccepted receipts in `kw reconcile` and `kw status` |
| R-25 | **`recover --new-device` does not carry local restrictions over.** The new device starts with the built-in crypto policy, no trust, no stock and no history. | Run `crypto-policy forbid` again; choose `--suite` |
| R-26 | **Who pins a wrong identity id trusts the wrong party.** Nothing in a file proves who somebody is. | Compare full ids over another channel |
| R-27 | **An old key of the own identity can stop capabilities.** A device delivers nothing more under a capability if a receipt by any epoch of its own identity shows a use outside its ledger (KW-6001). Whoever still has a key from before a `recover` can sign such receipts and have them imported here, one for each capability. This does not happen with keys of others. | Have the capability issued again; look at the list of unaccepted receipts for the own identity |

## Receipts and capabilities

| # | Risk | What to do |
|---|---|---|
| R-30 | **A reused `receipt_id` stops capabilities.** An accepted executor that signs two receipts with one id causes the critical conflict `RECEIPT_ID_REUSE` on both capabilities, on purpose or by a restored old copy. The device cannot say which receipt is true; the first one received is counted, so two devices can count different ones. A receipt refused while the executor was accepted stays a conflict after a later compromise of its key. | Look at both receipts; the refused one is complete in the ledger. Revoke the role of an executor that does this |
| R-31 | **Ids do not name one artifact.** Two issuers can use one `envelope_id`, two executors one `receipt_id`; nobody can block another that way. A person who compares only ids can mix them up. In a weave export the later artifact with a used id gets an opaque record id. | Go by the content digest; lists show the issuer or executor beside the id |
| R-32 | **Over-use is found only when records meet,** and only for receipts that were accepted (R-24). Offline devices cannot prevent it. | Exchange bundles often; review unaccepted receipts |
| R-33 | **A receipt proves who signed, not that goods changed hands.** Witnesses may collude. `signed_at` is the signer's claim. | Evidence outside the protocol |
| R-34 | **No command signs as a witness with a sealed device key.** Only `kw dev witness-sign` exists, with an unencrypted test key. | Do not require witnesses in the field yet |

## The device and its ledger

| # | Risk | What to do |
|---|---|---|
| R-40 | **A consistent rollback is invisible to the device.** Somebody who restores an old copy of the whole directory brings back old state, including a retired key. | Export checkpoints and keep them elsewhere; after restoring a backup use `recover`, never `rotate` |
| R-41 | **A checkpoint shows nothing about later events**, and a holder of the key can sign one for another history. | Compare with a copy made earlier |
| R-42 | **After `crypto-policy forbid` older checkpoints cannot be judged any more:** the outcome is `NOT_VERIFIABLE` (KW-8002), also for a ledger that was rolled back. The same holds for a checkpoint by a key epoch that an old copy does not know (KW-1006). The detail names a contradiction of the hashes, but without a verified signature it proves nothing. | Verify old checkpoints before `forbid`, and create a new one afterwards |
| R-43 | **Whoever controls the running device controls it.** Secrets are sealed with a key file in the same directory. This separates a stolen database from its key, not an attacker with the account. | Full-disk encryption; screen lock |
| R-44 | **The database is not encrypted as a whole** and bundles are readable by whoever carries them. Deleted secrets may survive in flash memory and backups. | Treat both as readable |
| R-45 | **Rejected input still grows the ledger.** Everything without a verified signature is one event for each import, whatever its size: a bundle of 121718 bytes with 4095 junk entries took 21 s and 4095 events before, and less than 0.1 s and one event now (one machine, release build; `refused_items` in `measurements/2026-12.json`). A holder of a pinned key can still add one event for each receipt that it signs and that is refused, up to the size of the bundle, once for each digest and code; a refused capability with a good signature is a small event at each import. Those receipts also fill the list of unaccepted receipts in `kw status` and `kw reconcile`. The ledger has only the number and digest of this list, so a reconciliation event does not grow with it. **Conflicts are in the report in full:** an executor that is accepted, or a thief of its key before the news arrives, can cause so many of them (about a thousand reused ids, or as many receipts for unknown capabilities) that the report exceeds 1 MiB, the limit of one weave record. Then `kw weave export` with scope `ledger` is refused for good; bundles, `kw audit` and scope `receipts` still work. | Import only files you expected; look at a long list of one executor as one incident; revoke the role of an executor that floods, and export with scope `ledger` before you reconcile |
| R-46 | **Cost grows with the ledger.** Every change reads the whole chain. With 5000 deliveries `replay` took 4 to 6 s and up to about 1 GB of memory on a laptop; no phone was measured. | A new device before the ledger gets that large |
| R-47 | **Time is an estimate.** Someone who controls both clock and anchor can shift it. Trust windows and `accept_until` depend on it. | Anchor from a source you trust |
| R-48 | **Power loss was not tested.** Files, directories and the database are synced and killed processes are tested, but not real loss of power. | Keep a backup and an exported checkpoint |
| R-49 | **A passphrase prompt ended by a signal from outside** (`kill`) can leave the terminal without echo. Ctrl-C is handled. | `stty echo`, or a new terminal |

## Out of scope

Recipient encryption, anonymity, network transport, certificates, tokens, signing of app packages and hardware key stores do not exist. A future key establishment starts with a standardized
hybrid KEM and its own ADR.

## Limits of the checks

| # | Risk |
|---|---|
| R-60 | `scripts/run_checks.sh` is a producer's check. Whoever may change the scripts, the pinned digests and the workflow in one commit can switch a check off. Changes of `scripts/`, `security/` and `.github/` need a second person. |
| R-61 | `check_crypto_inventory.py` reads source text. It finds known names, imports and packages, not a home-made construction built from allowed parts. Descriptions in the inventory are reviewed by people only. |
| R-62 | The secret scan knows the patterns of its tool. A key without a recognizable form is not found. |
| R-63 | Rust 1.89.0, Android and other targets were built only where the check says so. NOT RUN is not PASS. |
| R-64 | The minimum number of tests shows that tests ran, not that they test the right thing. |
| R-65 | Windows does not compile: the code uses Unix file modes and owners to protect key files. |
