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

## Identity and recovery

| # | Risk | What to do |
|---|---|---|
| R-20 | **Losing the recovery file or its passphrase** makes the identity unrecoverable. A stolen file with its passphrase gives the identity away. | Store them apart from each other and from the device |
| R-21 | **A replaced recovery key keeps some power.** After `recover --new-recovery-key` the old key can still sign a second recovery, which is a permanent CONFLICT on every device, or a final `revoke`. | If it was stolen, make a new identity and have it pinned again |
| R-22 | **An outdated chain in `recover`** gives two unrelated recoveries and a permanent CONFLICT. | Pass every newer public chain that can be found |
| R-23 | **News travels with people.** A device that has not received a `recover` or `revoke` goes on accepting the stolen key. | Hand over identity records first |
| R-24 | **`recover` devalues receipts that were not handed over.** The old key becomes `compromised`; a peer that does not have its receipts yet refuses them (KW-8009), and its reconciliation report does not mention them. An honest device loses evidence. A dishonest executor can recover on purpose to withdraw receipts of an over-delivery. | Export and hand over receipts before `recover` if the device still allows it. `recover` and `receipt export` name the receipts concerned, also those that peers already have, because deliveries of bundles are not acknowledged. Look at `receipt_rejected` events with KW-8009 |
| R-25 | **`recover --new-device` does not carry local restrictions over.** The new device starts with the built-in crypto policy, no trust, no stock and no history. | Run `crypto-policy forbid` again; choose `--suite` |
| R-26 | **Who pins a wrong identity id trusts the wrong party.** Nothing in a file proves who somebody is. | Compare full ids over another channel |

## Receipts and capabilities

| # | Risk | What to do |
|---|---|---|
| R-30 | **`receipt_id` is unique for the whole device, and a collision leaves no trace.** A different receipt with a stored id is refused (KW-3013) at the import; no row and no event is written. An executor can hide an over-delivery by signing two receipts with one id. Another trusted executor who sees an id can use it first and keep the honest receipt out. Reconciliation then reports no conflict. Specified in KW-002, *Import*, step 1. **Needs a ruling.** | Read the output of `receipt import`; treat KW-3013 as a possible fraud and keep the file |
| R-31 | **`envelope_id` is unique across issuers.** One trusted issuer can block a capability of another by using its id first (KW-1209). Ids of weave-derived capabilities can be computed in advance (ADR 0011, decision 5). An untrusted issuer cannot do it. The refusal is recorded. **Needs a ruling.** | Revoke the trust of that issuer; have the capability issued with another id |
| R-32 | **Over-use is found only when records meet,** and only for receipts that were accepted (R-24, R-30). Offline devices cannot prevent it. | Exchange bundles often |
| R-33 | **A receipt proves who signed, not that goods changed hands.** Witnesses may collude. `signed_at` is the signer's claim. | Evidence outside the protocol |
| R-34 | **No command signs as a witness with a sealed device key.** Only `kw dev witness-sign` exists, with an unencrypted test key. | Do not require witnesses in the field yet |

## The device and its ledger

| # | Risk | What to do |
|---|---|---|
| R-40 | **A consistent rollback is invisible to the device.** Somebody who restores an old copy of the whole directory brings back old state, including a retired key. | Export checkpoints and keep them elsewhere; after restoring a backup use `recover`, never `rotate` |
| R-41 | **A checkpoint shows nothing about later events**, and a holder of the key can sign one for another history. Replay accepts a stored checkpoint of any identity known at that point, not only of the device's own. | Compare with a copy made earlier |
| R-42 | **After `crypto-policy forbid` older checkpoints give MISMATCH** (KW-4006), the same outcome and code as a rollback; only the detail (KW-8002) differs. A separate outcome **needs a ruling** (KW-005). | Verify old checkpoints before `forbid`, and create a new one afterwards |
| R-43 | **Whoever controls the running device controls it.** Secrets are sealed with a key file in the same directory. This separates a stolen database from its key, not an attacker with the account. | Full-disk encryption; screen lock |
| R-44 | **The database is not encrypted as a whole** and bundles are readable by whoever carries them. Deleted secrets may survive in flash memory and backups. | Treat both as readable |
| R-45 | **Rejected input grows the ledger.** Every refused artifact is one event. A bundle of 122 kB with 4095 junk entries took 21 s and added 2.6 MB in a test, and again on each import. Whether to group them is open. | Import only files you expected |
| R-46 | **Cost grows with the ledger.** Every change reads the whole chain. With 5000 deliveries `replay` took 4 to 6 s and up to about 1 GB of memory on a laptop; no phone was measured. | A new device before the ledger gets that large |
| R-47 | **Time is an estimate.** Someone who controls both clock and anchor can shift it. Trust windows and `accept_until` depend on it. | Anchor from a source you trust |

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
