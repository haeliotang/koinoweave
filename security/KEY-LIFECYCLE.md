<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Key lifecycle

Every key of generation 0.2 from generation to destruction, and what cannot be guaranteed. Requirements: [`DESIGN.md`](DESIGN.md) sections 3, 6 and 7. Record rules:
[`docs/protocols/kw-004-identity-0.2.md`](../docs/protocols/kw-004-identity-0.2.md). Numbers R-.. are in [`RESIDUAL-RISKS.md`](RESIDUAL-RISKS.md).

## Overview

| Key | Algorithm | Kept where | Protected by |
|---|---|---|---|
| Device key, one per epoch | an operational suite | row `secrets` in `kw.db` | sealed with the KEK |
| Device WR key, for `weave-record/1` | Ed25519 | row `secrets` in `kw.db` | sealed with the KEK |
| KEK | 256-bit random, XChaCha20-Poly1305 | `keystore-<id>.key` beside the database | file mode 0600, **not encrypted** |
| Recovery key of a device or issuer | `SLH-DSA-SHA2-192s` | recovery file, outside the data directory | passphrase through Argon2id |
| Issuer key | an operational suite | `gen-<n>/kw.key` in the issuer directory | modes 0700 and 0600, **not encrypted** |
| Issuer WR key | Ed25519 | `gen-<n>/wr.key` in the issuer directory | as above |
| Owner key, signs weave key declarations | Ed25519 | `owner.key` in the owner directory | file mode 0600, checked at each use; **not encrypted** |
| Keys of a `weave-record/2` identity: control, and manifest or record | `id-MLDSA65-Ed25519-SHA512`; SLH-DSA-SHA2-192s after a failure of it | `gen-<n>/*.key` in the identity directory; `control.key` can be elsewhere | modes 0700 and 0600, **not encrypted** |
| Recovery key of such an identity | `SLH-DSA-SHA2-192s` | recovery file `kw-weave-recovery-key/1` | passphrase through Argon2id |
| Keys of `kw dev` | an operational suite | a directory | test only, never for a device |

An issuer directory has one `gen-<n>/` for each generation, with `identity.json`, `kw.key`, `wr.key` and `binding.json`, and a symlink `current` to the one in force. Back up the whole directory, and delete the whole directory.

Issuer and owner directories belong off the device, on encrypted storage, when they are not in use.

## Generation

- All random bytes for keys come from the operating system through `kw_crypto::rng`. A failure is KW-8005: no fallback and no key.
- The two halves of a composite key are made together and never reused. No interface builds a key from an existing half, and the registry refuses a half already used by an ancestor record or by another pinned identity.
- The only imported key is a WR key given to `kw weave issuer init --adopt-wr-key`.
- A device or issuer is created only by an explicit command: `kw init`, `kw identity recover --new-device`, `kw weave issuer init`, `kw weave2 issuer init`, `kw weave2 identity init`. Opening never creates a key.
- Order: keys in memory, recovery file durable and read back, KEK file, then one database transaction. A crash leaves no device or a whole one (`crates/kw-kernel/tests/key_crash.rs`).

## Wrapping: KEK and secrets

A secret is stored as `KWS2`: header with KEK id and nonce, then ciphertext and tag. Its name, identity, epoch, key id and purposes are authenticated with it, so a changed, exchanged or relabelled row does not open (KW-4004).
After opening, the public key is computed again and compared (KW-8004). Code: `crates/kw-storage/src/keystore.rs`.

The KEK separates a copied database from its keys. It does not stop anybody who can read the whole directory (R-43). If its file is missing, the device does not open (KW-4003); no new one is made, so a backup needs both files.

`kw keystore rotate`, under the device lock: new file durable; all secrets sealed again in one transaction; write-ahead log emptied; everything opened again with the new file; old file deleted. A crash at each step is tested
(`crates/kw-storage/tests/keystore.rs`). Other devices notice nothing. It does not help if somebody already copied database and KEK: use `recover`.

## Use

- A key signs only for the purposes in its identity record and in the policy ([`CRYPTO-POLICY.md`](CRYPTO-POLICY.md)). The WR key can sign three kinds of weave message and nothing else.
- An open device holds its keys and the KEK in memory until it is closed. They are zeroized when dropped and hidden from `Debug` output. A read-only device, such as the FFI, reads no keystore file and cannot sign.
- The recovery key exists in memory only while a device is created, recovered or finally revoked.
- Passphrases come from the terminal or a private file, never from an argument or environment variable.
- No command exports the secret of a device. There is no command to sign as a witness with a device key (R-34).

## Rotation

`kw identity rotate --accept-until T [--suite S]` for routine change. One transaction: the old key signs the record, the new key proves possession; the new secret is stored and the old one deleted; the new key signs a ledger
checkpoint. The WR key stays and gets a new binding. Others accept capabilities signed by the old key for the first time until `T`; what was accepted before stays valid.

- Prepared deliveries cannot be committed afterwards (KW-8004): cancel them and prepare again.
- **Never rotate after a suspected theft or a restored backup.** Whoever has the old key could rotate as well. Use `recover`.
- With `--issuer-dir D` the same is done for an issuer: a new generation of files, switched by one rename, the old one deleted last.

## Recovery

`kw identity recover --recovery-file F --recovery-out N --reason R --confirm`, with `--new-device` if the old one is gone.

| Reason | Effect besides a new operational key |
|---|---|
| `device-loss`, `key-compromise` | new WR key; weave exports need a new co-signature of the owner |
| `algorithm-failure` | the suite must change; every earlier key of the old suite is compromised; the WR key stays if it is still there |

- The replaced key, keys on competing branches and the epochs listed with `--compromised-epoch` become **compromised for good**: nothing new is accepted from them anywhere.
- **Before a recovery hand over receipts and export them**, if the device still allows it. Afterwards peers refuse them and only list them as unaccepted (R-24).
- The new recovery file replaces the old one. Use only the newest, with every newer public record that can be found; two recoveries that do not know each other end in CONFLICT for ever (R-22).
- `--new-recovery-key` does not take the power from a stolen recovery file (R-21). In that case make a new identity.
- A new device has no history, trust, stock or local policy (R-25). Have open capabilities issued again.

## Revocation

| What | Command | Final |
|---|---|---|
| Stop an identity with its own key | `kw identity revoke --authority operational` | no, `recover` resumes it |
| End an identity with its recovery key, also without a device | `kw identity revoke --authority recovery` | yes |
| Stop trusting an issuer, a peer or a role here | `kw trust revoke`, `kw peer revoke` | yes, on this device |

An issuer directory can only be ended with its recovery file. There is no command to rotate or revoke an owner key: make a new one, let it co-sign again with `--replace`, and give receivers the new keyset.

A revocation works where it has arrived. There is no online check (R-23).

## Identities for `weave-record/2`

They are separate from the identities above and have commands of their own (ADR 0015).

| Event | Command | Needs |
|---|---|---|
| Routine change | `kw weave2 identity rotate DIR` | `control.key` |
| Manifest or record key exposed | the same with `--compromised-since T`; cuts off every such key that was in the directory since T | `control.key` |
| Control key exposed, or directory lost | `kw weave2 identity recover DIR --reason key-compromise --since T`, or `--reason planned` | recovery file, the newest log |
| Composite suite broken | `kw weave2 identity recover DIR --reason algorithm-failure --since T` | recovery file |
| End for good | `kw weave2 identity end DIR` | recovery file |

- Others know a change when they have the new log. Hand over `identity show DIR --log-out F`, for the `--context` of their verifier and for the sender of their next container; an identity for exports that has not ended can also export at once. `kw weave2` takes a log only inside a container.
- A repetition after a crash finishes the same change and needs the new recovery file of the first run. Destroy the old file only when the new one opens.
- A recovery file is used once. Destroy every copy of the old one; a second use puts the identity in conflict with itself.
- Every event is judged by the external verifier before the directory changes.

## Destruction

| Key | When | How |
|---|---|---|
| Replaced device key | in the transaction of `rotate` or `recover` | row deleted with SQLite `secure_delete`, then the write-ahead log is emptied, at the latest at the next writable open |
| Replaced WR key | in the transaction of a `recover` that makes a new one | the same |
| Old KEK | last step of `keystore rotate` | file deleted, directory synced |
| Replaced issuer or weave identity generation | last step of the change | directory deleted, synced |
| Recovery file, owner directory, a device taken out of use | by the operator | delete the files and their copies |

A deleted row was sealed, so what may be left of it needs the KEK of that time. After `rotate`, a `kw keystore rotate` deletes that KEK too, as far as deleting a file does. Issuer and owner files were not sealed.

## What cannot be guaranteed

- Physical erasure from flash memory, snapshots and backups (R-44).
- That no copy stays in memory: zeroizing cannot reach copies made by the compiler, the kernel, swap or a crash dump. Side channels were not measured (R-07).
- Protection against somebody who controls the running device (R-43). There is no hardware key store.
- Detection of a consistently restored old directory without an exported checkpoint (R-40).
- Recovery without the recovery file and its passphrase (R-20). A weak passphrase can be guessed offline.
- Durability against power loss: files and directories are synced and process crashes are tested, power loss is not (R-48).
