<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Cryptographic architecture of generation 0.2

A map: which layer does what, and which code it is. Requirements are in [`DESIGN.md`](DESIGN.md), byte formats in the documents listed by
[`docs/protocols/README-0.2.md`](../docs/protocols/README-0.2.md), reasons in [ADR 0009](../docs/adr/0009-post-quantum-composite-signatures.md) to
[0012](../docs/adr/0012-engineering-principles-for-cryptography.md). If this map disagrees with them, they are right.

## Layers

```
operator        apps/kw-cli       apps/koinod        crates/kw-ffi (read only)
                     |                 |                    |
decisions       crates/kw-kernel   authorize, trust, roles, time, replay, reconcile
                     |        \
weave boundary       |         crates/kw-bridge-weave (export), crates/kw-weave-intake (import, issuer)
                     |                                    |
storage         crates/kw-storage  sealed secrets, KEK    hyphaweave-verify (external, verifies only)
                     |
artifacts       crates/kw-contract strict JSON, canonical form, KW-001/002/004/005, registry
                     |
cryptography    crates/kw-crypto   suites, purposes, policy, keys, sealing, randomness
                     |
libraries       aws-lc-rs, slh-dsa, chacha20poly1305, argon2, getrandom
```

| Question | Answered by |
|---|---|
| Is the signature good, for this purpose, under this policy? | `crates/kw-crypto/src/sign.rs`, `crates/kw-crypto/src/policy.rs` |
| Which key is it, and does its identity allow the purpose? | `crates/kw-contract/src/registry.rs`, `crates/kw-contract/src/chain.rs` |
| May this signer do this here and now? | `crates/kw-kernel/src/authorize.rs` |
| Is the stored state what the events say? | `crates/kw-kernel/src/replay.rs`, `crates/kw-kernel/src/recorded.rs` |
| Where are secrets, and how are they sealed? | `crates/kw-storage/src/keystore.rs`, `crates/kw-storage/src/device.rs` |

`verify` proves only that a key holder signed these bytes for this purpose. It never decides trust.

## Inside `kw-crypto`

| File | Content |
|---|---|
| `crates/kw-crypto/src/suite.rs`, `purpose.rs`, `policy.rs` | closed sets and the default-deny table |
| `crates/kw-crypto/src/composite.rs` | RFC 10073 message layout and split of the halves |
| `crates/kw-crypto/src/backend.rs` | ML-DSA, ECDSA and Ed25519 through AWS-LC, behind an internal trait |
| `crates/kw-crypto/src/slh.rs` | SLH-DSA through RustCrypto |
| `crates/kw-crypto/src/encoding.rs`, `key.rs` | strict key and signature encodings, key ids, component digests |
| `crates/kw-crypto/src/weave.rs` | plain Ed25519 with its own types, for `weave-record/1` only |
| `crates/kw-crypto/src/weave2.rs` | signing for `weave-record/2` with its own types; no verification |
| `crates/kw-crypto/src/aead.rs`, `kdf.rs`, `rng.rs` | XChaCha20-Poly1305, Argon2id, system randomness |

Tests run the same composite code over a second set of libraries (`crates/kw-crypto/src/tests/rustcrypto.rs`). The Python validator in `tools/pyvalidator_v2` is a third implementation and shares no code.

## Suites and purposes

| Suite | Role | Rests on |
|---|---|---|
| `id-MLDSA87-ECDSA-P384-SHA512` | operational, default | ML-DSA-87 **and** P-384 must both be broken to forge |
| `id-MLDSA65-Ed25519-SHA512` | operational, smaller | ML-DSA-65 **and** Ed25519 must both be broken to forge |
| `SLH-DSA-SHA2-192s` | recovery key only | hash functions |

Each signature has one of eight purposes, whose context string is part of the signed bytes. Which suite may serve which purpose is in [`CRYPTO-POLICY.md`](CRYPTO-POLICY.md).

SHA-256 makes content digests, identity ids, key ids and the ledger chain. Secrets at rest are sealed with XChaCha20-Poly1305; the recovery file key comes from a passphrase through Argon2id.

## Before and after

| | Generation 0.1 | Generation 0.2 |
|---|---|---|
| Signature | Ed25519, its sizes fixed in types and schemas | suites named in the artifact, sizes known to the suite |
| Separation of uses | KW payloads without a prefix; one device key for receipts and weave records | a context for each purpose; a separate WR key |
| Who is it | a free-text key id | `identity_id`, the hash of a genesis record; key, suite and epoch may change |
| Changing a key | not possible; adding an id again replaced it | signed `rotate`, `recover`, `revoke` |
| Digest of an artifact | included the signature | leaves signature values out |
| Primitives called from | several crates | `kw-crypto`; exceptions below |
| Policy | none | versioned table, default deny |
| Truncated ledger | not visible | visible against an exported checkpoint |

Exceptions to "only `kw-crypto`": SHA-256 over public data in other crates, and the external `hyphaweave-verify`, which brings its own primitives and only verifies. `scripts/check_crypto_inventory.py` enforces this.

## The agility boundary

What can change without touching the code of other crates: the library behind a primitive. Build settings (`.cargo/config.toml`), `CRYPTO-INVENTORY.json` and `deny.toml` change with it. What a device can change by itself: move to the other operational suite (`rotate`, or `recover` for an algorithm failure)
and tighten its policy. What needs a new build: retiring a suite. What needs a new protocol version: a new suite, another purpose, another hash. The steps are in
[`crates/kw-crypto/README.md`](../crates/kw-crypto/README.md); the limits (both operational suites contain ML-DSA, one recovery suite, fixed symmetric algorithms) are R-01, R-02 and R-04 in [`RESIDUAL-RISKS.md`](RESIDUAL-RISKS.md).

Nothing is negotiated. An unknown suite is KW-8001, a forbidden one KW-8002, another protocol version KW-1003. No code tries a second suite after a failure.

## Trust model

1. **Identity is not authority.** A valid chain of records says who holds which key. Trust as an issuer and the roles `executor` and `witness` are rows on the device, written only by an explicit command with the full identity id.
2. **Keys come from the local registry.** A message names a key; it never brings one that is then believed. Bundles and record files give no trust.
3. **The offline recovery key outranks the operational key.** It can replace or end an identity. See [`KEY-LIFECYCLE.md`](KEY-LIFECYCLE.md).
4. **Revocation is final and local.** Trust and peer rows are not overwritten.
5. **History and authority are separate.** Replay and reconciliation judge accepted artifacts as history; that never grants, restores or uses authority.
6. **Artifacts, not channels, are protected.** Bundles, frames and QR lines are unsigned carriers without confidentiality.
7. **The boundary to `weave-record/1` is weaker and says so.** Capabilities that come from a grant of that version carry `CLASSICAL_ONLY` and are accepted only from an issuer trusted for that ([ADR 0011](../docs/adr/0011-weave-boundary-for-generation-0.2.md)). `weave-record/2` has hybrid signatures; its trust comes from a policy file, apart from the registry here ([ADR 0015](../docs/adr/0015-weave-record-2.md)).

There is no certificate authority, no online status and no key establishment.
