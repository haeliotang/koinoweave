<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Report on the change to post-quantum signatures

From generation 0.1 (commit `33c8d7c`) to generation 0.2 (branch `crypto/pq-agility`). Written by its producers. It is not an independent audit and claims no certification.
Structure: [`CRYPTO-ARCHITECTURE.md`](CRYPTO-ARCHITECTURE.md). Reasons: [ADR 0009](../docs/adr/0009-post-quantum-composite-signatures.md) to [0011](../docs/adr/0011-weave-boundary-for-generation-0.2.md).

## Coverage in short

| Property | State |
|---|---|
| **Authentication** of KW artifacts (capabilities, receipts, witness statements, identity records, checkpoints, bindings) | hybrid: ML-DSA and a classical algorithm, both must verify. Recovery: hash-based SLH-DSA |
| **Authentication** of weave records, grants and key declarations | **stays classical**, Ed25519. A binding ties the key to an identity but does not repair these signatures |
| **Confidentiality** between devices | **none, before and after.** Bundles, frames and QR lines are readable |
| **Key establishment** | **does not exist.** No KEM, no key exchange, no network code |
| **Confidentiality** at rest | secret keys only, symmetric with 256-bit keys. The rest of the database is not encrypted |

**Harvest now, decrypt later.** Nothing is sent encrypted, so there is no recorded ciphertext that a quantum computer could open later; the artifacts are readable today. The recovery file is encrypted symmetrically; if a copy is taken,
its passphrase is the weak point, not a quantum computer. A future encryption to a recipient would create this risk, so it has to start with a standardized hybrid KEM and its own ADR.

**Forge later.** Public keys are handed around. Whoever breaks Ed25519 later can forge weave records and artifacts of 0.1, also with old dates. KW artifacts of 0.2 need a break of both halves.

## Algorithms

| Algorithm | Change | Standard | Library, version | Reason |
|---|---|---|---|---|
| Ed25519 alone for KW artifacts | **removed** | RFC 8032 | - | not resistant to a quantum computer |
| `id-MLDSA87-ECDSA-P384-SHA512` | **new**, default | RFC 10073; FIPS 204, FIPS 186-5 | `aws-lc-rs` 1.20.0 | a flaw in one half is not enough to forge; larger parameters |
| `id-MLDSA65-Ed25519-SHA512` | **new**, allowed | RFC 10073; FIPS 204, RFC 8032 | `aws-lc-rs` 1.20.0 | smaller, another classical half |
| `SLH-DSA-SHA2-192s` | **new**, recovery only | FIPS 205 | `slh-dsa` 0.2.0 | rests on hash functions, not on lattices or curves |
| Argon2id | **new**, recovery file | RFC 9106 | `argon2` 0.6.0 | the recovery key leaves the device under a passphrase |
| Ed25519 for `weave-record/1` | kept, own key and types | RFC 8032 | `aws-lc-rs`, before `ed25519-dalek` | the external format accepts nothing else |
| SHA-256 | kept, new domains | FIPS 180-4 | `sha2` 0.10.9 and 0.11.3 | enough collision strength |
| XChaCha20-Poly1305 | kept, format `KWS2` binds more | RFC 8439, draft-irtf-cfrg-xchacha-03 | `chacha20poly1305` 0.10.1 | 256-bit key |
| System randomness | kept, one entry point | platform | `getrandom` 0.4.3 | an error instead of a panic |

SHA-512, SHA-384, SHAKE, HMAC and BLAKE2b are used only inside the algorithms above. No own combiner, primitive or key derivation was written.

## Cryptographic dependencies

[`CRYPTO-INVENTORY.json`](CRYPTO-INVENTORY.json) is the checked list; a new package fails `crypto-inventory` until it is entered. State of this report:

| Use | Packages |
|---|---|
| Production, called by our crates | `argon2` 0.6.0, `aws-lc-rs` 1.20.0, `blake2` 0.11.0 (only to wipe hash states), `chacha20poly1305` 0.10.1, `getrandom` 0.4.3, `hmac` 0.13.0 (only to wipe), `sha2` 0.10.9 and 0.11.3, `slh-dsa` 0.2.0, `zeroize` 1.9.1, `crc32fast` 1.5.4 (not cryptographic) |
| Production, the external weave verifier | `hyphaweave-verify` 1.0.2 at a pinned commit |
| Production, below these | `aead` 0.5.2, `aws-lc-sys` 0.48.0, `base16ct` 1.0.0, `base64ct` 1.8.3, `block-buffer` 0.10.4 and 0.12.1, `chacha20` 0.9.1, `cipher` 0.4.4, `cmov` 0.5.4, `const-oid` 0.10.3, `cpubits` 0.1.1, `cpufeatures` 0.2.17 and 0.3.1, `crypto-bigint` 0.7.11, `crypto-common` 0.1.7 and 0.2.2, `crypto-primes` 0.7.2, `ctutils` 0.4.8, `curve25519-dalek` 5.1.0, `der` 0.8.3, `digest` 0.10.7 and 0.11.3, `ecdsa` 0.17.1, `elliptic-curve` 0.14.3, `ff` 0.14.0, `fiat-crypto` 0.3.0, `generic-array` 0.14.7, `group` 0.14.0, `hybrid-array` 0.4.15, `inout` 0.1.4, `keccak` 0.2.2, `libsqlite3-sys` 0.39.1, `opaque-debug` 0.3.1, `p256` 0.14.0, `p384` 0.14.0, `pem-rfc7468` 1.0.0, `pkcs1` 0.8.0, `pkcs8` 0.11.0, `poly1305` 0.8.0, `primefield` 0.14.0, `primeorder` 0.14.0, `rand_core` 0.10.1, `rfc6979` 0.6.0, `rsa` 0.10.0, `sec1` 0.8.1, `shake` 0.1.0, `signature` 3.0.0, `spki` 0.8.1, `sponge-cursor` 0.1.0, `subtle` 2.6.1, `universal-hash` 0.5.1, `wnaf` 0.14.1 |
| Build only | `curve25519-dalek-derive` 0.1.1, `zeroize_derive` 1.5.0 |
| Tests only, Rust | `ed25519-dalek` 3.0.0, `fips205` 0.5.0, `ml-dsa` 0.1.3, and below them `ed25519` 3.0.0, `fastrand` 2.5.0, `getrandom` 0.2.17, `keccak` 0.1.6, `module-lattice` 0.2.7, `rand_core` 0.6.4, `sha3` 0.10.9. `p384` and `curve25519-dalek` also serve as second implementation |
| Tests only, Python | `cryptography` 51.0.1, `pycryptodome` 4.8.0 |
| Locked, not built | `password-hash` 0.6.1, `phc` 0.6.1, `serdect` 0.4.3 |

AWS-LC is the ordinary build, not the FIPS module. The bundled source is forced by `.cargo/config.toml` and checked by the test `the_pinned_source_is_linked`.

## Changed code

| Where | What |
|---|---|
| `crates/kw-crypto` | new; the only crate that calls primitives |
| `crates/kw-contract` | strict JSON, suites, identity records, registry, checkpoints, binding, recovery file |
| `crates/kw-storage` | schema 6, `KWS2`, KEK files, creation and opening |
| `crates/kw-kernel` | one `authorize`; creation, rotation, recovery; replay of every row |
| `crates/kw-ledger`, `crates/kw-settlement`, `crates/kw-transport` | event ids bound to their position; reconciliation; bounded reassembly |
| `crates/kw-bridge-weave`, `crates/kw-weave-intake` | separate WR key, sidecar, issuer directory, repeatable derivation |
| `apps/kw-cli`, `apps/koinod`, `crates/kw-ffi` | explicit creation, identity commands, new output formats |
| `tools/pyvalidator_v2`, `fixtures/contract-0.2`, `specs` | second implementation, corpus, schemas |
| `scripts`, `.github/workflows/ci.yml`, `deny.toml` | gates, inventory, controls |

## Breaking changes

- Artifacts of 0.1 are refused: capabilities and receipts KW-1003, bundles KW-5007. There is no conversion.
- Databases with schema 1 to 5 are refused unchanged (KW-4002). There is no migration: create a new device and have capabilities issued again.
- A device needs `kw init` with a recovery file. Trust and peers are pinned by identity id with record files, not by key.
- Content digests leave out signature values. Key ids, event ids and hashes have new domains.
- Output formats: `kw-ffi-json` 0.2.0, `kw-audit-export/2`, `kw-traceweave-export/2`.
- `source.assurance` is mandatory; capabilities from a weave grant need an issuer trusted with `--accept-classical-provenance`.
- The issuer key file became a directory; `kw pubkey` and `kw dev keygen` became `kw identity show` and `kw dev identity`.

## Sizes

Bytes as exchanged and QR lines of 600 bytes, from [`measurements/2026-12.json`](measurements/2026-12.json).

| Artifact | 0.1, Ed25519 | ML-DSA-87 suite | ML-DSA-65 suite |
|---|---|---|---|
| Capability | 889 (2) | 7416 (13) | 5605 (10) |
| Receipt | 854 (2) | 7395 (13) | 5584 (10) |
| Receipt with two witnesses | 1157 (2) | 20476 (35) | 15043 (26) |
| Bundle with one receipt | not measured | 80031 (134) | 70901 (119) |
| Identity file | - | 32613 (55) | 29859 (50) |
| Checkpoint | - | 6916 (12) | 5105 (9) |
| Recovery file | - | 32959 (55) | 30205 (51) |

A bundle is large because it carries identity records; `genesis` and `recover` each have a recovery signature of 16224 bytes.

## Performance

Median of CPU time on one laptop (Apple M1 Pro, macOS, release build) with other programs running. No phone was measured. The code measured is `69c4c02` with changes that came in with `6fb27aa`; later changes are not in these numbers.

| Primitive, microseconds | Key generation | Sign | Verify |
|---|---|---|---|
| ML-DSA-87 suite | 136 | 300 | 224 |
| ML-DSA-65 suite | 37 | 114 | 60 |
| SLH-DSA-SHA2-192s | 43393 | 235562 | 188 |

| Device operation, milliseconds | ML-DSA-87 suite | ML-DSA-65 suite |
|---|---|---|
| Create a device | 615.98 | 589.08 |
| Import a capability | 2.2 | 1.67 |
| Prepare; commit | 2.92; 3.57 | 2.26; 2.65 |
| Rotate; recover | 10.67; 569.21 | 7.15; 555.97 |
| Commit with 1000 deliveries in the ledger; with 5000 | 63.45; 302.41 | 55.13; 276.99 |
| Replay with 1000 deliveries; with 5000 | 1101.77; 5689.81 | 681.62; 3604.23 |

The cost that matters is the length of the ledger, not the signature (R-46).

## External boundaries that stay classical

| Boundary | Why | Consequence |
|---|---|---|
| `weave-record/1` records, manifests, grants, declarations | the format accepts Ed25519 only and ignores larger values | the source of a derived capability can be forged by whoever breaks Ed25519: `CLASSICAL_ONLY`, R-10 |
| RSA and ECDSA time stamps in weave containers | checked by the external verifier | give no authority here |
| Downloads at build time | TLS and SSH of others | contents are pinned by hash or commit; Git commit ids are SHA-1 |

## Not implemented

Encryption to recipients, encryption of the whole database, network transport, anonymity, hardware key stores, signed releases, witness signing with a device key (R-34), a second recovery suite (R-02), an operational suite without ML-DSA (R-01).

## What generation 0.1 keeps

Its specifications, schemas, fixtures, evidence, strategy documents and the texts of ADR 0001 to 0008 stay unchanged, protected by `security/frozen-corpora.sha256` and `security/frozen-documents.sha256`. Its Python validator still checks its corpus
(gate `validator-0.1`). The weave samples j1 and j2 stay as history. No program accepts artifacts of 0.1 any more, and none of its sign-offs says anything about 0.2.
