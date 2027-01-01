<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: Apache-2.0
-->

# kw-crypto

The only Koinoweave crate that uses cryptographic primitives. Normative text: `security/DESIGN.md` section 2 and
`docs/protocols/signatures-0.2.md`. Principles and known limits: `docs/adr/0012-engineering-principles-for-cryptography.md`.
It has no FIPS certification and no independent audit.

The lists below come from an experiment on 2026-12-27 (ADR 0012) and a search of the code. Search again before you rely on them.

## Which change is it?

Commands are shown without all their required options (`--accept-until`, `--confirm`, `--recovery-file`, `--recovery-out` and others); `--help` of each lists them.

| Goal | Way |
|---|---|
| A device stops using a suite today | `kw identity rotate --suite T` first, then `kw crypto-policy forbid --suite S`. After `forbid` only `kw identity recover` with another suite (`--suite T`) is left; use the reason `algorithm-failure` |
| Another library for the same algorithm | *Replace an implementation* |
| Another algorithm | *Add a suite*, then *Retire a suite*. Never change what an existing suite id means |
| Another hash, AEAD or KDF | a new version of each format that names it, see *Fixed outside this crate* |

## Replace an implementation

1. `src/backend.rs` for ML-DSA, ECDSA and Ed25519 (`Backend`, `AwsLc`), `src/slh.rs` for SLH-DSA, `src/weave.rs` for plain Ed25519, `src/weave2.rs` for the statement of `weave-record/2`, `src/rng.rs`, `src/aead.rs`, `src/kdf.rs`. Encodings, sizes and codes must not change.
2. Keep our own checks in `src/encoding.rs` and `src/composite.rs`; library parsers are more lenient.
3. The second code base (`src/tests/rustcrypto.rs`) must stay independent: not the same origin as the new library.
4. `Cargo.toml` (exact version, features for zeroizing), `tests/dependencies.rs`, `.cargo/config.toml` if the library has a system variant, `security/CRYPTO-INVENTORY.json`, `deny.toml`.
5. All official vectors, `tests/stack_residue.rs`, and the entropy failure behaviour in `security/RESIDUAL-RISKS.md`.

## Add a suite

Needs an ADR, a published standard with official vectors, and a new protocol version, because the set of suites is part of it.

**Production code.** With components already present it is these three files:

| File | What | Found by the compiler |
|---|---|---|
| `src/suite.rs` | variant, id, three sizes, `composite()` | yes |
| `src/suite.rs` | `Suite::ALL` | **no**; without it the id is unknown (KW-8001) |
| `src/policy.rs` | `builtin_status`, length of `Document::suites` | yes |
| `src/composite.rs` | variant, label, components, lengths | yes |

A new component also needs `src/backend.rs`, the rules in `src/encoding.rs`, `src/key.rs` (generation) and `Cargo.toml`.

**Tests here.** `src/tests/mod.rs` (`COMPOSITES`, the hand-written secret; **the list is not found by the compiler**), `src/tests/rustcrypto.rs` for a new component,
`src/tests/vectors.rs` and `tests/vectors/` (official vectors), `tests/public_api.rs` (literal tables and counts).

**Generated and listed.** `security/crypto-policy.json` (`cargo run -p kw-crypto --example write_policy`), `security/CRYPTO-INVENTORY.json`, `Cargo.lock` and `REUSE.toml` if packages or vectors are new.

**Python validator.** `tools/pyvalidator_v2/crypto.py`: `SIZES`, `COMPOSITES`, `COMPOSITE`, `_builtin_status`, and the branches in `_mldsa_verify`, `raw_verify`, `PublicKey.build` and `SecretKey`.
Some of them compare with one suite and treat every other as ML-DSA-65 or Ed25519, so a forgotten one is **not** an error. Also `corpus_tools.py` (`composite`) and `generate_corpus.py`.

**Specifications.** `docs/protocols/signatures-0.2.md` and `validation-0.2.md` as a new version, `security/DESIGN.md`, and a new fixture corpus. `fixtures/contract-0.2` is not regenerated without a ruling.

**Limits it must fit.** A larger suite changes schemas and constants in `kw-contract`:

| Limit | Where |
|---|---|
| signature value 21632 base64 characters (16224 bytes) | `kw-contract/src/keys.rs`, the 0.2 schemas of KW-001, KW-002, KW-004, KW-005 and the interop binding |
| public key 4096 base64 characters (3072 bytes) | `kw-contract/src/identity.rs`, KW-004 schema |
| identity record 64 KiB, artifact 256 KiB, bundle 1 MiB | `kw-contract/src/util.rs`, `kw-transport` |

No other crate needs a change unless the default changes.

**Change the default suite.** It is written in four places: `DeviceOptions::default` in `kw-kernel/src/identity.rs`, two `default_value`s in `apps/kw-cli/src/args.rs`, and `issuer init` in `apps/kw-cli/src/weave.rs`
(plus its help text). `scripts/check_ffi_library.py` and the test `a_device_with_the_default_suite_works` expect it.

## Retire a suite

A build that sets a suite to `HistoryOnly` still replays ledgers that hold it: recorded artifacts and identity records are judged under `Usage::History`. The test `a_ledger_replays_after_its_suite_was_retired`
in `kw-kernel` simulates such a build. Repeat the drill with real binaries before a release that retires a suite.

This works for one parameter set or one classical half. Both operational suites contain ML-DSA; if ML-DSA itself fails, first *Add a suite*.

1. Publish a build in which another suite is `Preferred` and the default. Operators run `kw identity rotate --suite T`; peers import the new records. Issuers reissue capabilities.
2. Announce the date. After it, artifacts of the old suite are refused as new, also those already on their way.
3. Next build: `HistoryOnly` in `builtin_status`. Never `Forbidden` for a pair that a released build could sign with, and never remove the enum variant: history needs both.
4. Regenerate the policy file; update the inventory, `tools/pyvalidator_v2/crypto.py` (`_builtin_status`), the specification and a new fixture corpus: samples of the old suite are no longer valid as new.
5. Who missed step 1 runs `kw identity recover --reason algorithm-failure --suite T`. An identity without a recovery file is lost for new use.

If the suite is broken, skip the waiting: operators use `recover`, not `rotate`, because a forger can also sign a `rotate`.

## Fixed outside this crate

| What | Where |
|---|---|
| Recovery suite `SLH-DSA-SHA2-192s` | `kw-contract/src/identity.rs`, `kw-contract/src/recovery.rs` (also the ciphertext length), `kw-kernel/src/rekey.rs`, `apps/kw-cli/src/identity.rs`, schema `kw-recovery-key/1` |
| Default suite | the four places above |
| SHA-256 | `kw-contract/src/canonical.rs`, `kw-ledger`, `kw-settlement`, `kw-identity`, `kw-transport`, `kw-bridge-weave`, `kw-weave-intake` |
| XChaCha20-Poly1305, Argon2id | formats `KWS2` (`kw-storage/src/keystore.rs`), `kw-recovery-key/1` (`kw-contract/src/recovery.rs`) and `kw-weave-recovery-key/1` (`kw-weave-intake/src/v2/recovery.rs`) |
| Ed25519 of `weave-record/1` | external format: `kw-bridge-weave`, `kw-weave-intake`, `kw-contract/src/interop.rs`, through `kw_crypto::weave` |
| Suites, SHA-384 and empty composite context of `weave-record/2` | external format: `kw-bridge-weave/src/v2`, `kw-weave-intake/src/v2`, through `kw_crypto::weave2` |
| The smaller operational suite | `scripts/demo_offline_handoff.sh`, `scripts/check_ffi_readonly_equivalence.py`, a `SUITE` constant in the test support of most crates |
