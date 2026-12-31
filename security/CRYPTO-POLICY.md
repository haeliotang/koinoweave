<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Cryptographic policy

Which suite may be used for what. The table is code (`crates/kw-crypto/src/policy.rs`); [`crypto-policy.json`](crypto-policy.json) is generated from it, and the test `committed_policy_file_is_current` fails if they differ.
Normative text: [`DESIGN.md`](DESIGN.md) section 2 and [`docs/protocols/signatures-0.2.md`](../docs/protocols/signatures-0.2.md) section 7. Format `kw-crypto-policy/1`.

## Statuses

What a status permits. A pair that is not listed is *Forbidden*. "No" is KW-8002.

| Status | Sign | `New` | `History` |
|---|---|---|---|
| Preferred, Allowed | yes | yes | yes |
| HistoryOnly | no | no | yes |
| Forbidden | no | no | no |

Preferred and Allowed permit the same; Preferred marks the recommended one.

## Usages

A usage names the effect of a check, not where the bytes come from. Every call of `verify` states one.

| Usage | For | Limit |
|---|---|---|
| `New` | everything else, also stored bytes that are used again: import, recheck, prepare, commit, an exported checkpoint | |
| `History` | replay, showing or exporting an accepted artifact, reconciling accepted receipts | never grants, restores or uses authority |
| `VouchedHistory` | identity records that are ancestors of a valid recovery-signed record | only purposes that sign identity records, and only pairs that are not Forbidden in the built-in table; ignores local tightening |

When in doubt it is `New`.

## Built-in table

| Purpose | `id-MLDSA87-ECDSA-P384-SHA512` | `id-MLDSA65-Ed25519-SHA512` | `SLH-DSA-SHA2-192s` | `VouchedHistory` |
|---|---|---|---|---|
| `capability-issue` | Preferred | Allowed | Forbidden | no |
| `receipt-execute` | Preferred | Allowed | Forbidden | no |
| `receipt-witness` | Preferred | Allowed | Forbidden | no |
| `identity-control` | Preferred | Allowed | Forbidden | the two composite suites |
| `identity-proof-of-possession` | Preferred | Allowed | Forbidden | the two composite suites |
| `identity-recovery` | Forbidden | Forbidden | Preferred | `SLH-DSA-SHA2-192s` |
| `ledger-checkpoint` | Preferred | Allowed | Forbidden | no |
| `interop-key-binding` | Preferred | Allowed | Forbidden | no |

So a lattice or curve key never acts as recovery key, and a recovery key never signs anything but identity records.

A key can be limited further: its identity record lists the purposes it may serve. Another purpose is KW-8011.

## Local tightening

`kw crypto-policy forbid --suite S [--purpose P] [--history-only] --confirm` lowers a status on one device. `kw crypto-policy show` prints the result.

- It only lowers. There is no command to relax it, and a request to raise a status changes nothing.
- It is an event in the ledger. Replay judges an artifact with the tightenings that came before it, so tightening does not break earlier history.
- Forbidding the suite of the device's own key stops its signatures. Move first (`kw identity rotate --suite T`), then forbid. After it only `kw identity recover` with another suite (`--suite T`) helps; use the reason `algorithm-failure`.
- Forbidding the recovery suite makes recovery and pinning of new identities impossible here. It needs `--give-up-recovery`.
- It says nothing to other devices, and `recover --new-device` starts with the built-in table (R-25).
- Export a new checkpoint first: an older one signed under the forbidden suite cannot be judged afterwards and gives `NOT_VERIFIABLE` (R-42).

## Changing the built-in table

1. Never set a pair to Forbidden that a released build could sign with; the lowest is HistoryOnly. Otherwise ledgers stop replaying.
2. A new suite needs an ADR, a published standard with official vectors, and a new protocol version.
3. Follow [`crates/kw-crypto/README.md`](../crates/kw-crypto/README.md) (*Add a suite*, *Retire a suite*), regenerate the file with `cargo run -p kw-crypto --example write_policy`, and update `security/CRYPTO-INVENTORY.json`,
   `tools/pyvalidator_v2/crypto.py` and this table.
4. Run `scripts/run_checks.sh crypto-inventory crypto-inventory-controls validator-0.2 vectors-0.2` with the tests.

## What is refused

| Input | Code |
|---|---|
| a suite id outside the closed set | KW-8001 |
| a known suite that the policy does not permit for this purpose and usage | KW-8002 |
| a public key of another length or form, such as a compressed P-384 point or a small-order Ed25519 key | KW-8003 |
| a key id or suite that is not the registered key of that identity and epoch | KW-8004 |
| a purpose the key's record does not list | KW-8011 |
| one half missing, changed or exchanged; another length; any failed verification | KW-1005 |
| an artifact of generation 0.1 | KW-1003 |

Single algorithms (ML-DSA, ECDSA or Ed25519 alone) are not suites, so no KW artifact can use one. Ed25519 alone exists only in `kw_crypto::weave`, outside this policy, for the external `weave-record/1` format.

## Outside the table

Fixed by format versions, not by policy (R-04): SHA-256, XChaCha20-Poly1305 (`KWS2`, `kw-recovery-key/1`) and Argon2id (accepted when read: 64 to 512 MiB, 3 to 8 passes, 1 to 4 lanes; written: 64 MiB, 3, 4).

Key establishment is reserved: none is implemented, and a future one starts with a standardized hybrid KEM and its own ADR.
