<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Signatures and suites 0.2

## 1. Suites

A suite id is an exact, case-sensitive string. The set is closed; any other id is KW-8001.

| Suite id | Public key | Secret key | Signature | Use |
|---|---:|---:|---:|---|
| `id-MLDSA87-ECDSA-P384-SHA512` | 2592 + 97 = 2689 | 96 | 4627 + 8..104 = 4635..4731 | operational, preferred |
| `id-MLDSA65-Ed25519-SHA512` | 1952 + 32 = 1984 | 64 | 3309 + 64 = 3373 | operational, allowed |
| `SLH-DSA-SHA2-192s` | 48 | 96 | 16224 | recovery key only |

Sizes are bytes. The first two are *composite* suites: the ML-DSA half always comes first and has the
fixed length shown, the traditional half is the rest. Suite metadata is never taken from the message to
select a verification key: the key and its suite come from the local registry (`validation-0.2.md`, P9).

## 2. Purposes and contexts

| Purpose (JSON name) | Context bytes | Length |
|---|---|---:|
| `capability-issue` | `koinoweave/2/capability-issue` | 29 |
| `receipt-execute` | `koinoweave/2/receipt-execute` | 28 |
| `receipt-witness` | `koinoweave/2/receipt-witness` | 28 |
| `identity-control` | `koinoweave/2/identity-control` | 29 |
| `identity-proof-of-possession` | `koinoweave/2/identity-proof-of-possession` | 41 |
| `identity-recovery` | `koinoweave/2/identity-recovery` | 30 |
| `ledger-checkpoint` | `koinoweave/2/ledger-checkpoint` | 30 |
| `interop-key-binding` | `koinoweave/2/interop-key-binding` | 32 |

The purpose is implied by the place of the signature in the artifact. Only KW-004 writes it out.

## 3. Composite signing and verification (RFC 10073)

For message `M` (always the KW-CJ bytes named by the artifact document) and context `ctx`:

```
M' = "CompositeAlgorithmSignatures2025" || Label || byte(len(ctx)) || ctx || SHA-512(M)
```

| Suite | Label |
|---|---|
| `id-MLDSA87-ECDSA-P384-SHA512` | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` |
| `id-MLDSA65-Ed25519-SHA512` | `COMPSIG-MLDSA65-Ed25519-SHA512` |

- ML-DSA half: pure ML-DSA (FIPS 204, external interface, not HashML-DSA) over `M'` with ML-DSA context = `Label`.
- ECDSA half: P-384 with SHA-384 over `M'`, encoded as DER `Ecdsa-Sig-Value`.
- Ed25519 half: pure Ed25519 (RFC 8032) over `M'`.
- Signature = ML-DSA signature || traditional signature. Signing is hedged; equal inputs give different bytes.

Verification succeeds only if the total length is in the range of section 1 and **both** halves verify over
the same `M'`. The traditional half is taken at the exact offset after the ML-DSA length. In addition:

- ECDSA: the bytes MUST equal the DER re-encoding of the decoded `(r, s)` (so no trailing bytes, no
  non-minimal length or integer) and `1 <= r, s < n`. A high `s` is accepted.
- Ed25519: `R` (first 32 bytes) MUST pass the encoding rule of section 5, `S < L`, then the cofactorless
  equation is checked.

`SLH-DSA-SHA2-192s`: pure SLH-DSA (FIPS 205, external interface) over `M` itself with FIPS context = `ctx`.

Every failure of any kind is KW-1005. A verifier MUST NOT say which half failed as a distinct result.
Signature bytes are malleable and MUST NOT be used as, or enter, any identifier.

## 4. Keys in JSON and key ids

A public key is exactly `{"suite": <suite id>, "public_key": <base64>}`. An `epoch`, where a record has one,
is a sibling member of the member holding the key, never inside this object.

```
key_id = "kwk2-" + lowercase hex( SHA-256( "koinoweave/2/key-id\n" || suite id || "\n" || public key bytes ) )
component digest = SHA-256( "koinoweave/2/key-component\n" || component public key bytes )
```

A composite key has two component digests (ML-DSA half, traditional half); an SLH-DSA key has one (all 48 bytes).
Component digests are local and never on the wire.

## 5. Public key construction

Performed by the implementation before any library call. Violation = KW-8003.

- Total length exactly as in section 1.
- P-384 half: 97 bytes, first byte 0x04, the point is on the curve. Compressed, hybrid (0x06/0x07) and SPKI
  forms are refused.
- Ed25519 half passes the **Ed25519 encoding rule**: copy the 32 bytes and clear bit 7 of byte 31. Refuse if the
  result, read as a little-endian integer, is >= 2^255 - 19, or if the result equals one of (hex)
  - `0000000000000000000000000000000000000000000000000000000000000000`
  - `0100000000000000000000000000000000000000000000000000000000000000`
  - `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`
  - `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05`
  - `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a`

  Bytes that pass but are not a curve point are not refused here; no signature verifies under them (KW-1005).
- ML-DSA and SLH-DSA halves: length only.

The key belongs to an unknown suite: KW-8001, checked before the bytes are looked at.

## 6. Secret key encodings

One encoding per suite; anything else is KW-8006.

- `id-MLDSA65-Ed25519-SHA512`: ML-DSA seed (32) || Ed25519 seed (32).
- `id-MLDSA87-ECDSA-P384-SHA512`: ML-DSA seed (32) || `30 3e 02 01 01 04 30` || scalar, 48 bytes big-endian, in
  `1..n-1` || `a0 07 06 05 2b 81 04 00 22`. There is no `publicKey` field.
- `SLH-DSA-SHA2-192s`: `SK.seed || SK.prf || PK.seed || PK.root`, 24 bytes each. On import `PK.root` is recomputed
  from the first 72 bytes and compared.

The components of a composite key are generated together and are never reused in another key.

## 7. Policy

A policy maps (suite, purpose) to a status; a pair not listed is `Forbidden`.

| Status | Sign | `New` | `History` | `VouchedHistory` |
|---|---|---|---|---|
| `Preferred`, `Allowed` | yes | yes | yes | yes |
| `HistoryOnly` | KW-8002 | KW-8002 | yes | yes |
| `Forbidden` | KW-8002 | KW-8002 | KW-8002 | only if the built-in status is not `Forbidden` |

`VouchedHistory` is further limited to the purposes `identity-control`, `identity-proof-of-possession` and
`identity-recovery`; for any other purpose it is KW-8002. So it ignores tightenings only, and a composite key can
never act as recovery key, nor `SLH-DSA-SHA2-192s` as anything else.

Built-in 0.2 policy: `id-MLDSA87-ECDSA-P384-SHA512` is `Preferred` and `id-MLDSA65-Ed25519-SHA512` is `Allowed`
for every purpose except `identity-recovery`; `SLH-DSA-SHA2-192s` is `Preferred` for `identity-recovery` only;
every other pair is `Forbidden`. A device may add tightenings that only lower a status. A released build MUST
NOT set to `Forbidden` a pair that a released build could sign with.

The usage names the *effect* of a check, not the origin of the bytes:

- `History`: ledger replay, audit display or export of an accepted artifact, reconciliation of accepted
  receipts. It MUST NOT grant, restore or consume authority. Replay uses the built-in policy plus the tightening
  events that precede the artifact's own event.
- `VouchedHistory`: only signatures of identity records that are ancestors of a valid recovery-signed record
  (`kw-004-identity-0.2.md`, section 4).
- `New`: everything else, including re-evaluation, prepare, commit and checking an exported checkpoint, even when
  the bytes come from the local store.

## 8. Test values

Hash inputs only; the 48-byte key `00 01 .. 2f` is not a real key.

| Input | Result |
|---|---|
| `key_id` of suite `SLH-DSA-SHA2-192s`, bytes `00..2f` (`AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v`) | `kwk2-2ecea5365041c6f35cf40f657fe95985ee48dfb712880d33316e53e7d15f2f41` |
| component digest of the same 48 bytes | `99da191a153e2dc1ea7d207ec816e6bb50efdcff22ac0c85b0c9b6c3547013d4` |
| SHA-256 of `M'` for `M` = `{"a":1}`, purpose `capability-issue`, `id-MLDSA87-ECDSA-P384-SHA512` (`M'` is 159 bytes) | `27e9fb5b685812e7e742949d72c20b19e9081432e951dbe364d7359a66e6cd0d` |
| the same with `id-MLDSA65-Ed25519-SHA512` (156 bytes) | `992f0660c0ddce5e36dab9b0cfd118e819b1d6bff97bf6bd0cd166ed7ab97333` |

Signature correctness is tested with the official RFC 10073, ACVP and Wycheproof vectors, not with these.
