<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Interop key binding 0.2.0

Schema `specs/kw-interop-key-binding/0.2.0/schema.json`. `weave-record/1` allows only Ed25519 (exception D8). This statement binds such a *WR key* to a Koinoweave identity by a
composite signature. The WR key never signs a KW artifact, and a KW key never signs a weave record. The binding does not make weave records quantum-resistant.

| Member | Meaning |
|---|---|
| `protocol`, `version` | `kw-interop-key-binding`, `0.2.0` |
| `identity_id` | the binding identity; MUST equal `signature.identity_id` (KW-1211) |
| `role` | `device` or `issuer` |
| `wr_key_id` | `ed25519:` + lowercase hex of the first 16 bytes of SHA-256(raw public key), as `weave-record/1` defines it |
| `wr_public_key` | base64 (standard, padded) of the 32 raw bytes |
| `issued_at` | timestamp, information only |
| `wr_proof` | base64 of the 64-byte Ed25519 signature by the WR key |
| `signature` | `{identity_id, key_epoch, key_id, suite, value}`, purpose `interop-key-binding` |

`wr_proof` signs `koinoweave/2/interop-key-binding\n` || KW-CJ(binding without `wr_proof` and `signature`). It is made first; `signature` covers it.

Checks after P1..P9 of `validation-0.2.md`, in order:

1. `wr_public_key` passes the Ed25519 encoding rule: KW-8003.
2. `wr_key_id` is the id of `wr_public_key`: KW-8004.
3. `wr_proof` verifies, with the Ed25519 rules of `signatures-0.2.md` section 3 but over the message itself: KW-1005.
4. Locally: the WR key is not bound to another identity: KW-8004. An identity may have several WR keys over time.

A binding is signed once, stored, and reused byte for byte. `rotate` keeps the WR key and adds a binding by the new epoch. `recover` for `key-compromise` or `device-loss` makes a new WR key and
binding; for `algorithm-failure` it keeps the WR key and adds a binding. A binding is current only if its signing key is `active` or `retired`, not `compromised`, and the identity is ACTIVE.

Test value for the id rule: public key bytes `00 01 .. 1f` give `ed25519:630dcd2966c4336691125448bbb25b4f`.

## Sidecar

For each exported container part `<name>` (directory or `.zip`) there is a file `<name>.koinoweave-interop-binding.json` beside it. It is the KW-CJ encoding of one **array**, without a trailing newline, at most 8 MiB:

1. the bindings of the exporting device and of every exported issuer declaration, sorted by (`role`, `wr_key_id`, `signature.key_epoch`);
2. then the KW-004 records needed to verify them (ancestry of each identity's head), sorted by (`identity_id`, `seq`, `record_digest`).

Elements are told apart by `protocol`; any other value is KW-1002. Strict JSON applies except that the top level is an array (anything else KW-1001). The file is durable before the container is renamed into place. An existing sidecar is accepted only if
byte-identical (KWW-1003). It is not part of the container manifest. A missing or failing sidecar gives binding status `NOT_ESTABLISHED`; it does not change the `weave-record/1` verdict, and its
records are never pinned or trusted because of it.
