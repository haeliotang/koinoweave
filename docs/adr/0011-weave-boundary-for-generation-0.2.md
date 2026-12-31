<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR 0011 — weave boundary for generation 0.2

**Status:** Proposed; implemented on branch `crypto/pq-agility`, not accepted by the maintainer. **Date:** v0.2 — 2026-12-26. Non-normative with respect to the Hyphaweave specification. The texts of ADR 0006, 0007 and
0008 are not edited; this ADR supersedes the parts named below. Everything else in them stands.

## Context

`weave-record/1` accepts only Ed25519 signatures and ignores other signature values above 2048 bytes, so composite signatures cannot be used there. In 0.1 the device's
one Ed25519 key signs both receipts and weave records. Hedged signatures (ADR 0009) break the parts of ADR 0007 that rely on signing twice giving equal bytes, and key epochs (ADR 0010) break those that
use a key id as the issuer. The audit also found that an unverifiable revocation was skipped and that a revoked human key did not stop derivation.

## Decisions

1. **Exception.** Weave records stay Ed25519. The key (*WR key*) is separate from every KW key and is bound to the KW identity by a composite signature (`docs/protocols/interop-key-binding-0.2.md`). Capabilities
   derived from a grant carry `assurance: CLASSICAL_ONLY`; an issuer must be trusted with an explicit flag for that.
2. **Sidecar.** Each container part has a `<name>.koinoweave-interop-binding.json` beside it. It is outside the manifest; containers stay valid without it.
3. **Lifecycle.** `rotate` keeps the WR key, so `origin.instance`, chain, salts and owner co-signature continue. `recover` for `key-compromise` or `device-loss` makes a new one; exports are refused (KWW-1002) until
   `kw weave owner cosign --replace`. `algorithm-failure` keeps it.
4. **Issuer directory** (0700, files 0600): `gen-<n>/` with `identity.json`, `kw.key`, `wr.key`, `binding.json` for each generation, and a symlink `current` to the one in force; created as a temporary directory and renamed. `kw weave issuer init --out D --label L --recovery-out F --accept-classical-provenance
   [--adopt-wr-key F] [--adopt D]`. `--adopt` finishes an interrupted init from the persisted files and never signs again. A revoked trust record is never re-created.
5. **Derivation is re-runnable without deterministic signatures.** `envelope_id` = UUIDv4 form (first 16 bytes, version and variant bits set) of SHA-256(`koinoweave weave grant derive/2\n` || grant digest || `\n` || issuer `identity_id`), digest and id in text form.
   Absent in the store: sign, import, write `--out` from the stored envelope. Present: never sign; `authority.issuer_id`, `source.record_digest` and `capability` must match the values computed now (KWW-3014); finish with the stored envelope. An existing `--out`
   is accepted only if equal to the bytes written from the stored envelope.
6. **Check 14 (KWW-3019)**, right after check 13. For every `weave.key.revoked` in any accepted import whose `body.key` is the grant's `actor.key`: reason `key-compromise` always refuses; `retired` or `other` refuses when the grant's `recorded_at` >=
   `effective_at` (H1 9.4). A revocation that cannot be read or verified now refuses and names the import; if its key cannot be determined it refuses every grant. A readable revocation of another key has no effect.
7. **Check 4** refuses (KWW-3005) also when an indexed revocation of this grant cannot be verified now.
8. **Export splits by bytes too**: a part closes before its record files exceed 48 MiB.

## Superseded text

| ADR | Part | Replaced by |
|---|---|---|
| 0006 | "Record kinds": body objects are the complete 0.1 KW-001 and KW-002 objects; "sealed device key" row | the 0.2 objects; the WR key |
| 0006 | "Envelope choices", `origin.instance` and `actor` as the device key id | the WR key id |
| 0006 | "Keys and trust", first bullet (the device key is the Koinoweave key and signs records) and third bullet (export uses the sealed device key) | decisions 1 and 3 |
| 0006 | "Container and chain", split by count only | decision 8 |
| 0006 | "v2/v3 migration notes" (older databases migrate forward) | storage v6 refuses older schemas |
| 0007 | "Two kinds of trust", item 2 (issuer keys, `trusted_issuers`) | identities pinned by id (ADR 0010) |
| 0007 | "Grant view and issuer", `issuer init`, single key file, `--adopt` on a key, byte-identical declaration | decision 4 |
| 0007 | Checks 4, 6 and 10 as far as they skip an unverifiable revocation, use an issuer key id, or refuse every second run | decisions 5 and 7; check 6 requires grantee key = bound WR key, a verifying binding, and a trusted ACTIVE identity; check 10 still refuses once the derivation is recorded |
| 0007 | Envelope table: `version`, `envelope_id`, `authority`; "The envelope is signed …" with its fault points | 0.2 envelope; decision 5 |
| 0007 | "The window …": a registration's start is ignored | operator-set bounds are enforced; `issuer init` sets none, so a fresh issuer still works |
| 0007 | "Error codes" | plus KWW-3019 |
| 0007 | "J1 regression guarantee" | not claimed for 0.2; j1 and j2 samples stay as frozen history, new samples are j3 |
| 0007 | "Known limits": issuer key cannot be rotated or revoked | ADR 0010 |
| 0008 | none; its order "check 13 before check 2" stays, check 14 follows 13 | |

## Consequences

- The weave boundary remains classical. A quantum attacker can forge weave records and grants, and through a grant the *source* of a capability. The binding lets a KW verifier tie a WR key to an
  identity; it does not repair the record signatures. Recorded in `security/RESIDUAL-RISKS.md`.
- An `envelope_id` can be computed before the envelope exists. It is unique only for its issuer, so nobody else can block the derived capability by using it first. If an export holds two artifacts with
  one id, the later one gets an opaque record id.
- `weave-record/1` verifiers need no change and see an ordinary Ed25519 container.
- **Evidence does not carry over.** Sign-offs, review results, vector runs and acceptance records for J1a, J2b and ADR 0008 were made for the 0.1 artifacts and keys. They remain as history and
  do not cover this boundary; it needs its own tests, review and acceptance records.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Put composite signatures into `weave-record/1` | Outside the format; values above 2048 bytes are ignored |
| Keep one key for both formats | Cross-protocol use of a key; a break of Ed25519 would reach KW artifacts |
| Put the binding into the container | Changes manifests and record kinds other projects verify |
| Deterministic signing for `derive` | Gives up hedging for a convenience; reruns can use the stored envelope |
| Refuse every grant of any revoked human key | Stricter than H1 9.4; drops grants made before a routine retirement |

## References

- `security/DESIGN.md` section 7; ADR 0006, 0007, 0008, 0009, 0010.
