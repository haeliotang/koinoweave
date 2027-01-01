<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave protocol 0.2 — cryptographic design (normative)

Revision 2, after a four-part design review. MUST/MUST NOT are requirements. Most have a test; principles checked by review only are named in ADR 0012.
Labels such as S-05, IDS-07, M-01, FI-08 refer to findings in `security/CRYPTO-AUDIT.md`.

## 1. Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | Composite signatures follow RFC 10073 byte for byte. No own combiner. | Standard with official vectors |
| D2 | Preferred suite `id-MLDSA87-ECDSA-P384-SHA512`; allowed suite `id-MLDSA65-Ed25519-SHA512` (smaller). Both halves must verify. | CNSA 2.0 names ML-DSA-87, and BSI and NSA advised in December 2026 to look at 256-bit curves first (what each said is in ADR 0009, *Context*); there are no users, so switching is cheapest now |
| D3 | Recovery root: pure SLH-DSA-SHA2-192s (FIPS 205) | Hash-based: its signature does not depend on lattices or curves. If both fail it can still end an identity for good; resuming needs a new operational suite |
| D4 | Production: `aws-lc-rs` =1.20.0 (non-FIPS build, `unstable` only for the ML-DSA context API) and RustCrypto `slh-dsa` =0.2.0. Independent check in Rust tests: `ml-dsa`, `p384`, `ed25519-dalek`, `fips205`. Independent check in Python: `cryptography` =51.0.1 (ML-DSA, ECDSA, Ed25519) and `pycryptodome` =4.8.0 for SLH-DSA-SHA2-192s only; pycryptodome's ML-DSA MUST NOT be used, it shares the mldsa-native origin with AWS-LC | Two independent code bases for each signature primitive. Argon2id and XChaCha20-Poly1305 have one in Rust, with published values, and Python as the second for the recovery file |
| D5 | SHA-256 for content ids and the ledger chain; XChaCha20-Poly1305 for sealing | Adequate symmetric/collision strength; replacing them adds nothing |
| D6 | No KEM. No key establishment, network code or recipient encryption exists. The policy reserves the rule: a future one MUST start with a standardized hybrid KEM | Scope honesty |
| D7 | Protocol 0.1 has no runtime path. Its specs, fixtures, evidence stay untouched; `fixtures/contract` is checked only by the unchanged Python 0.1 validator plus a committed SHA-256 manifest covering `fixtures/contract` and `fixtures/weave-record/{j1,j2,keys}`. The Rust 0.1 fixture test, the j2 byte-regeneration test and `KW_J2_WRITE_FIXTURES` are removed; `j2/received` stays as import input; new samples go to `fixtures/weave-record/j3` | No users; no dual debt |
| D8 | `weave-record/1` stays Ed25519 (external format; other signature values are capped at 2048 bytes and ignored). Its key is separate from every KW key and is bound to the KW identity by a composite signature | External limit, a recorded exception |
| D9 | `weave-record/2` uses the suites `id-MLDSA65-Ed25519-SHA512` and SLH-DSA-SHA2-192s through `kw_crypto::weave2`, with keys of its own. It is the only weave format that is written | ADR 0015 |

## 2. Crate `kw-crypto` (Apache-2.0, permissive closure)

Only kw-crypto may depend directly (outside dev-dependencies) on: aws-lc-rs, slh-dsa, ml-dsa, fips205, p384,
ed25519-dalek, curve25519-dalek, chacha20poly1305, argon2, getrandom, rand, rand_core. CI enforces it. `sha2` stays allowed elsewhere (no secrets).
`uuid` is used without `v4`; `kw_crypto::rng::uuid_v4() -> Result<String>` replaces `Uuid::new_v4()`.

**Suite** (closed enum; an unknown id is an error, no "other" variant). Literal ids on the wire:

| suite id | public | secret | signature |
|---|---|---|---|
| `id-MLDSA87-ECDSA-P384-SHA512` | 2689 | 96 | 4635..4731 |
| `id-MLDSA65-Ed25519-SHA512` | 1984 | 64 | 3373 |
| `SLH-DSA-SHA2-192s` | 48 | 96 | 16224 |

Composite: M' = `CompositeAlgorithmSignatures2025` || Label || byte(len(ctx)) || ctx || SHA-512(M); labels
`COMPSIG-MLDSA87-ECDSA-P384-SHA512`, `COMPSIG-MLDSA65-Ed25519-SHA512`; ML-DSA (pure) signs M' with ctx = Label; ECDSA P-384 uses SHA-384 over M'.
SLH-DSA is pure FIPS 205 with ctx = the purpose context.

**Purpose** (closed enum) and exact ASCII contexts: `koinoweave/2/capability-issue`, `koinoweave/2/receipt-execute`,
`koinoweave/2/receipt-witness`, `koinoweave/2/identity-control`, `koinoweave/2/identity-proof-of-possession`, `koinoweave/2/identity-recovery`,
`koinoweave/2/ledger-checkpoint`, `koinoweave/2/interop-key-binding`. The JSON name of a purpose is the part after the last `/`.

**PublicKey {suite, bytes}**: strict construction by kw-crypto itself (the backend parser is too lax), violation = KW-8003:
exact length; P-384 part 97 bytes, first byte 0x04, on the curve (compressed, hybrid, SPKI refused before the backend); Ed25519 part passes the encoding rule.
JSON form exactly `{"suite": id, "public_key": base64}`; `epoch` sits beside it where a record defines it.
`key_id` = `kwk2-` + 64 lower hex of SHA-256(`koinoweave/2/key-id\n` || suite id || `\n` || public key bytes).
`component_digests()` = SHA-256 of each half (domain `koinoweave/2/key-component\n`), used to detect component reuse.

*Ed25519 encoding rule* (public key, and R of every signature before verification; same in Rust and Python): clear bit 7 of byte 31, read
little-endian y; refuse if y >= 2^255-19 or the 32 bytes are one of
`0000000000000000000000000000000000000000000000000000000000000000`, `0100000000000000000000000000000000000000000000000000000000000000`,
`ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`, `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05`,
`c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a`. S < L; cofactorless verification.
*ECDSA rule*: DER byte-identical to its re-encoding, 1 <= r,s < n; high-s accepted. Signature bytes are never an identifier.
The trad half is taken at the exact offset after the fixed ML-DSA length. A bad signature of any kind is KW-1005.

**SecretKey**: no Clone, no Serialize, redacted Debug, zeroized; no library key type with Debug may be reachable.
`generate(suite)`, `to_secret_bytes() -> Zeroizing<Vec<u8>>`, `from_secret_bytes(suite, ..)` with one encoding per suite, else KW-8006:
- MLDSA65-Ed25519: ML-DSA seed(32) || Ed25519 seed(32).
- MLDSA87-P384: ML-DSA seed(32) || hex `303e0201010430` || 48-byte big-endian scalar || hex `a00706052b81040022`. kw-crypto writes and checks the fixed
  bytes itself; the backend exporter MUST NOT be used (it adds publicKey).
- SLH-DSA: SK.seed || SK.prf || PK.seed || PK.root; on import PK.root is recomputed and compared.
"Derive the public key" always means recomputation from the secret parts. Components are generated fresh and together; no API builds a key from an existing component.

**sign(&SecretKey, Purpose, msg, &Policy)**: hedged; **verify(&PublicKey, Purpose, msg, sig, &Policy, Usage)**.

**Usage** describes the effect of the check, not where the bytes come from.
- `History`: ONLY ledger replay, audit display/export of an accepted artifact, reconciliation of accepted receipts. MUST NOT grant, restore or consume authority.
- `VouchedHistory`: ONLY identity records that are ancestors of a valid recovery-signed record (section 3).
- `New`: everything else, also when bytes are read from the local store (import, re-evaluation, prepare, commit, exported checkpoint).

**Policy** `kw-crypto-policy/1`: status per (suite, purpose), default deny.

| status | sign | New | History | VouchedHistory |
|---|---|---|---|---|
| Preferred, Allowed | yes | yes | yes | yes |
| HistoryOnly | no | KW-8002 | yes | yes |
| Forbidden | no | KW-8002 | KW-8002 | only if the built-in status is not Forbidden |

Built in: MLDSA87-P384 Preferred and MLDSA65-Ed25519 Allowed for all purposes except identity-recovery; SLH-DSA Preferred only for identity-recovery;
all else Forbidden. VouchedHistory never permits a pair the built-in policy forbids (no lattice/curve key can act as recovery root) and only the three identity-record purposes. A build MUST NOT set to Forbidden a pair that a released build could sign with; the lowest is HistoryOnly.
Plus a device-local tightening set that only lowers a status. Replay uses the built-in policy plus the tightening events that precede the artifact's event,
so tightening never invalidates earlier history. `security/crypto-policy.json` is generated from code; a test compares them.

**rng::fill(&mut [u8]) -> Result** (`getrandom`): every random byte kw-crypto or callers handle, including all key material (P-384 scalar: 48 bytes, redraw on
range rejection, at most 8 times), SLH-DSA keygen (72 bytes) and signing randomizer (24). Failure = KW-8005, never panic or fallback. aws-lc-rs `generate`/`rand` are not used.
Exception (RESIDUAL-RISKS): the ECDSA nonce and ML-DSA hedge are drawn inside AWS-LC, which aborts the process on entropy failure; `sign` first draws 32 bytes via `rng::fill`.

The bundled AWS-LC source MUST be used: `.cargo/config.toml` forces `AWS_LC_SYS_USE_SYSTEM=0`, CI sets it too and checks the linked symbol prefix.

**aead** XChaCha20-Poly1305, random 192-bit nonce. **kdf** Argon2id v1.3; default m=64 MiB, t=3, p=4; accepted on read m 64..512 MiB, t 3..8, p 1..4;
fallible memory allocation, memory zeroized.

**`kw_crypto::weave`**: plain Ed25519 with its own types `WrSecretKey`, `WrPublicKey`, `WrKeyId`: not a Suite, not a Purpose, not convertible to KW keys. It signs and verifies only
a weave record digest, a weave manifest digest, or the interop-binding proof, building the domain prefix itself; no generic byte signing. Strict; requires `alg == "ed25519"` (S-13).

**`kw_crypto::weave2`**: signs for `weave-record/2` with its own types `Weave2SecretKey`, `Weave2Suite`, `Weave2Purpose`; not convertible to KW keys. The only message is the statement of section 3.2 of the format, which it builds itself. The composite suite has the empty
application context that the format requires; every KW signature has a context. It does not verify: that is the external verifier's part.

Internal `Backend` trait so tests run the same composite code over both code bases. No plug-ins, no global state.

**Codes** (append only): KW-8001 suite unknown, KW-8002 not permitted by policy, KW-8003 public key malformed, KW-8004 key/suite/epoch mismatch,
KW-8005 random source failure, KW-8006 secret key malformed, KW-8007 identity record invalid, KW-8008 identity conflict, KW-8009 key epoch not accepted (retired after accept_until, or compromised),
KW-8010 identity revoked, KW-8011 purpose not allowed for this key, KW-8012 local identity diverged, KW-1212 source assurance not accepted, KW-4006 ledger checkpoint mismatch.

## 3. Logical identity (KW-004 `kw-identity-record` 0.2.0)

Separate concepts: identity (who), key (`key_id`), suite, epoch, key state (active/retired/compromised), authorization (local trust; never implied by identity).

Record members: `protocol, version, identity_id, seq, type, previous_digest (null for genesis), issued_at, body, signatures`.
`signatures` is an array of `{purpose, key_id, suite, value}`, exactly the required set, in the table's order. All sign KW-CJ(record without `signatures`).
`identity_id` = `kwi2-` + hex SHA-256(`koinoweave/2/identity-id\n` || KW-CJ(genesis without identity_id and signatures)).
`record_digest` = SHA-256(`koinoweave/2/identity-record\n` || KW-CJ(record without signatures)).

| type | seq / epoch | body | signatures |
|---|---|---|---|
| `genesis` | 0 / 0 | nonce (32 random bytes, base64), key, recovery_key, purposes | new key: proof-of-possession; recovery key: identity-recovery |
| `rotate` | parent+1 / parent+1 | key, purposes, accept_until | parent key: identity-control; new key: proof-of-possession |
| `recover` | parent+1 / 65536 x g, g = 1 + number of `recover` ancestors | key, purposes, recovery_key (null = unchanged), reason `device-loss`/`key-compromise`/`algorithm-failure`, compromised_epochs | recovery key in force: identity-recovery; new key: proof-of-possession; a new recovery key: identity-recovery |
| `revoke` | parent+1 / none | reason, authority `operational`/`recovery` | exactly the named one: parent key identity-control, or recovery key identity-recovery |

`purposes` is the sorted unique list of operational purposes this key may serve; `identity-control` is mandatory; use outside the list = KW-8011.

1. **Validity by ancestry.** A record is valid if its parent (`previous_digest`) is valid, seq and epoch are as in the table (computed from ancestry, never compared with other branches), and its
   signatures verify under the keys in force at the parent. `recover` and recovery `revoke` may name any valid non-`revoke` record. Nothing follows a `revoke`. `issued_at` never orders anything.
   Policy: New, except ancestors of a valid recovery-signed record in the supplied or stored chain, which use VouchedHistory. The recovery signature, the new key's proof and all later records use New.
   Stored records stay valid after tightening. (Test: forbid S; import genesis(S), rotate(S), recover(T) succeeds; S artifacts refused.)
2. **State is a pure function of the set of valid records**, never of arrival order. In this order: (a) any valid recovery-authorized `revoke`: REVOKED, final.
   (b) two recovery-signed records neither of which is an ancestor of the other: CONFLICT, permanent, only (a) can follow. (c) let B be the last recovery-signed record (genesis if none). Records neither
   ancestor nor descendant of B are superseded, without effect whenever they arrive. Two descendants of B on different branches: CONFLICT until a later `recover`. Otherwise the last descendant of B is the head;
   if it is an operational `revoke`: STOPPED (nothing new accepted, a `recover` supersedes it). Else ACTIVE.
   In CONFLICT/STOPPED no new artifact is accepted, identity records are. For this rule genesis counts as B's default, not as a second recovery-signed branch.
   Test: all permutations of a fork/recover/revoke set, delivered as parent-closed chains, give an identical state.
3. `rotate` never claims compromise. Key-compromise and algorithm failure need `recover`. On a valid `recover` the key in force at its predecessor, every superseded key, and `compromised_epochs` (must be ancestor epochs)
   are `compromised`; for `algorithm-failure` also every ancestor key of that suite, and the new key's suite MUST differ. `compromised` applies to the key_id in the whole identity (every epoch and branch), is final, and is refused for every new acceptance. A non-compromised key of an identity that is not ACTIVE has no state (`none`) and is not accepted. Executed artifacts stay in history.
4. Keys are stored and looked up by (identity_id, epoch, key_id); any mismatch = KW-8004. A key_id MUST NOT belong to two pinned identities or two epochs of one chain; component digests MUST NOT repeat across different keys of one ancestry or of two pinned identities.
   The same key at the same epoch on two branches is judged by rule 2. Records of unpinned identities never occupy the registry.
5. Bounds by position: at most 31 `rotate` between recovery-signed records, at most 7 `recover` in one chain, 64 KiB per record. A `recover` within limits is never refused because of other branches.
   Import is idempotent by record_digest (a revoke's digest includes `authority`). Superseded records without effect and further siblings of a known fork need not be stored.
6. **accept_until** limits only FIRST acceptance of a capability, against the device's assessed time: latest < accept_until accept; earliest >= accept_until refuse (KW-8009); otherwise quarantine in every mode.
   Receipts of a retired epoch are accepted if the executor's `signed_at` <= accept_until (the signer's claim; backdating is handled by `compromised`). An already accepted artifact is unaffected by later retirement.
7. **Recovery file** `kw-recovery-key/1`: JSON `{format, identity_id, suite, kdf{alg,m_kib,t,p,salt}, aead, nonce, chain, ciphertext}`; `chain` = records up to the latest recovery-signed one;
   AAD = `koinoweave/2/recovery-file\n` || KW-CJ(file without ciphertext). Opening checks the chain cryptographically without policy and grants nothing; the resulting `recover` is then imported under rule 1. 0600, temp + fsync + no-replace rename + directory fsync, then re-read, decrypt, compare the derived public key. Passphrase at least 12 characters.
   Never on the device, in logs or inside the data directory. Order for creation and every `recover`: build keys and record; make the (new) recovery file durable; commit the database; only then allow export.
   `recover` takes the file plus optional newer public chains and MUST descend from the latest recovery-signed record it can find. It warns that an outdated copy causes permanent CONFLICT.

## 4. Artifacts 0.2

**Strict JSON** on the raw bytes of the whole document: UTF-8, no BOM; one top-level object; only JSON whitespace after it; no duplicate names after unescaping; no unpaired surrogates;
numbers match `0|-?[1-9][0-9]*` within [-2^63, 2^64-1]; depth <= 32 (top object = 1). Violation = KW-1001 in Rust and Python, one shared negative fixture per rule.
Base64 everywhere: RFC 4648 section 4, padded, no whitespace, zero trailing bits.

**Signature block** `{identity_id, key_epoch, key_id, suite, value}` (+ `signed_at` for the executor). Everything but `value` is signed. The key is resolved in the local registry, never from the message.

**Pipeline**, first failure wins: P1 size, strict JSON, object: KW-1001. P2 `protocol` string else 1001; unexpected: 1002. P3 `version` string else 1001; not exactly `0.2.0`: 1003.
P4 schema, calendar, unique lists, assurance rules: 1001. P5 unknown suite: 8001. P6 duplicate witness identity or witness = executor: 1011. P7 `authority.issuer_id` != `signature.identity_id` (KW-001),
top-level != signature identity (KW-005): 1211. P8 KW-CJ: 1004. P9 per signature: unknown identity/epoch 1006; key_id or suite differs 8004; purpose not allowed 8011; policy 8002; length or crypto failure 1005.
Key state, trust and time are kernel checks. The schema limits `suite`/`value` only by character set and overall maximum.

- **KW-001 capability** (`specs/kw001-capability/0.2.0/schema.json`): `signature` block replaces `authority.key_id`. `source.assurance` mandatory:
  `POST_QUANTUM|CLASSICAL_ONLY|NOT_ESTABLISHED`. `contract_version = weave-record/1` or `system = axioweave` with that format requires CLASSICAL_ONLY; `authorized-local-issuer` requires POST_QUANTUM; `test` requires NOT_ESTABLISHED.
- **KW-002 receipt**: draft = receipt WITHOUT `signature.value` and `signature.signed_at` and witness `value`s; the executor members `{identity_id,key_epoch,key_id,suite}` are fixed at preparation and part of it.
  Witness message = KW-CJ(draft). Executor message = KW-CJ(receipt without `signature.value`), so witness values and signed_at are covered. Witness epochs are fixed at prepare. Commit refuses (8004) if the executor
  block differs from the active key or a witness has rotated; the proposal must be cancelled. `execution.executed_at` stays the preparation time; `signed_at` is commit time.
- **Content digest** = SHA-256(domain || `\n` || KW-CJ(artifact without every signature `value`)), domains `koinoweave/2/capability`, `koinoweave/2/receipt`; used for references, dedupe, revocation, erasure.
  Import verifies the signature before the duplicate check. A witness entry whose key is known MUST verify, else the receipt is refused (KW-3004); unknown witnesses are stored as unverified.
  Same digest with other signature bytes = duplicate, nothing changes, no artifact event. Another digest with the same envelope_id of the same issuer = KW-1209, with the same receipt_id of the same executor = KW-3013;
  issuers and executors number their own artifacts, so two of them may use one id. Storage, conflicts and conflict ids go by digest.
- **Refused receipts**: executor signature good for a pinned identity = evidence, recorded once per digest and code with the signed receipt. KW-3013 (executor accepted, checked first) = critical conflict `RECEIPT_ID_REUSE` on every
  capability named by one of the two. Any other code = `unaccepted_receipts` in the output of `reconcile` and in `status`: not counted, no conflict, no status change, so the stolen key of a peer cannot block a capability; needs review.
  The report in the ledger has only their number and the digest of the list, because a thief decides its length.
  Exception, the own identity: a receipt signed by any epoch of the device's own identity that is not in its ledger shows a use elsewhere, so this device delivers nothing more under that capability (KW-6001), whatever the code. A holder of an old key of this identity can do that on purpose (R-27).
  Everything in a bundle without a verified signature = one event `import_items_rejected` per import with counts per code.
- **Bundle `kw-receipt-bundle/2`**: `{format, bundle_id, created_at_unix, origin_identity_id, identity_records, capabilities, receipts}`, unknown members refused. Export carries the head ancestry (plus conflict evidence) of referenced identities.
  Import: identity chains, then capabilities, then receipts; one transaction each; a failure is an issue and does not stop the rest. Unknown identities are reported, never trusted. Bundle 1 MiB, artifact 256 KiB, size checked before reading.
  When chains do not fit, export writes them as separate identity-record files (each <= 1 MiB). Receipt selection is supported.
- **KW-005 checkpoint** `kw-ledger-checkpoint` 0.2.0: `{protocol, version, identity_id, first_event_hash, seq, head_hash, created_at, signature}`. `seq` = number of the last covered event, `head_hash` its hash; stored in event seq+1, not covering itself.
  In a rotation/recovery transaction the identity event comes first, then the NEW key signs. Also on demand. Replay checks each. Checking an exported one yields MATCH, OTHER_LEDGER (first_event_hash differs), MISMATCH (KW-4006:
  missing/different event, bad signature, wrong key) or NOT_VERIFIABLE (unknown identity or epoch KW-1006, suite unknown KW-8001 or not permitted KW-8002; that code, never KW-4006; proves nothing); only MATCH exits zero.
  Replay accepts a stored one only if the device's own key in force at that event signed it.
- **Changed output formats** get new versions, old ones are not produced: `kw-ffi-json/0.2.0`, `kw-audit-export/2`, `kw-traceweave-export/2`. `status`/device objects: identity_id, key_epoch, key_id, suite, public_key, wr_key_id (device_id, device_key_id,
  public_key_hex removed). `trust` rows: identity_id, label, current epoch/key_id/suite, accepted_policy_digests, accepted_assurance, valid_from_unix, valid_until_unix, revoked_at_unix, state, added_at_unix. `peers`: identity fields, label, roles,
  revoked_at_unix, state, added_at_unix. Capability views gain authority_state. C ABI and read-only property unchanged; no new FFI command; new state commands are added to the FFI's refused list.

## 5. Kernel and authorization

- One `authorize(conn, signer, purpose, time, usage)` for import, re-evaluation, prepare, commit, reconciliation: registry match, key state, accept_until (first acceptance only), identity state, policy, trust/role record, local revocation,
  trust window, policy digest, assurance (KW-1212). Time uses the uncertainty interval: certain violation refuses, uncertain quarantines under STRICT. Trust bounds exist only if the operator set them; `weave issuer init` sets no valid_from.
  Peers have no window; receipts get only accept/refuse and need no time anchor.
- `capabilities.authority_state` = ACTIVE|SUSPENDED|REVOKED, separate from `status`; reconciliation never writes it and it never changes `status`. Prepare/commit need status ADMITTED and ACTIVE. REVOKED (final): trust record revoked, identity REVOKED,
  or signing key compromised. Any other failure: SUSPENDED. Recomputed for all capabilities in the transaction of every trust, identity, policy or time-anchor event, by `kw capability recheck`, and for the one capability at prepare/commit
  (state change and event committed before the error returns). Readers show the stored state. Replay compares it.
- Prepare/commit re-verify the stored envelope and take limits from it (M-03). Commit rebuilds the draft from the DELIVERY_PREPARED event and compares its digest before signing (M-02).
- Trust and peer rows are insert-only by identity; `revoke` is final; different re-add is refused. Roles `executor`/`witness` are enforced per slot. The local identity cannot be registered as peer. An issuer trust row for the local identity is allowed only via the explicit command.
- Pinning: `kw identity export --out F`; `kw trust add --identity-id ID --records F --policy-digest D [--accept-classical-provenance] [--accept-unestablished-provenance] [--valid-from] [--valid-until] [--label]`;
  `kw peer add --identity-id ID --records F --role R...`; the id is compared with the chain's genesis. `kw identity import --records F` updates pinned identities only. `kw trust revoke`, `kw peer revoke [--role]` need `--reason`. Default accepted_assurance = {POST_QUANTUM}.
- Local identity records from others follow the same rules. If the result is not ACTIVE with this device's key, all signing stops (KW-8012, event `local_identity_diverged`); only `recover` resumes. The record is kept.
- Receipts store `verified_witness_count` as of ingestion. Reconciliation computes a separate effective count: distinct witness identities, not the executor, verifying under History, identity not REVOKED, key not compromised, holding an unrevoked witness role now (the local identity holds the witness role for its own signatures, never the executor role); it replaces
  witness_count in the shortfall test. `reconciliation_completed` records resulting conflict ids and replay takes them from it.
- Replay folds the full registry in event order, verifies each artifact with the registry as of its event, and compares every derived row and column (M-04). Later revocation/rotation MUST NOT break it.
- Event ids are position-bound: SHA-256(`kw-event-id-v2` || LE64(seq) || len-prefixed kind || len-prefixed payload || LE64(created_at)); chain domain `kw-event-hash-v2`; plain INSERT; a uniqueness failure rolls back. Idempotence is decided by the operation's own key.
- Rejection events are bounded in length (M-10); a `receipt_rejected` holds one complete receipt. Replay judges each again as of its event, and requires the conflicts `RECEIPT_ID_REUSE` and the number and digest of the unaccepted receipts in a report to follow from them.

## 6. Storage v6 and key lifecycle

- **Open order**: (1) missing/empty kw.db: KW-6004, nothing written. (2) read `user_version` over a READ_ONLY connection; not 6: KW-4002 before the keystore or any writable connection; kw.db and keystore files stay byte-identical. (3) writable open: tighten modes,
  finish an interrupted KEK rotation, unseal. Read-only open changes no modes or files, reads no keystore file, refuses loose modes (KW-4003); signing on it = KW-6001. Reopening an up-to-date device commits nothing.
- **Creation is explicit**: `kw init --recovery-out F [--passphrase-file F] [--name N] [--suite S]` -> `Device::create(dir, RecoverySink, clock)`. `Device::open` never creates anything (all kw commands, koinod, FFI). Without a passphrase file it is read twice from the terminal;
  no terminal: refuse. recovery-out existing or inside the data dir: refuse. Order: keys in memory; recovery file; KEK file; one BEGIN IMMEDIATE with schema, identity, genesis, WR key, binding, `device_initialized`, re-checking user_version = 0. A concurrent loser errors and leaves the winner intact.
- **KEK file** `keystore-<kek_id>.key`: JSON `{format:"kw-keystore-kek/2", kek_id: 32 hex, key: base64}`; 0600, owner checked, no symlink, single handle. The database stores the active kek_id. Matching file missing: error, delete nothing, never a new KEK (IDS-07).
- **KEK rotation** `kw keystore rotate` under an exclusive device lock: new file durable; one transaction re-checks kek_id, re-wraps, sets kek_id (synchronous=FULL, fullfsync, checkpoint_fullfsync); wal_checkpoint(TRUNCATE); re-open and unseal everything with public-key check; delete old file, fsync directory.
  Writable open uses only the matching file and removes others only after all secrets unsealed. Every sealing transaction checks the stored kek_id.
- **Sealed secret `KWS2`**: magic || aead id || kek_id || nonce || ciphertext; AAD = header || length-prefixed (secret name, identity_id, epoch, key_id, purpose set). After opening, derive and compare the public key (IDS-06).
- Tables: `identities`, `identity_records` (PK record_digest), `identity_keys` (PK identity_id, record_digest; indexes on key_id and component digests; uniqueness checked in the import transaction), `trust_issuers`, `peers`, `peer_roles`, `crypto_policy_tightening`, `ledger_checkpoints`, `interop_bindings`, `refused_receipts` (PK receipt_digest, error_code). `capabilities` PK issuer_id, envelope_id; `receipts` PK executor_identity_id, receipt_id; content digests unique.
- Retired secrets are deleted in the rotation transaction (`secure_delete`), then wal_checkpoint(TRUNCATE), retried at next open if blocked. Physical erasure from flash/backups is not promised. No command exports an operational secret.
- Data dir 0700, files 0600. Exports 0600. After restoring an old database the procedure is `recover`, never `rotate`; `rotate`/`recover` accept a public chain or checkpoint and refuse if it shows a rollback.
- `kw crypto-policy forbid --suite S [--purpose P]`, `kw crypto-policy show`. Forbidding the device's own suite stops signing; only `recover` to another suite resumes.

## 7. weave-record boundary

### 7.1 `weave-record/2` (ADR 0015)

- Commands `kw weave2 …` only; no detection of a version, no second try. Verifier `hyphaweave-verify` 2.0.0, pinned to a commit. It judges what is received, what is exported, each change of an own identity log, and the authority of a grant.
- **Trust** comes from the `weave-policy/1` file named in the command (KWW-2019), nothing else. Evaluation time = the later one of the file's and the device clock.
- **Identity directory** (0700; files 0600; `gen-<n>/`, `current`, changed only by one rename): `log.jsonl`, `control.key`, and `manifest.key` (class `device`) or `record.key` (class `agent`). A change is used only after the verifier accepted the new log. A repetition after a crash finishes it and makes no second event. KWW-3020.
- **Recovery file** `kw-weave-recovery-key/1`: as §5 with AAD domain `koinoweave/2/weave-recovery-file\n`; canonical bytes only; its log must name the key that it holds.
- **Import**: `valid` and authenticated, or refused as a whole. Context of every verdict: all records `weave.*` of accepted originals. A missing or changed original stops every decision (KWW-2014). Of a refused container the signed identity events, revocations and erasures of trusted parties are kept in the audit; a derivation has to hold without them and with them. The audit row is written last and is what makes an original accepted.
- **Derive**: root grant of one person, `valid_until` required, evidence valid in the same container. `not_before` = `recorded_at`, not in the future; `expires_at` = the last whole second before `valid_until`, or the end of the issuer's trust. A capability record signed by the grantee has to be valid now, until the end of the second `expires_at`, and whenever a known revocation takes effect in between. The audit names grant, ticket and issuer before the admission.
  `source` = `{axioweave, weave-record/2, SHA-256("koinoweave/2/weave-record-2-digest\n" || grant digest string), POST_QUANTUM}`. Ticket, id, erasure, `envelope_id` and repetition as for version 1.
- **Export**: the manifest is signed; project records have no signers and salts of 32 bytes. Carried records are public, or identity events.
- **Version 1 is not written** (KWW-1008). No program has the feature `retired-weave-1-writer`.

### 7.2 `weave-record/1` (retired)

- Device WR key is its own secret (`wr-interop`); `origin.instance` follows it. `rotate` keeps it and adds a binding by the new epoch. `recover` for key-compromise/device-loss creates a new WR key; exports are then refused (KWW-1002) until `kw weave owner cosign --replace`. algorithm-failure keeps it.
- **Binding** `{protocol:"kw-interop-key-binding", version:"0.2.0", identity_id, role:"device"|"issuer", wr_key_id, wr_public_key, issued_at, wr_proof, signature}`; wr_proof = Ed25519 over `koinoweave/2/interop-key-binding\n` || KW-CJ(statement without wr_proof and signature);
  signature covers all but its value. Both verify; one WR key per identity; stored once, reused byte for byte.
- (The sidecar array is the one exception to the top-level-object rule.) Sidecar `<container name>.koinoweave-interop-binding.json` per container part: KW-CJ array of bindings and needed identity chains, durable before the container rename; an existing one is accepted only if identical (KWW-1003). Not in the manifest; missing = binding NOT_ESTABLISHED.
- **Issuer directory** (0700; files 0600; temp dir + rename): one directory `gen-<n>/` for each generation with `identity.json`, `kw.key`, `wr.key`, `binding.json`, and a symlink `current` to the one in force. Back up and delete all of it, not single files. `kw weave issuer init --out D --label L --recovery-out F --accept-classical-provenance [--adopt-wr-key F] [--adopt D]`; the classical flag is mandatory.
  `--adopt` finishes an interrupted init from persisted files, never re-signing, never re-creating a revoked trust record. `weave_issuer_keys` keyed by WR key id. `rotate`/`recover` accept `--issuer-dir`; new secret and chain go to a new generation, atomically switched.
- **derive** is re-runnable: envelope_id = UUIDv4 form of SHA-256(`koinoweave weave grant derive/2\n` || grant digest || `\n` || issuer identity_id). Absent: sign, import, write --out from the STORED envelope. Present: never sign; issuer_id, source.record_digest, capability must match (KWW-3014).
  Existing --out accepted only if equal to stored bytes. All fault points tested with hedged signatures, also with a rotation between crash and rerun.
- Check 14 (KWW-3019): any `weave.key.revoked` in any accepted import for the grant's actor key: `key-compromise` refuses always; `retired`/`other` refuses when recorded_at >= effective_at (H1 9.4). Cannot be verified/read: refuse, naming the import. Check 4: an unverifiable indexed revocation of this grant refuses (KWW-3005).
- **Import** accepts a container only if H1 judges it `valid` and every key that signed a record or the manifest is declared in the container or keyset, or linked to such a key by rotations in the container and acting in its class (KWW-2017, ADR 0013).
- **Off by default** (ADR 0014): import, promote and derive refuse with KWW-2018 before anything is opened, unless `--accept-retired-weave-1` is given for that call. No stored setting.
- Export splits also by bytes: a part closes before 48 MiB of record files.

## 8. Out of scope

Encryption of bundles or the whole database, anonymity, network transport, certificates, tokens, app-store signing, hardware keystores; each is in RESIDUAL-RISKS or NOT APPLICABLE with a reason.
