<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-004 Logical identity 0.2.0

Schema `specs/kw004-identity-record/0.2.0/schema.json`. An identity (`identity_id`) is who; a key (`key_id`, suite, epoch) is
what signs for it now; a key state says whether a signature is still accepted; authorization (trust, roles) is local and is
never implied by a valid identity.

## 1. Record

| Member | Type |
|---|---|
| `protocol`, `version` | `kw-identity-record`, `0.2.0` |
| `identity_id` | `kwi2-` id, the same in every record of the identity |
| `seq` | integer; genesis 0, otherwise parent + 1 |
| `type` | `genesis`, `rotate`, `recover`, `revoke` |
| `previous_digest` | null for genesis, otherwise the parent's `record_digest` |
| `issued_at` | timestamp; information only, never used to order or accept anything |
| `body` | by type, below |
| `signatures` | array of `{purpose, key_id, suite, value}` |

Body members, all mandatory, no others:

| type | members |
|---|---|
| `genesis` | `nonce` (base64 of 32 random bytes), `epoch` (0), `key`, `recovery_key`, `purposes` |
| `rotate` | `epoch`, `key`, `purposes`, `accept_until` (timestamp) |
| `recover` | `epoch`, `key`, `purposes`, `recovery_key` (public key or null = unchanged), `reason` (`device-loss`, `key-compromise`, `algorithm-failure`), `compromised_epochs` (strictly ascending integers, may be empty) |
| `revoke` | `reason` (`ceased`, `device-loss`, `key-compromise`, `algorithm-failure`, `other`; information only), `authority` (`operational`, `recovery`) |

`key` and `recovery_key` are public key objects (`signatures-0.2.md` section 4). `key` has a composite suite and `recovery_key` has
suite `SLH-DSA-SHA2-192s`; a known suite in the wrong place is KW-8007 under every usage. `purposes` is a strictly ascending
(byte order) list from `capability-issue`, `identity-control`, `interop-key-binding`, `ledger-checkpoint`, `receipt-execute`,
`receipt-witness`, and contains `identity-control`. A signature of this key for an unlisted purpose is KW-8011. Proof of possession
is not listed; it is always allowed for the key's own introducing record.

Signatures: exactly these, in this order. Each signs the same message, KW-CJ(record without `signatures`).

| type | 1 | 2 | 3 |
|---|---|---|---|
| `genesis` | new key: `identity-proof-of-possession` | recovery key: `identity-recovery` | |
| `rotate` | parent key: `identity-control` | new key: `identity-proof-of-possession` | |
| `recover` | recovery key in force at parent: `identity-recovery` | new key: `identity-proof-of-possession` | only if `recovery_key` is not null: new recovery key, `identity-recovery` |
| `revoke`, `operational` | parent key: `identity-control` | | |
| `revoke`, `recovery` | recovery key in force at parent: `identity-recovery` | | |

"Parent key" is the *key in force at* the parent: the `key` of the nearest record among the parent and its ancestors that has one. The
recovery key in force at a record is found the same way from non-null `recovery_key`.

## 2. Ancestry rules

A record is valid if its document checks pass (`validation-0.2.md`, section 3) and all of the following hold; otherwise KW-8007.
Every value is computed from the record's own ancestors, never from other branches or from arrival order.

1. genesis: `identity_id` equals the recomputed id. Others: the parent is held or supplied and is valid, has the same `identity_id`, and is
   not a `revoke`. `rotate` and operational `revoke` name the record they follow; `recover` and recovery `revoke` may name any valid
   non-`revoke` record.
2. `seq` = parent `seq` + 1.
3. `epoch`: `rotate` = epoch of the key in force at the parent + 1. `recover` = 65536 x g, g = 1 + number of `recover` records among its ancestors.
4. Going back from a record (itself included) to the nearest `recover`, or to genesis, there are at most 31 `rotate` records; going back to genesis there are at most 7 `recover` records. The complete record is
   at most 65536 bytes as KW-CJ (KW-1001).
5. A `key` or non-null `recovery_key` differs in `key_id` and in every component digest from every key and recovery key of its
   ancestors and from the other new key of the same record.
6. `recover`: each entry of `compromised_epochs` is the epoch of an ancestor's key. If `reason` is `algorithm-failure`, the suite of `key` differs from the
   suite of the key in force at the parent.

Registry rule at import: a key whose `key_id` or component digest already belongs to *another* pinned identity is refused (KW-8007).
The same key on two branches of one identity is not an error; section 3 judges the branches. Records of identities that are not pinned
are not stored.

## 3. State

`recovery-signed` means a valid `recover`, or a valid `revoke` with authority `recovery`. The state is a pure function of the set V of valid
records held:

```
if V has a revoke with authority recovery:            REVOKED     (final)
if two recover records in V are unrelated:            CONFLICT    (permanent; only REVOKED can follow)
B = the last recover record, or genesis if none
D = B and all its descendants in V
if D has two unrelated records:                       CONFLICT    (until a later recover)
head = last record of D
if head is a revoke (authority operational):          STOPPED     (until a later recover)
otherwise:                                            ACTIVE, current key = key in force at head
```

Two records are *unrelated* if neither is an ancestor of the other. Records that are neither ancestors nor descendants of B are
*superseded*: they have no effect whenever they arrive. Genesis is only the default for B, never a second recovery-signed branch.

In CONFLICT no new artifact is accepted (KW-8008), in STOPPED and REVOKED neither (KW-8010); identity records still are.

**Key states.** `compromised` belongs to the `key_id` in the whole identity: if the condition below holds for one record that introduces a key,
the key is compromised at every epoch and on every branch where it stands. The condition holds if for any `recover` record X in V

- the key is the key in force at X's parent, or
- the record that introduces it is neither X, nor an ancestor, nor a descendant of X, or
- its epoch is in X's `compromised_epochs` and its record is an ancestor of X, or
- X's reason is `algorithm-failure`, its record is an ancestor of X, and its suite is the suite of the key in force at X's parent.

`compromised` wins over every other state, is final, and is refused for every new acceptance (KW-8009). Otherwise the current key of an ACTIVE identity is `active`, and every
other key in force at an ancestor of the head is `retired`, with `accept_until` from the `rotate` that replaced it. If the identity is not ACTIVE, a key that is not
compromised has no state (`none`) and is not accepted. Artifacts accepted earlier stay in history and replay.

**accept_until** limits only the first acceptance of a capability, by the device's assessed time interval [earliest, latest], in every time policy:

| Condition | Result |
|---|---|
| latest < `accept_until` | continue with the other checks |
| earliest >= `accept_until` | refuse, KW-8009 |
| otherwise | quarantine: KW-1104, or KW-1103 if there is no time anchor |

For receipts and witness signatures the test is `signature.signed_at` <= `accept_until` (`kw-002-receipt-0.2.md`). Already accepted
artifacts are unaffected by retirement.

## 4. Import

Input is a set of records; order in the file has no meaning. Writers sort by (`identity_id`, `seq`, `record_digest`).

1. Run the document checks on each record; drop failures and report each.
2. Drop every record whose `record_digest` is already held: a no-op without re-checking its signatures. Of several supplied copies of one
   digest, the first in file order whose signatures pass is used. If none passes, or the record is refused for another reason, that is one refusal with the code of the
   first copy, not one for each copy.
3. In order of `seq`, check section 2 (a parent that is neither held nor supplied, or that failed step 1 or 3, is KW-8007 here) and then the signatures: expected key (KW-8004), then cryptographic validity (KW-1005). Note per record whether the policy
   for usage `New` permits every signature.
4. A recovery-signed record that passed step 3 with all its own signatures permitted under `New` *vouches* for all its ancestors. Vouched records use `VouchedHistory`: their
   signatures were verified, their policy status does not matter. A held recovery-signed record vouches likewise.
5. Every other record needs `New` for all its signatures (else KW-8002) and a valid parent (else KW-8007).
6. Store the valid records of the identity, its new state and one event in one transaction. A failure in one record does not stop unrelated ones.

A stored record stays valid after a later policy tightening. Superseded records without effect, and siblings beyond the first two branches of an
operational fork, need not be stored; a later record that needs one must arrive with its ancestry.

For the device's own identity the same rules apply. If the result is not ACTIVE with the key whose secret the device holds, the records are kept
and all signing stops with KW-8012 until a `recover`.

`rotate` never claims a compromise. After loss, compromise, a restored old database, CONFLICT or STOPPED, only `recover` helps. It MUST descend from the latest
recovery-signed record that can be found.

## 5. Worked examples

`G` genesis with key K0; `R`, `C`, `V` are rotate, recover, revoke; `X<-Y` means Y names X as parent. Recovery revokes are written `V!`.

| # | Set | State | Keys |
|---|---|---|---|
| 1 | `G<-R1(K1)` | ACTIVE, head R1, epoch 1 | K1 active; K0 retired until R1's `accept_until` |
| 2 | `G<-R1(K1)`, `G<-R1'(Kx)` | CONFLICT | nothing accepted |
| 3 | set 2 and `R1<-C(K2)` | ACTIVE, head C, epoch 65536 | K1 compromised (in force at C's parent), Kx compromised (superseded), K0 retired |
| 4 | set 3, then `R1'<-R2'(Ky)` arrives | as 3 | R2' superseded; Ky compromised |
| 5 | set 3 and `C<-R3(K3)` | ACTIVE, head R3, epoch 65537 | K2 retired |
| 6 | `G<-V` (signed with stolen K0) | STOPPED | |
| 7 | set 6 and `G<-C(K1)` | ACTIVE, head C, epoch 65536 | K0 compromised; V superseded |
| 8 | `G<-C(K1)`, `G<-R1(K2)<-C'(K3)` | CONFLICT, permanent | C and C' are unrelated; both have epoch 65536 |
| 9 | set 8 and `G<-V!` | REVOKED | |
| 10 | `G<-C(K1)<-C2(K2)` | ACTIVE, head C2, epoch 131072 | K0, K1 compromised |
| 11 | `G<-R1(K1)<-R2(K2)<-C(K3)`, C lists epoch 0 | ACTIVE, epoch 65536 | K2 (parent key) and K0 (listed) compromised; K1 retired until R2's `accept_until` |

Every order of arrival, delivered as parent-closed sets, gives the same row.

| # | Policy example (suite S = `id-MLDSA65-Ed25519-SHA512`, T = the P-384 suite) | Result |
|---|---|---|
| 12 | S forbidden locally; import `G(S)<-R1(S)` | both refused, KW-8002 each; nothing stored |
| 13 | S forbidden; import `G(S)<-R1(S)<-C(T, algorithm-failure)` | accepted; ACTIVE with C's key; S artifacts refused: KW-8002 by policy, and KW-8009 even without the local tightening |
| 14 | set 13 and `C<-R2(S)` | R2 refused, KW-8002; head stays C |
| 15 | `G(S)<-C(S, algorithm-failure)` | C invalid, KW-8007 |

Example for the scope of `compromised`: in `G<-R1(K1)` and `G<-C(K2)<-R2(K1)`, R1 is superseded by C, so K1 is compromised also at epoch 65537. The identity is ACTIVE with head R2, but
nothing is accepted from its current key until a further `recover`.

A record reports its first failure in the order of section 4 (key, cryptography, policy, parent validity).

## 6. Recovery file `kw-recovery-key/1`

Schema `specs/kw-recovery-key/1/schema.json`. One strict JSON object, at most 8 MiB:

| Member | Value |
|---|---|
| `format` | `kw-recovery-key/1` |
| `identity_id` | the identity |
| `suite` | `SLH-DSA-SHA2-192s` |
| `kdf` | `{alg: "argon2id", m_kib: 65536..524288, t: 3..8, p: 1..4, salt: base64 of 16 bytes}`; default 65536, 3, 4 |
| `aead` | `xchacha20-poly1305` |
| `nonce` | base64 of 24 random bytes |
| `chain` | the ancestry, ascending `seq`, from genesis up to and including the latest `recover` record (genesis if none) |
| `ciphertext` | base64 of 112 bytes: the encrypted 96-byte secret key encoding followed by the 16-byte tag |

- Key = Argon2id version 0x13 (passphrase, salt, m, t, p), 32 bytes output, no secret or associated input. The passphrase is the UTF-8 bytes as entered, without
  normalization, at least 12 code points; when read from a file, one trailing `\n` or `\r\n` is removed.
- AAD = `koinoweave/2/recovery-file\n` || KW-CJ(file without `ciphertext`). So the whole public part is authenticated.
- Open: P1, `format` (KW-1002), schema (KW-1001), decrypt (KW-4004 for a wrong passphrase or any change), secret encoding (KW-8006), then check `chain` by sections 1 and 2 including
  cryptographic validity but without policy (its codes) and
  require `identity_id` to match and the derived public key to be the recovery key in force at the last chain record (KW-8004). KDF bounds are checked before any derivation.
  Policy is left out so that a chain of a forbidden suite can still be recovered: the new `recover` is imported together with this chain by section 4 and vouches for it. Opening the file grants nothing by itself.
- `chain` is exactly that ancestry: ascending `seq`, no record twice, no other branch, nothing after the last `recover` (or genesis). The records are checked one after the other in file order, each
  completely before the next: document checks, then that `previous_digest` names the record before it (null for the first), then section 2, then signatures. The first failure is the
  result. A record out of place, or a last record of type `rotate` or `revoke`, is KW-8007.
- The file has mode 0600. It is written to a temporary name, synced, renamed without replacing, the directory synced, then read back, decrypted and compared.
  Order for creation and every `recover`: build keys and record; make the (new) recovery file durable; commit the database; only then allow export.

An outdated copy can only produce a `recover` unrelated to the later one, which is a permanent CONFLICT; tools MUST warn about this.
