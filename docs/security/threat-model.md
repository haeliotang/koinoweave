<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave — Threat Model and Corrected Limitations

> This is the baseline of generation 0.1. Cryptography, identity and keys of generation 0.2 are covered by [`security/THREAT-MODEL.md`](../../security/THREAT-MODEL.md)
> and [`security/RESIDUAL-RISKS.md`](../../security/RESIDUAL-RISKS.md). Where this text names Ed25519 as the trust basis, 0.2 uses composite signatures (ML-DSA with P-384 or Ed25519); Ed25519 alone remains only at the
> boundary to `weave-record/1`. Rows that changed say "0.2:".

**Document status:** corrected v0.1 baseline · **Version:** v0.1 — 2026-11-07 · **Companion docs:** `docs/architecture/overview.md`, `docs/acceptance/gates.md`, `docs/positioning.md`, `docs/adr/0005-claims-vs-deployment-authorization.md`.

Status tags follow the status-tag legend at the top of `docs/architecture/overview.md`: `[IMPLEMENTED v0.1]`, `[PLANNED Gx]`, `[NOT IMPLEMENTED]`. The Security Claims Register in §11 uses the four review statuses `TESTED`, `DESIGNED`, `NOT A GUARANTEE`, `NOT IMPLEMENTED`.

---

## 1. Scope and method

This threat model describes what Koinoweave v0.1 can and cannot protect, given that it is an offline-first resource coordination protocol for mutual aid. It is written to prevent three failures: (1) engineering treating threats as solved because a mechanism exists; (2) deployment treating lab evidence as safety; (3) participant-facing material turning limitations into promises.

Method: list assets, list adversaries, mark trust boundaries, state assumptions explicitly, then record each limitation with its engineering consequence and status. The "corrected limitations" in §5 are the load-bearing section; they come from the architecture review that corrected the original proposal.

---

## 2. Assets

| ID | Asset | Why it matters | Primary harm if lost |
|---|---|---|---|
| A1 | Stock truth: on-hand quantities, reservations, deliveries | Double-promising scarce goods is the first operational failure in mutual aid | Shortage, distrust, people turned away |
| A2 | Delivery and receipt evidence | Basis for later reconciliation and dispute review | False records, unjust blame, unreconcilable books |
| A3 | Issuer signing authority (capability envelopes) | Anyone who can mint capabilities can authorize actions | Forged authorization, resource diversion |
| A4 | Device secret material (signing keys, sealing keys) | Compromise allows impersonation and opening sealed data | Forged receipts, disclosure |
| A5 | Participant privacy metadata (who, when, where, what) | In repressive or unsafe contexts this is safety-relevant | Targeting, association mapping |
| A6 | Local ledger integrity and audit trail | Needed to establish what the device recorded and when | Cover-up, unverifiable history |
| A7 | Physical goods, shelter, medicine, and participants' bodies | The actual purpose of the system | Injury, deprivation, death |
| A8 | Local availability of records | Offline operation depends on the device working | Accounting gaps, service interruption |

The protocol is responsible for A1–A4, A6, and A8 within its stated scope. It contributes evidence about A2 and A7 but cannot deliver them. A5 is affected by design choices and must be measured, not assumed.

---

## 3. Adversaries

| ID | Adversary | Capabilities assumed | Goals | What Koinoweave can do | What it cannot do |
|---|---|---|---|---|---|
| ADV-1 | **Device seizure / coercion** | Physical possession; compelled unlock; forensic imaging; violence or threat | Read records, impersonate participant, destroy evidence | Field-level sealed secrets; hash-chained ledger makes silent edits evident; provisional records limit the value of a forged "final" claim | Prevent compelled unlock, memory extraction, or wipe resistance; guarantee secrecy of plaintext bundles or metadata |
| ADV-2 | **Infiltration / sybil** | Obtains valid credentials by deception; joins with many identities; may be a genuine member | Steer allocation, gather intelligence, exhaust stock | Rate limits, quotas, evidence-preserving conflict records, multi-party attestation hooks (policy/config), audit export | Determine that a credential holder is a "real member", sincere, or unique; detect a mole; detect a copied credential before reuse |
| ADV-3 | **RF / physical observer** | Passive radio capture; directional finding; camera observation of QR display | Locate participants and devices, map relationships | Minimize transmitted fields (policy), avoid stable radio identifiers when channels are added, allow bundle-carrier choice | Guarantee untraceability or a safe radius; defeat triangulation of any active radio |
| ADV-4 | **Network partition / byzantine split** | Controls timing and partition; may run a divergent node; replays bundles across partitions | Double-allocate stock, produce irreconcilable receipts, discredit a node | Preserve both claims as conflict records; classify provisional states; never auto-adjudicate; reconciliation report states evidence basis | Prevent double allocation across disconnected partitions; detect splits immediately; establish which side is "correct" |
| ADV-5 | **Malicious issuer** | Holds or steals a signing key; issues capabilities beyond policy | Authorize allies, over-issue, devalue receipts | Signature verification; issuer binding and allowlist policy; quotas and stock limits bound damage; over-issue pattern visible in export | Verify issuer intent, fairness, or legitimacy; prevent an authorized issuer from issuing bad-but-valid capabilities |
| ADV-6 | **Supply chain** | Compromises dependency, build, binary, or hardware before delivery | Backdoor, key theft, silent behavior change | Pinned dependency versions; lockfiles; reproducible-build and release-signing requirements (not yet met); minimal dependency surface | Prove a given binary or device is untampered; protect against a compromised compiler, OS, or hardware |
| ADV-7 | **Insider fraud** | Operator/custodian access to stock, keys, or records; may collude | Skim goods, falsify delivery, shift blame | Reservation/delivery accounting bound to ledger; receipts bound to reservations; conflict preservation; dual-control policy for high-value actions (config) | Prevent an operator from lying about counts or delivery; prove who physically handled goods |

Assumed outside the protocol's capability: an adversary who controls the device OS at use time, the radio hardware, or the participant's physical environment is not defeated by protocol messages.

---

## 4. Trust boundaries

```
   external trust                    device trust boundary                    peer trust boundary
 +----------------+     signed     +---------------------------+  untrusted   +------------------+
 | Axioweave /    |  capability    |  local participant device |   carrier    |  peer device     |
 | issuer key     | -------------> |  operator, kernel, SQLite | -----------> |  kernel, storage |
 | (pinned/allow) |   envelope     |  sealed keys, outbox      |   bundle     |                  |
 +----------------+                +---------------------------+              +------------------+
        |                                    |                                     |
   verify signature,                  apply policy locally                verify signature, integrity,
   bindings, encoding,                (time, quota, risk class)          dedupe, evidence basis
   time confidence                    choices recorded in ledger
        |                                    |                                     |
        +----------- trust placed in: Ed25519 verification (0.1), SHA-256, canonical JSON,
                     SQLite ACID, operator's physical counts, OS integrity ---+
                     trust NOT placed in: carriers, peers, issuers' goodwill, clocks,
                     radio range, or that a signature means a fact is true
```

| Boundary | What crosses | Verified on arrival | Not verified |
|---|---|---|---|
| Issuer/Axioweave -> device | Signed capability envelope | Canonical encoding, Ed25519 signature, issuer binding/allowed key, envelope bindings, time confidence class | Issuer intent, decision fairness, live revocation state, full Axioweave semantic compatibility (§5e) |
| Device -> carrier -> peer | Bundle bytes | Framing, fragmentation, CRC32, SHA-256 content identity, TTL, dedupe | Confidentiality, delivery, carrier identity, whether copies exist, latency |
| Peer -> local kernel/reconciliation | KW-002 receipts, ledger events | Signatures, envelope bindings, evidence basis, duplicate/replay handling | Truth of the underlying delivery, independence of corroborating records |
| Device -> Traceweave export | Opt-in minimal export | Scope selection, digest record, ledger head reference | Downstream use, privacy after export, Traceweave correctness or retention |
| Local operator <-> device | Counts, reservations, acknowledgments | Recorded operator acknowledgment with reason in ledger | Operator honesty, non-coercion, accurate physical count |
| Storage at rest | SQLite db, ledger, outbox, sealed blobs | AEAD integrity on sealed secret blobs | OS compromise, unlocked device, metadata leakage, full-database encryption (`[NOT IMPLEMENTED]`) |

---

## 5. Corrected limitations (review outcome)

These five corrections are the reason this document set exists. Each was an overclaim in the original proposal. The corrected statements are normative for this repository: code, docs, and participant-facing material must not contradict them.

### (a) Cashu blind-signature tokens cannot prevent offline double-spend

**Original claim:** tokens make offline value transfer final and double-spend-resistant.
**Why it fails:** a Cashu token is a bearer secret, and a blind signature unlinks issuance from redemption. Given two disconnected recipients each holding a copy of the same token, both verify locally and both accept. Blind signatures prevent the mint from linking issue to redeem; they do not make bytes un-copyable. Preventing double-spend requires an online check of token state (for example a mint state endpoint such as NUT-07) or trusting a single physical transfer plus later reconciliation.
**Corrected statement:** offline token acceptance is provisional, never final settlement. A token is a claim against an issuer, and offline the protocol can only record that a claim was presented.
**Engineering consequence:** Cashu/BDHKE is an optional settlement backend behind its own research gate, never the stock-accounting source of truth (`docs/adr/0003-resource-ledger-before-ecash.md`).
**v0.1 status:** `[NOT IMPLEMENTED]` — no token type, mint, or NUT-07 state check exists.

### (b) ZK membership proofs cannot identify real members, moles, or copied identities; a nullifier does not identify a wrongdoer

**Original claim:** anonymous membership proofs plus nullifiers give sybil resistance and accountability.
**Why it fails:** a proof establishes only that *some* credential in a set was used. If a credential is copied, stolen, or handed to an infiltrator, the proof still verifies — the protocol cannot tell the rightful holder from the copier, and it cannot tell either from a mole. A nullifier detects that the *same* credential/presentation was used twice; it says nothing about who used it, and in a copied-identity scenario the person harmed by a conflict record may be the victim, not the wrongdoer. Detection of reuse is not attribution.
**Corrected statement:** membership evidence supports qualification checks and reuse detection; it does not establish personhood, sincerity, uniqueness, or blame.
**Engineering consequence:** nullifier conflicts are preserved as evidence for human review; they never automatically revoke food, medical, or shelter access. Rate limits, quotas, and attestations are policy tools, not identity proofs.
**v0.1 status:** interfaces + dev-only nullifier boundary `[IMPLEMENTED v0.1]`; Semaphore/Groth16 anonymous membership `[NOT IMPLEMENTED]`.

### (c) BLE cannot guarantee 100 m range or sub-3 s end-to-end verification

**Original claim:** BLE gives ~100 m and sub-3 s end-to-end verification.
**Why it fails:** range is a function of transmit power, antenna, body obstruction, terrain, weather, interference, and peer hardware; sub-3 s end-to-end includes discovery, connection, authentication, user interaction, retries, and duplicate handling — not just the radio round trip. Quoting one number turns measured distributions into a promise that will fail in the field and cannot be enforced by the protocol.
**Corrected statement:** near-field performance is a measured distribution per device/environment, reported as a success rate and latency percentiles; it is never a guarantee.
**Engineering consequence:** acceptance uses measured metrics, not single thresholds (`docs/acceptance/gates.md` §5). Range/latency claims in any material must cite a specific measurement record and conditions.
**v0.1 status:** BLE is `[NOT IMPLEMENTED]`; no range or latency claim exists.

### (d) Nostr NIP-44 encryption, MAC randomization, and database encryption do not provide absolute anonymity or post-seizure secrecy

**Original claim:** encrypted transport plus MAC randomization plus encrypted storage makes participants anonymous and data safe after seizure.
**Why it fails:** NIP-44 protects message content between keys, but relays and network observers still see timing, size, relay choice, and IP-level metadata; MAC randomization defeats naive Wi-Fi tracking but not directional finding, radio fingerprinting, or correlation with other signals; database encryption protects data at rest while the device is locked, but not an unlocked device, keys in memory, compelled unlock, or backups and plaintext exports. None of these is "absolute".
**Corrected statement:** these mechanisms raise cost and reduce casual leakage; they do not provide anonymity or post-seizure secrecy, and must not be marketed as such.
**Engineering consequence:** privacy leakage surface is a measured acceptance item (`docs/acceptance/gates.md` §5); export is minimal and opt-in.
**v0.1 status:** Nostr channel `[NOT IMPLEMENTED]`; full-database SQLCipher `[NOT IMPLEMENTED]`; field-level authenticated encryption exists `[IMPLEMENTED v0.1]`; offline bundles are not encrypted.

### (e) Two new JSON Schemas do not constitute full Axioweave/Traceweave contract compatibility

**Original claim:** new KW-001/KW-002 schemas mean Koinoweave is compatible with Axioweave and Traceweave.
**Why it fails:** a schema defines shape, not semantics. Compatibility requires agreed versioning, semantic equivalence of fields, matching error behavior, evolution rules, cross-implementation conformance tests, and acceptance by the owning projects. Two schemas alone provide none of these; the v0.1 bridges are adapters (action-name mapping, minimal opt-in export) and are not connected to live systems.
**Corrected statement:** v0.1 claims schema-level interoperability of its own protocol objects only. Axioweave/Traceweave compatibility is an integration claim that requires a joint conformance record and its own gate.
**Engineering consequence:** no cross-repo compatibility claim is permitted until an integration gate record exists; adapters must fail closed on unmapped actions/fields.
**v0.1 status:** adapters `[IMPLEMENTED v0.1]`; live Axioweave signing/revocation import and Traceweave ingestion `[PLANNED G5]`; any compatibility claim requires a joint conformance record at KW-G5.

---

## 6. Threat table

| Risk | Unavoidable limitation | Engineering requirement | v0.1 status |
|---|---|---|---|
| Offline double-spend of bearer tokens | No local check can prove a bearer secret is unique | Never present token acceptance as final; require issuer-side state check or explicit at-risk labeling | `[NOT IMPLEMENTED]` (no token layer); limitation recorded in §5a |
| Bundle replay / duplicate import applies state twice | Carriers can duplicate bytes indefinitely | Content-addressed IDs, dedupe before apply, idempotent ledger apply, restart tests | `[IMPLEMENTED v0.1]`; verified by tests `[PLANNED G1]` |
| Device seizure reveals records or keys | A seized unlocked device exposes memory and keys; no secure element assumed | Field-level sealed secrets, minimal plaintext metadata, documented non-promise (no duress/wipe claim) | Sealed secrets `[IMPLEMENTED v0.1]`; post-seizure secrecy `NOT A GUARANTEE` |
| Local ledger rollback / backup restore | An attacker with full device control can restore an older snapshot consistently | Hash chain detects edits, not truncation; external checkpoint/anti-rollback anchor required | Chain `[IMPLEMENTED v0.1]`; external checkpoint `[NOT IMPLEMENTED]` in 0.1. 0.2: signed checkpoints exist; they help only if a copy is kept elsewhere |
| Sybil / infiltration / mole | Credentials can be copied or given to adversaries; proofs are not personhood proofs | Quotas and rate limits as policy; preserve reuse evidence; human review; no automatic punishment | Interfaces `[IMPLEMENTED v0.1]`; ZK `[NOT IMPLEMENTED]`; resistance `NOT A GUARANTEE` |
| Partitioned double allocation | Two disconnected partitions can reserve the same physical stock | Preserve conflicts; provisional labels; reconciliation report states missing evidence; no silent overwrite | Conflict preservation `[IMPLEMENTED v0.1]`; split detection `[PLANNED G4]` |
| Malicious or compromised issuer | The protocol verifies keys, not intentions; a valid key can sign bad content | Issuer binding/allowlist policy; quotas; stock limits bound damage; exported evidence for review; revocation import when available | Binding policy `[PLANNED G1]`; live revocation `[PLANNED G5]` |
| Supply-chain compromise | Cannot prove an arbitrary binary/device is untampered | Pin dependencies, lock builds, plan reproducible builds and signed releases; minimize dependencies | Pinned versions `[IMPLEMENTED v0.1]`; release signing / reproducible builds `[NOT IMPLEMENTED]` |
| Insider fraud / false delivery claims | A trusted operator can lie about physical counts and delivery | Receipts bind reservations; ledger append; preserved conflicts; dual-control policy for high-value actions | Accounting `[IMPLEMENTED v0.1]`; dual control `[PLANNED G5 security sub-record]` |
| Witness collusion / coerced witnesses | A witness signature proves a key signed, not that the witness was independent, truthful, or present | Witness policy per capability; record per-witness verification; never treat witness count as proof of delivery | Witness signatures `[IMPLEMENTED v0.1]`; policy `[PLANNED G4]` |
| Metadata / radio triangulation | Any radio transmission is localizable; carriers see bundle bytes and handoff times | Minimize fields and duty cycle; avoid stable identifiers; measure leakage; no untraceability claim | Channels `[NOT IMPLEMENTED]` (BLE planned KW-G2); leakage measurement `[PLANNED G5 security sub-record]` |
| Time manipulation / clock rollback | Offline device cannot observe real time | Anchor + bounded drift policy; explicit time confidence; refuse or record high-risk actions on `UNVERIFIED` time | Enum `[IMPLEMENTED v0.1]`; 0.2: anchors set by the operator and quarantine of uncertain cases exist; no trusted time source |
| Bundle confidentiality | v0.1 bundle payload is readable by its carrier | Treat bundles as public data; encrypt only when a reviewed envelope exists; never include more than necessary | `NOT IMPLEMENTED` (no encryption); documented |
| Covert location inference via coarse zone hints | `geo_zone_hash` has low entropy in small regions and can be brute-forced | Use keyed, coarse hints only; never as proof of presence or as sybil resistance; review before use in authorization | Field semantics and enforcement `[NOT IMPLEMENTED]`; leakage review `[PLANNED G5 security sub-record]` |

---

## 7. Duress PIN and silent wipe are not v0.1 security claims

**Explicit statement:** Koinoweave v0.1 does **not** provide a duress PIN, a panic/silent wipe, coercion-resistant plausibly-deniable storage, or a hidden second profile. None of these may be claimed in participant-facing material, and no UI hint may imply them.

Reasons:

1. **No reliable wipe under seizure.** Flash storage, backups, swap, crash dumps, and pending exports may retain data; a wipe trigger can fail or be interrupted. Promising a wipe that fails is worse than not promising one.
2. **Evidence destruction harms the participant.** The same records that prove coercion or fraud may be the participant's defense; a wipe can destroy their own audit trail.
3. **A duress PIN is a second authentication surface.** Its presence changes device behavior in ways that are observable, testable, and sometimes compellable; false assurance invites riskier behavior.
4. **It cannot be ethically or operationally validated** at v0.1. There is no test that establishes "safe under coercion", so it cannot enter any gate as an engineering claim.

v0.1 behavior: device access control relies on the operating system's device lock; Koinoweave seals secret material with field-level authenticated encryption and minimizes stored metadata. A future duress/wipe design would require a dedicated threat-model addendum, the security review sub-record inside KW-G5, and a separate deployment authorization (not a numbered gate) with explicit participant disclosure — not a patch release.

---

## 8. `geo_zone_hash` can be brute-forced in small regions

If a capability or record carries a hash of a coarse geographic zone, that hash is a low-entropy commitment: for a small region there are few plausible candidate zones, so an observer can enumerate candidates and identify the zone. Salting does not help if the salt is published or derivable; a keyed hash helps only while the key stays secret and only against attackers without the key.

Rules for any present or future use:

- Treat `geo_zone_hash` as a coarse policy hint, never as proof of a person's location or presence.
- Never use it as sybil resistance, identity evidence, or an authorization factor for high-risk actions.
- Prefer keyed/coarse zone classes and document the entropy actually achieved; measure leakage as part of the privacy-leakage acceptance item.
- Do not include it where a field-level need does not require it.

v0.1 status: field-level semantics and any enforcement use are `[NOT IMPLEMENTED]`; review of the hint's leakage is part of the KW-G5 security sub-record. It is not a v0.1 security boundary.

---

## 9. Three evidence strengths that must not be conflated

Koinoweave records different kinds of evidence. They are not interchangeable, and a settlement or governance decision must state which class it relies on.

| Class | What it establishes | What it does not establish | Where it appears in v0.1 |
|---|---|---|---|
| **E1. A device signed a claim** | A private key was used over specific bytes at signing time (non-repudiation limited to key possession) | That the signer is a particular person; that the claim is true; that signing was voluntary; that the key was not shared or stolen | KW-002 receipt signatures; capability signatures; ledger-attributed events `[IMPLEMENTED v0.1]` |
| **E2. Witnesses claim delivery happened** | Named witness keys also signed the same receipt claim (up to 10 witnesses, KW-002) | Truth of the observation; independence of witnesses; absence of collusion or coercion; that goods reached the intended person | Witness signatures in KW-002 `[IMPLEMENTED v0.1]`; per-witness verification recorded; witness policy is per-capability (`minimum_witnesses`), not global |
| **E3. Physical receipt confirmed** | Goods are in hand; a human can confirm the physical fact | Cryptographic proof of anything; durability of the confirmation; who is entitled to future stock | Outside the protocol; may be recorded as an operator note, which is E1/E2 evidence about the note, not about the goods |

**Rule:** a signature is not a fact; a witness is not a proof; a receipt in hand is not a ledger entry. Reconciliation must label its evidence basis (KW-G4 in `docs/acceptance/gates.md`), and no offline path may upgrade E1/E2 into final settlement.

---

## 10. Explicit assumptions

| ID | Assumption | If it fails |
|---|---|---|
| A-1 | Participants and operators are fallible and may act in bad faith; evidence is not truth. | Human review and governance, not protocol, must handle it. |
| A-2 | The device OS and app are not compromised at the moment of use. | No protocol mechanism can protect against a hostile runtime; keys and plaintext are exposed. |
| A-3 | Devices may be lost, stolen, seized, and unlocked under coercion; no secure element is assumed. | Secrecy of stored/decrypted data is not guaranteed (`NOT A GUARANTEE`). |
| A-4 | Signing keys exist on the device and their custody policy is deployment-specific; key provisioning is not yet reviewed. | Impersonation and forged receipts become possible; key handling is a KW-G5 security-review sub-record item. |
| A-5 | Physical delivery is a human act outside the protocol. | Receipts attest claims, not delivery; false claims are an insider/fraud risk. |
| A-6 | Issuers may be honest, incompetent, compromised, or malicious. | Signature verification bounds forgery but not bad issuance; quota/stock limits and review are required. |
| A-7 | Participants can be coerced; no duress feature is claimed. | Safety depends on context, people, and institutions, not on this software. |
| A-8 | Connectivity may be absent for long periods; carriers may delay arbitrarily; multiple partitions may exist. | Double allocation across partitions is possible; conflicts must be preserved, not hidden. |
| A-9 | Bundle carriers can read bundle contents in v0.1. | Treat exported records as public; measure and minimize what is carried. |
| A-10 | Local clocks can be wrong or rolled back; trusted time anchors do not exist in v0.1. | Time-dependent authorization must downgrade to explicit `UNVERIFIED` handling. |
| A-11 | SQLite and the filesystem are trusted to be atomic but not to be tamper-proof against a root attacker. | Local history can be modified or rolled back; external checkpoints are needed for stronger claims. |
| A-12 | Energy, transport, supply chains, institutions, and law continue to exist and can fail independently. | Koinoweave cannot substitute for them (`docs/positioning.md`). |

---

## 11. Security Claims Register

Status meanings: **TESTED** — evidence exists in an acceptance record and is reproducible in the stated environment; **DESIGNED** — a mechanism exists in the v0.1 build or design, not yet proven by an acceptance record; **NOT A GUARANTEE** — explicitly not claimed, regardless of mechanism presence; **NOT IMPLEMENTED** — no code and no committed gate.

**Baseline note:** at v0.1 baseline, no acceptance record exists yet, so no claim in this register is `TESTED`. Rows become `TESTED` only when the referenced gate record exists for the named artifact set. This is deliberate: a claim does not become tested because code exists. The G0 fixture corpus, the independent Python validator, and a Rust fixture test consuming the same manifest are present; the combined differential evidence record and the frozen baseline record are still pending.

| # | Claim | Status | Evidence pointer | Scope / limits |
|---|---|---|---|---|
| SR-01 | Canonical encoding is deterministic across implementations | DESIGNED | KW-G0; `fixtures/contract/cases.json` (positive cases) | Only for defined object types; unknown fields/extensions handling tested separately |
| SR-02 | A modified or malformed envelope is rejected before any state change | DESIGNED | KW-G0; `fixtures/contract/cases.json` (negative cases) | Rejection proves rule-following, not enumerative security; canonicalization edge cases are the risk |
| SR-03 | Two independent validators (Rust and Python) agree on the same fixture corpus | DESIGNED | KW-G0; `tools/pyvalidator/validator.py`; the Rust test of 0.1 (removed); combined record pending. 0.2: `crates/kw-contract/tests/contract/corpus.rs`, `tools/pyvalidator_v2` over `fixtures/contract-0.2` | Agreement on fixtures is not a proof; divergence is a finding |
| SR-04 | Bundle replay/duplicate ingestion does not apply state twice | DESIGNED | KW-G1; `tests/fault-injection` | Within one device's observed history; cross-device dedupe depends on carried IDs |
| SR-05 | Reservation cannot be re-allocated on a single device | DESIGNED | KW-G1 | Single-device invariant; partitions can still conflict |
| SR-06 | Re-ingesting an event never changes state twice | DESIGNED | KW-G1 | Idempotency for identified events; identity collisions handled as errors |
| SR-07 | Local ledger tampering is detectable by hash-chain verification | DESIGNED | KW-G1 | Detects edits, not a consistent rollback/truncation or backup restore |
| SR-08 | Conflicting receipts are preserved, never silently overwritten | DESIGNED | KW-G4 | Preservation, not adjudication; completeness depends on records arriving |
| SR-09 | No offline path produces final settlement | DESIGNED | KW-G4 | `SETTLED` is reserved/absent in v0.1; absence is a code-inspection target |
| SR-10 | Crash/restart does not violate accounting invariants | DESIGNED | KW-G1 | Depends on SQLite transactional guarantees and tested injection points |
| SR-11 | Secret material is sealed with authenticated encryption at rest | DESIGNED | KW-G5 security sub-record | Field-level only; not whole-database; not against unlocked device or OS compromise |
| SR-12 | Full-database encryption at rest (SQLCipher) | NOT IMPLEMENTED | Deployment target; `docs/architecture/overview.md` §4 | Would still not be post-seizure secrecy (`NOT A GUARANTEE`) |
| SR-13 | Post-seizure secrecy of records/keys | NOT A GUARANTEE | Threat model §5d | Compelled unlock, memory, backups, and plaintext bundles remain |
| SR-14 | Participant anonymity / untraceability | NOT A GUARANTEE | Threat model §5d, §7 | No anonymity mechanism exists; no anonymity claim permitted |
| SR-15 | Resistance to RF direction finding | NOT A GUARANTEE | Threat model §3 ADV-3 | Any active radio is localizable; channels not implemented |
| SR-16 | Offline bearer-token double-spend prevention | NOT A GUARANTEE | Threat model §5a | Impossible offline by construction; no token layer exists |
| SR-17 | Sybil / infiltration / mole resistance | NOT A GUARANTEE | Threat model §5b | Only qualification and reuse signals exist; no personhood proof |
| SR-18 | A nullifier identifies a wrongdoer | NOT A GUARANTEE | Threat model §5b | Nullifier identifies presentation reuse, not a person |
| SR-19 | Anonymous membership via ZK proofs | NOT IMPLEMENTED | KW-G3 research gate; ADR-0003 | No Semaphore/Groth16 code |
| SR-20 | BLE 100 m range / sub-3 s end-to-end verification | NOT A GUARANTEE | Threat model §5c | BLE `[NOT IMPLEMENTED]`; planned KW-G2 measurement; any future number must cite a record |
| SR-21 | Duress PIN / silent wipe | NOT IMPLEMENTED | Threat model §7 | Not claimed; must not appear in participant material |
| SR-22 | Bundle payload confidentiality | NOT IMPLEMENTED | Threat model §5d, §6 | Payload readable by carrier |
| SR-23 | Trusted offline time / anchored time confidence | NOT IMPLEMENTED in 0.1; superseded by SR-28 | Threat model §6; overview §6 | Enum exists; anchors and policies do not |
| SR-24 | Full Axioweave/Traceweave contract compatibility | NOT A GUARANTEE | Threat model §5e; ADR-0001; KW-G5 cross-repo tests | Adapters only; integration gate required |
| SR-25 | Covert location inference prevented by `geo_zone_hash` | NOT A GUARANTEE | Threat model §8 | Low-entropy hash can be brute-forced in small regions |
| SR-26 | External ledger checkpoint / anti-rollback | NOT IMPLEMENTED in 0.1; superseded by SR-29 | Threat model §6; KW-G5 security sub-record | Local chain cannot prove completeness against consistent rollback |
| SR-27 | Witness signatures are recorded and verified per witness | DESIGNED | KW-G0/KW-G4; `fixtures/contract/positive/receipt-002-two-witnesses.json` | Verification does not prove witness independence, truthfulness, or presence; policy is per capability |
| SR-28 | 0.2: time is estimated from an anchor the operator sets, with an uncertainty; uncertain cases are quarantined | DESIGNED | `kw time anchor`; `security/DESIGN.md` §5; no gate record | Not a trusted time source; whoever controls clock and anchor can shift it |
| SR-29 | 0.2: a rollback is detected against an exported, signed checkpoint | DESIGNED | `docs/protocols/kw-005-ledger-checkpoint-0.2.md`; no gate record | Only if a copy was kept elsewhere; says nothing about later events; `security/RESIDUAL-RISKS.md` R-40 to R-42 |

**Maintenance rule.** No row may move to `TESTED` without a gate record naming the artifact set, environment, and commands. No row may be removed; it is superseded with a new row and a pointer, so that earlier promises remain visible. This register is referenced by `docs/adr/0005-claims-vs-deployment-authorization.md`: it is technical evidence, not deployment authorization.

---

## 12. Review status and open items

| Item | Status |
|---|---|
| Architecture review corrections integrated into docs | `[IMPLEMENTED v0.1]` (this baseline) |
| G0 fixture corpus, Python validator, Rust fixture test | present; combined differential evidence record pending |
| Threat model review by independent reviewer | `[PLANNED G5]` security sub-record |
| Adversarial testing (tampered envelopes, replay, forged receipts, witness manipulation, memory/data leakage) | `[PLANNED G5]` security sub-record |
| Key provisioning and custody policy | `[PLANNED G5]` security sub-record; blocks deployment-authorization consideration |
| Privacy leakage measurement (M7) | `[PLANNED G5]` security sub-record |
| Gate records KW-G0..KW-G5 | none |
| Deployment authorization record (institutional, not a gate) | `[NOT IMPLEMENTED]`; none exists, no pilot authorized |

No item in this document is a safety guarantee. See `docs/positioning.md` for the language rules that follow from this threat model.

*Version: v0.1 — 2026-11-07.*
