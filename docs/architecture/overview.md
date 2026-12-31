<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave — System Architecture Overview

**Document status:** corrected v0.1 baseline · **Version:** v0.1 — 2026-11-07 · **Scope:** this document wins over earlier marketing-flavoured proposal language wherever the two conflict.

## Status tags used in this document set

| Tag | Meaning |
|---|---|
| `[IMPLEMENTED v0.1]` | Agreed v0.1 implementation scope; code belongs in this repository. Acceptance evidence is tracked in `docs/acceptance/gates.md` and is **not yet complete** unless a gate record says otherwise. |
| `[PLANNED Gx]` | Designed here; no v0.1 code; acceptance of the described behavior is gated at KW-Gx in `docs/acceptance/gates.md`. |
| `[NOT IMPLEMENTED]` | No code and no committed gate in the v0.1 plan. Do not describe it as a feature. |

A status tag describes engineering scope. It is not a safety claim, a field-readiness claim, or a substitute for an acceptance record.

---

## 1. Purpose and system boundary

Koinoweave is an offline-first coordination protocol and reference implementation for mutual-aid resources. It verifies issuer grants without a network, accounts for physical stock without double-allocation, records delivery claims, moves records between devices through delay-tolerant carriers, and reconciles later. Every reconciliation result stays provisional until the evidence and the authority required by policy are present.

**Non-goals, stated up front:** Koinoweave is not an identity system, not an adjudicator, not a payment network, not a guarantee of physical safety, not an anonymity system, and not a blockchain.

### 1.1 Responsibility split across the three systems

| System | Owns | Does not own | v0.1 integration status |
|---|---|---|---|
| **Axioweave** | Authorizes participants and actions; revokes authorizations; owns the appeal process | Resource accounting, delivery, audit storage, offline operation | `[IMPLEMENTED v0.1]` action-name mapping adapter only (`crates/kw-bridge-aw`). No live Axioweave connection; live signing/revocation import against real exported contracts is `[PLANNED G5]`. |
| **Koinoweave** | Offline verification, stock allocation, delivery coordination, provisional records, local integrity and replay safety | Membership adjudication, identity proof, appeals, final settlement, physical delivery | This repository. |
| **Traceweave** | Records and audits exported events; provides an external audit surface | Adjudication; it does not rule on conflicts and does not push decisions back into Koinoweave automatically | `[IMPLEMENTED v0.1]` opt-in minimal export (`crates/kw-bridge-trace`). Live ingestion into a real Traceweave is `[PLANNED G5]`. |

Three boundary rules follow from the split:

1. **A Koinoweave capability is not an Axioweave ruling.** A verified signature proves an issuer signed a claim; it does not prove the claim is wise, just, or still current in Axioweave.
2. **A Koinoweave conflict record is evidence for humans, not a verdict.** Repeated presentation of a nullifier, or two receipts claiming the same stock, is preserved and surfaced. It never automatically and permanently revokes food, medical, or shelter access.
3. **A Traceweave record is a record.** Export is opt-in and minimal; audit does not become enforcement. Traceweave internals are not a stable external API (`docs/adr/0001-independent-repository.md`).

```
        +-------------------+          signed capability envelope          +-------------------+
        |    AXIOWEAVE      | -----------------  (KW-001, offline file) --> |                   |
        | authorization,    |                                             |    KOINOWEAVE     |
        | revocation,       | <--------------- conflict evidence --------- |  local node / CLI |
        | appeals           |        (human-managed, not automatic)       |  /future shell    |
        +-------------------+                                             +---------+---------+
                                                                                    |
                                                                   opt-in minimal export (KW-002
                                                                   receipts + ledger digest)
                                                                                    v
                                                                          +-------------------+
                                                                          |    TRACEWEAVE     |
                                                                          | recording, audit  |
                                                                          +-------------------+
```

The arrows are adapters, not trust relationships. Each side verifies what crosses the boundary against its own rules.

---

## 2. The six isolated kernels

Koinoweave is decomposed by **invariant**, not by layer or by user story. Each kernel owns exactly one system statement and is expected to keep that statement true even when its peers are absent, delayed, or faulty. Kernels exchange only contract objects and ledger events; no kernel reaches into another kernel's mutable state.

**Composition.** `crates/kw-kernel` is the composition root and device state machine. `crates/kw-storage` is infrastructure (SQLite projections, sealed secret material, durable outbox), not a kernel. `crates/kw-transport` deliberately depends on **no** other Koinoweave crate, so framing can move records without being able to interpret or mutate their business meaning.

**Isolation caveat.** At v0.1 the kernel boundaries are crate boundaries plus review discipline. Behavioral isolation under fault and adversarial conditions is a test target at `[PLANNED G1]`, not a mechanically proven property.

### 2.1 KW-Contract — no un-authorized resource mutation

Purpose: define and validate the canonical objects that may authorize or record a resource action (KW-001 capability envelope, KW-002 execution receipt), and reject everything else before any state change.

| ID | Invariant | Enforcement | On violation | Status |
|---|---|---|---|---|
| C-1 | No resource mutation is authorized by an object that fails signature verification, canonical-encoding validation, or envelope binding checks. | Validation pipeline in `crates/kw-contract`; callers must validate before any kernel state change. | Reject with a registered error code; no ledger event is written. | `[IMPLEMENTED v0.1]` types, canonical JSON, Ed25519 verification, error-code registry |
| C-2 | Time confidence is carried explicitly on the envelope and evaluated by the consumer; it is never inferred from local wall clock. | Time-confidence enum carried in contract objects; risk policy applied by the consuming kernel. | Missing/unknown confidence is treated as untrusted, not trusted. | `[IMPLEMENTED v0.1]` enum; policy evaluation `[PLANNED G1]` |
| C-3 | The error-code space is closed: unknown codes are invalid, not advisory. | Central registry in `crates/kw-contract`. | Unknown code rejects the object. | `[IMPLEMENTED v0.1]` registry |

**Not guaranteed by KW-Contract:** issuer honesty or competence; that a signed claim is true; that the issuer key was not stolen; that two independent issuers agree; full compatibility with Axioweave contracts (`docs/security/threat-model.md` §5e). Validation of a signature proves key possession over a byte string and nothing more.

### 2.2 KW-Identity — qualification verification decoupled from identifying a person

Purpose: verify that a presentation carries an issuer-attested qualification, without requiring a stable person identifier, and emit limited signals about presentation reuse.

| ID | Invariant | Enforcement | On violation | Status |
|---|---|---|---|---|
| I-1 | Qualification verification is a function of issuer-signed claims, not of a person identifier; no biometric or cross-session person link is required for a valid capability. | Identity interfaces in `crates/kw-identity`; consumers accept capability evidence, not "who is this". | Absent qualification evidence means the action is unauthorized, not that a person is denied. | `[IMPLEMENTED v0.1]` interfaces + dev-only nullifier boundary; no ZK |
| I-2 | A nullifier conflict is evidence of reuse of a presentation, not proof about a person, and does not by itself revoke access. | Conflict is emitted as a record for human review; no automatic revocation path. | Conflict preserved and surfaced; state is not silently rewritten. | `[IMPLEMENTED v0.1]` boundary; policy `[PLANNED G3]` |
| I-3 | The dev-only nullifier boundary is replaceable without changing the contract wire format. | Nullifier is behind an interface; contract envelopes do not encode a proof system. | Replacement requires the KW-G3 research gate, not a wire change. | `[PLANNED G3]` for any ZK replacement; boundary `[IMPLEMENTED v0.1]` |

**Not guaranteed by KW-Identity:** anonymity; personhood; sybil resistance; detection of a mole or a copied credential; attribution of a wrongdoer from a nullifier. Semaphore/Groth16 anonymous membership is `[NOT IMPLEMENTED]` and is not a v0.1 claim.

### 2.3 KW-Transport — the network may delay, duplicate, or reorder, but never change message meaning

Purpose: move opaque records between devices through delay-tolerant carriers, preserving byte meaning and making corruption, duplication, and expiry explicit.

| ID | Invariant | Enforcement | On violation | Status |
|---|---|---|---|---|
| T-1 | A reassembled payload is byte-identical to the framed payload, or the receiver gets an explicit integrity failure. | Fragmentation/reassembly plus CRC32 for fast rejection and SHA-256 for content identity. | Discard with explicit error; never repair by guesswork. | `[IMPLEMENTED v0.1]` offline bundle framing, fragmentation, CRC/SHA-256 |
| T-2 | Re-ingestion of the same content never changes state twice. | Content-addressed IDs; dedupe before application. | Duplicate is acknowledged and dropped without a state transition. | `[IMPLEMENTED v0.1]` dedupe |
| T-3 | Expiry is an explicit outcome, not a silent drop that alters accounting. | TTL metadata; consumer records expired-on-arrival. | Bundle marked expired; reconciliation sees a known gap, not a missing record. | `[IMPLEMENTED v0.1]` TTL field handling |
| T-4 | Transport never interprets or mutates contract meaning. | `crates/kw-transport` has no Koinoweave kernel dependencies; payload is opaque bytes. | Framing errors are reported; business validation happens after unwrap. | `[IMPLEMENTED v0.1]` crate boundary |

**Not guaranteed by KW-Transport:** delivery, latency bounds, range, ordering, confidentiality. v0.1 bundles are integrity-protected and signature-verifiable but **not encrypted**; anyone who obtains a bundle can read its payload. BLE, Wi-Fi Direct, and Nostr channels are `[NOT IMPLEMENTED]`.

### 2.4 KW-Allocation — reserved stock cannot be re-allocated

Purpose: account for physical stock and reservations such that a committed reservation cannot be promised to a second recipient.

| ID | Invariant | Enforcement | On violation | Status |
|---|---|---|---|---|
| A-1 | At any committed state, reserved + issued stock does not exceed on-hand stock for the same stock item and custodian. | Transactional accounting in `crates/kw-allocation`; projection consistency checks in storage. | Operation rejected before commit; existing reservations untouched. | `[IMPLEMENTED v0.1]` stock/reservation/delivery accounting |
| A-2 | Reservation transitions are monotonic and not repeated: available -> reserved -> delivered or released; no backward or duplicate transition. | State machine on reservation records; idempotent event application. | Replayed or conflicting transition is rejected or preserved as a conflict, not applied twice. | `[IMPLEMENTED v0.1]` |
| A-3 | Every allocation mutation has a corresponding ledger event, and the projection can be rebuilt from the log. | Ledger append in the same unit of work as projection update; rebuild path tested. | Missing projection is repairable; missing ledger event is a bug and a gate failure. | `[IMPLEMENTED v0.1]` (rebuild verification `[PLANNED G1]`) |

**Not guaranteed by KW-Allocation:** that the operator counted stock correctly; fairness of allocation; that two disconnected partitions cannot each reserve the same physical item. Cross-partition double allocation is an unavoidable offline condition; it is handled by preserving conflicts and labeling settlement provisional, not by pretending detection can be complete.

### 2.5 KW-Settlement — offline acceptance is provisional, never final settlement

Purpose: reconcile receipts and claims, classify their status honestly, and preserve every conflict.

| ID | Invariant | Enforcement | On violation | Status |
|---|---|---|---|---|
| S-1 | No offline computation produces `SETTLED`. | State model in `crates/kw-settlement`; final transition requires reconciliation evidence and policy authority. | Only `LOCALLY_VALID` / `ACCEPTED_AT_RISK` outcomes are emitted offline. | `[IMPLEMENTED v0.1]` provisional reconciliation; `SETTLED` `[NOT IMPLEMENTED]` (reserved) |
| S-2 | Conflicting receipts are preserved as conflict records; reconciliation never deletes or silently overwrites an earlier claim. | Append-only conflict records referencing both claims. | New claim does not replace old claim; both remain visible. | `[IMPLEMENTED v0.1]` |
| S-3 | Reconciliation results state their evidence basis; a missing consumption record yields unknown, not "clean". | Evidence pointers on each classification; partial-evidence fields. | Report labels gaps explicitly. | `[PLANNED G4]` for measurement; basis fields `[IMPLEMENTED v0.1]` |

**Not guaranteed by KW-Settlement:** the truth of a receipt; detection when records are missing; adjudication of who is at fault; that a provisional label reaches every user interface that should show it. State terminology is fixed in `docs/adr/0004-provisional-settlement.md`.

### 2.6 KW-Ledger — re-ingesting an event never changes state twice

Purpose: provide an append-only, hash-chained log of accepted events that makes replay idempotent and local tampering evident.

| ID | Invariant | Enforcement | On violation | Status |
|---|---|---|---|---|
| L-1 | Re-ingesting an event with the same identity/content never applies its state change twice. | Event IDs plus content hashes; idempotent apply in the composition root. | Duplicate is recorded/acknowledged and skipped. | `[IMPLEMENTED v0.1]` hash-chained append-only log |
| L-2 | Local tampering with recorded history is detectable by chain verification. | Each entry commits to its predecessor hash. | Verification fails and the ledger is treated as untrusted until explained. | `[IMPLEMENTED v0.1]` local detection; external checkpoint `[NOT IMPLEMENTED]` |
| L-3 | The ledger stores events and evidence, never adjudications. | Kernel boundary; no adjudication API. | A would-be ruling stays a conflict record elsewhere. | `[IMPLEMENTED v0.1]` by construction/review |

**Not guaranteed by KW-Ledger:** completeness against a full-device rollback or backup restore; protection against a party who can rewrite both the log and the checkpoint; global consensus; deletion of the device. External checkpointing/anchoring is `[NOT IMPLEMENTED]` and is a known limitation in `docs/security/threat-model.md`.

### 2.7 Kernel dependency map (as built in `Cargo.toml`)

```
                       +----------------+
                       |  kw-contract   |  canonical objects, errors, signatures
                       +--------+-------+
                                |
        +----------------+------+-------+------------------+
        v                v              v                  v
  kw-identity      kw-allocation   kw-settlement      (others validate here)
        |                |              |
        |                +------+-------+ 
        |                       |
        v                       v
  kw-kernel  <--------  kw-storage  <-------- kw-ledger
  (composition root,    (projections,            (append-only
   device state machine) sealed secrets,          hash chain)
                          durable outbox)

  kw-transport  -- no Koinoweave crate dependencies; moves opaque payloads
  kw-bridge-aw  -- kw-contract only (action-name mapping)
  kw-bridge-trace -- kw-contract + kw-ledger (opt-in minimal export)
```

`kw-kernel` currently does not depend on `kw-transport`: bundle exchange is composed at the CLI/daemon boundary in v0.1, not inside the kernel state machine. See the inconsistency note in the delivery report; if the build changes, this diagram is updated, not silently reinterpreted.

---

## 3. Why KW-Allocation is the foundation, and why e-cash is optional

Mutual aid fails first at the shelf, not at the payment rail. The scarce resource is a countable physical quantity — food, medicine, blankets, fuel, shelter slots — and the failure that matters is promising the same unit twice. That failure is a stock-accounting failure, present with or without any token.

1. **Allocation must work with zero connectivity and zero counterparty.** A community can count and reserve physical stock with no issuer, no mint, no network. Stock accounting therefore sits below settlement: receipts only mean something once reservations and deliveries are accounted for.
2. **Bearer-token settlement cannot detect offline double-spend.** Cashu-style blind-signature tokens are bearer secrets: two copies presented to two disconnected recipients both verify locally. Blind signatures unlink issuance from redemption; they do not make a token un-copyable. Offline "final" token acceptance would be a false claim (threat model §5a). Cashu/BDHKE and NUT-07 state checks are `[NOT IMPLEMENTED]`; they are an optional experimental backend permitted only after KW-G4 (`docs/adr/0003-resource-ledger-before-ecash.md`).
3. **A token adds issuance trust, not stock truth.** Tokens require a mint, a redemption policy, and an online or at-risk acceptance decision. Physical stock accounting requires only honest counts and monotonic reservation transitions.
4. **Settlement is a projection over receipts, not the source of truth.** `KW-Settlement` consumes records produced by allocation and delivery. If settlement disappears, stock still needs to be accounted for; if allocation disappears, settlement has nothing trustworthy to reconcile.

```
+-------------------------------------------------------+
|  OPTIONAL: e-cash settlement backend (Cashu/BDHKE)    |
|  optional experimental track, only after KW-G4;       |
|  never the accounting source; [NOT IMPLEMENTED]       |
+---------------------------+---------------------------+
                            | receipts / value claims
+---------------------------v---------------------------+
|  KW-Settlement: provisional classification + conflicts |  [IMPLEMENTED v0.1: provisional]
+---------------------------+---------------------------+
+---------------------------v---------------------------+
|  KW-Allocation: stock, reservation, delivery accounting |  [IMPLEMENTED v0.1]  <-- foundation
+---------------------------+---------------------------+
+---------------------------v---------------------------+
|  KW-Contract: authorization + canonical evidence        |  [IMPLEMENTED v0.1]
+-------------------------------------------------------+
   KW-Identity supplies qualification evidence; KW-Ledger supplies integrity;
   KW-Transport supplies movement. None of them can make stock disappear.
```

The stack is deliberately not "token first". Identity qualification and ledger integrity are supporting facilities; allocation is the load-bearing floor.

---

## 4. Deployment shapes

| Shape | Runtime | Storage / secrets | Exchange medium | v0.1 status |
|---|---|---|---|---|
| **Linux CLI (`kw`)** | Rust binary in `apps/kw-cli` | SQLite projections; field-level authenticated encryption for sealed secret material | Bundle files, stdin/stdout, printed bundle text | `[IMPLEMENTED v0.1]` |
| **Linux daemon (`koinod`)** | Minimal long-running loop in `apps/koinod` | Same as CLI | File drop / removable media | `[IMPLEMENTED v0.1]` minimal loop; not a network server |
| **Android native shell (target)** | Rust core behind a native shell (JNI boundary) | SQLCipher deployment target; field-level sealed secrets in v0.1 | QR bundle display/scan, file/SAF, BLE | `[PLANNED G2]` (QR/file first, then BLE); SQLCipher `[NOT IMPLEMENTED]` (deployment target) |
| **iOS shell** | Not scheduled | — | — | `[NOT IMPLEMENTED]` |
| **Relay / multi-hop node** | Another `koinod` instance carrying bundles | Same | Store-and-forward via removable media | `[IMPLEMENTED v0.1]` store-and-forward carrying via files; measured multi-hop `[PLANNED G2]` |

**Status caveat.** At the v0.1 code freeze, every workspace crate builds and every entry point runs. `kw-kernel` implements admission, two-phase witnessed delivery, bundle exchange, reconciliation and deterministic replay with tests; `kw-identity` is an explicit *not-implemented* boundary (no ZK); the Axioweave/Traceweave bridges are mapping/export adapters, not live integrations. The status matrix in §7 is the quick reference; `docs/acceptance/gates.md` remains the authority for gate evidence, and local test passes do not constitute an accepted gate record.

Deployment constraints that shape the architecture:

- **No always-on network assumption.** Nothing in the core may require a reachable server, DNS, or clock authority.
- **Secrets at rest are field-level sealed, not whole-database encrypted.** Full-database SQLCipher is a deployment target (`[NOT IMPLEMENTED]`), and even when present it is not post-seizure secrecy against an unlocked device (threat model §5d).
- **The daemon is not a privilege boundary.** `koinod` runs with the user's permissions; there is no privileged helper in v0.1.

---

## 5. End-to-end data flow for the first demo

The first demo is a **two-process Linux demo**, not a field device demonstration. It exercises the supported v0.1 path; its acceptance status is tracked at KW-G2 in `docs/acceptance/gates.md`.

```
  AXIOWEAVE (external, not connected in v0.1)
      |
      |  [1] signed KW-001 capability envelope (canonical JSON + Ed25519)
      v
 +----------------------------------------------------------------------+
 | PARTICIPANT A: kw CLI / kw-kernel                                     |
 |                                                                       |
 |  [2] import + offline validation (kw-contract)                        |
 |        - canonical encoding, signature, issuer binding, time confidence|
 |        - registered error codes only; reject before state change      |
 |                     |                                                 |
 |                     v                                                 |
 |  [3] stock reservation (kw-allocation) ------> ledger event (kw-ledger)|
 |        - monotonic transition, no re-allocation   |                   |
 |        - durable outbox                                v              |
 |        - SQLite projection (kw-storage) <---- sealed secrets, outbox  |
 |                     |                                                 |
 |  [4] physical delivery: a human hands over goods (outside protocol)   |
 |                     |                                                 |
 |  [5] signed KW-002 receipt (kw-contract) -----> ledger event          |
 |        - binds reservation, recipient, quantity, time confidence      |
 |                     |                                                 |
 |  [6] bundle framing (kw-transport)                                    |
 |        - fragment, CRC32, SHA-256 content id, TTL, dedupe key         |
 +---------------------+-------------------------------------------------+
                       |
                       |  carrier: file copy / removable media /
                       |  file/removable media in v0.1 (QR display/scan is [PLANNED G2])
                       v
 +----------------------------------------------------------------------+
 | PARTICIPANT B (or relay then B)                                       |
 |  [7] ingest: dedupe -> reassemble -> integrity check -> validate      |
 |  [8] reconcile (kw-settlement)                                        |
 |        - LOCALLY_VALID or ACCEPTED_AT_RISK, never SETTLED offline     |
 |        - conflicting receipts preserved as conflict records           |
 |  [9] optional opt-in minimal export (kw-bridge-trace)                 |
 +---------------------+-------------------------------------------------+
                       |
                       v
              TRACEWEAVE (audit import NOT IMPLEMENTED in v0.1)
```

| Step | What it proves when it succeeds | v0.1 status |
|---|---|---|
| [1] capability issuance | An issuer key signed this envelope; not that the decision is fair or current | adapter only `[IMPLEMENTED v0.1]`; live Axioweave integration `[PLANNED G5]` |
| [2] offline validation | Integrity and authorization shape are valid under local policy | `[IMPLEMENTED v0.1]` |
| [3] reservation | Stock was accounted once on this device at this time | `[IMPLEMENTED v0.1]` |
| [4] delivery | Nothing at the protocol level; this is a human act | out of scope |
| [5] receipt | The receiving key signed a delivery claim | `[IMPLEMENTED v0.1]` |
| [6] bundle | Bytes are framed, identifiable, integrity-checkable, expirable | `[IMPLEMENTED v0.1]` |
| [7] ingest | Same meaning, no duplicate application, explicit corruption failure | `[IMPLEMENTED v0.1]` |
| [8] reconciliation | A provisional classification with preserved conflicts | `[IMPLEMENTED v0.1]` provisional; `SETTLED` `[NOT IMPLEMENTED]` |
| [9] export | An opt-in audit record left the device | `[IMPLEMENTED v0.1]` export module; Traceweave import `[NOT IMPLEMENTED]` |

**Carrier note.** The v0.1 baseline carrier is a file or removable medium. QR bundle display/scanning and BLE are `[PLANNED G2]` and not part of the v0.1 baseline. A bundle does **not** provide confidentiality: treat it as readable by anyone who holds it.

---

## 6. Time model: trusted anchor plus bounded drift

Time is an input to authorization, not a property Koinoweave can observe. An offline device cannot know the current wall-clock time unless it was told.

```
 anchor record (signed by a trusted time source / coordinator)
        t0 ..................................... t0 + max_drift
        |<---------- VALID WINDOW -------------->|<--- STALE ----->
 local monotonic elapsed time bounds ordering inside a powered session;
 wall clock is advisory only and may be wrong or rolled back.
```

Rules:

1. **Every contract object carries a time-confidence class** (`TRUSTED_ANCHOR`, `DEGRADED`, `UNVERIFIED`; time-confidence enum `[IMPLEMENTED v0.1]`); consumers never infer confidence from the local wall clock.
2. **Effective time is bounded by the anchor and the policy drift bound.** Before/after-window judgments use the anchor interval, not a point estimate.
3. **`UNVERIFIED` time must not silently authorize high-risk actions.** High-risk actions include: releasing stock above a policy quota, accepting a receipt that changes stock accounting, and presenting qualification for a restricted resource. With `UNVERIFIED` time the device must either refuse, or require an explicit, recorded operator acknowledgment with a stated reason in the ledger — never a silent pass.
4. **Power loss resets elapsed-time confidence.** Monotonic elapsed time only bounds intervals inside one powered session; after restart without a fresh anchor, confidence degrades until re-anchored.
5. **Local policy modes make the consequence explicit.** Time policy (for example a strict mode that quarantines boundary-uncertain admissions and retains the quarantined envelope) and degraded-time admission are policy configuration; quarantined material is retained and surfaced, never silently discarded.
6. **Drift bounds, risk classes, and quotas are versioned policy configuration, not protocol constants.** They are decided by experiment and deployment risk tolerance (`docs/acceptance/gates.md` §6).

v0.1 reality: operator-supplied time anchors, bounded drift degradation, and STRICT/ALLOW_DEGRADED boundary handling are `[IMPLEMENTED v0.1]` in `kw-kernel` (tested). *Verified* external time sources and anchor authentication remain `[NOT IMPLEMENTED]`; the architecture must not be read as if a cryptographic time authority exists. Any v0.1 demo that needs time must show operator-provided anchors with the recorded confidence marking.

---

## 7. Status matrix

| Area | Status | Evidence / gate |
|---|---|---|
| KW-001 / KW-002 contract types, canonical JSON, Ed25519 verification | `[IMPLEMENTED v0.1]` | KW-G0 |
| Closed error-code registry, time-confidence enum | `[IMPLEMENTED v0.1]` | KW-G0 |
| KW-Ledger: hash-chained append-only log | `[IMPLEMENTED v0.1]` | KW-G1 |
| KW-Storage: SQLite projections, sealed secret material, durable outbox | `[IMPLEMENTED v0.1]` | KW-G1 |
| KW-Allocation: stock / reservation / delivery accounting | `[IMPLEMENTED v0.1]` | KW-G1 |
| KW-Settlement: receipt reconciliation, preserved conflict records, provisional only | `[IMPLEMENTED v0.1]` | KW-G4 research (receipt reconciliation only; no e-cash) |
| KW-Transport: offline bundle framing, fragmentation, CRC/SHA-256, dedupe, TTL | `[IMPLEMENTED v0.1]` software layer; no radio driver | KW-G2 (software half) |
| KW-Kernel: device state machine, offline ingestion / delivery / replay | `[IMPLEMENTED v0.1]` | KW-G1 (tests: `crates/kw-kernel/tests/flow.rs`) |
| KW-Identity: interfaces + dev-only nullifier boundary | `[IMPLEMENTED v0.1]` boundary + honest NotImplemented only; no ZK | KW-G3 research gate |
| KW-Bridge-AW: action-name mapping adapter | `[IMPLEMENTED v0.1]` mapping only; NOT connected to Axioweave | KW-G5 |
| KW-Bridge-Trace: opt-in minimal export | `[IMPLEMENTED v0.1]` export adapter only; no Traceweave ingestion | KW-G5 |
| `kw` CLI, minimal `koinod` loop | `[IMPLEMENTED v0.1]` | demo: `scripts/demo_offline_handoff.sh` |
| Dual-validator conformance evidence (Rust + Python over shared fixtures) | `[IMPLEMENTED v0.1]` local evidence; no dated gate record yet | Rust fixture test of 0.1 (removed with generation 0.2), `tools/pyvalidator/validator.py`, `fixtures/contract/` |
| Fault / restart / idempotency evidence | `[IMPLEMENTED v0.1]` local tests; no accepted simulation record yet | `crates/kw-kernel/tests/flow.rs`, `tests/integration/tests/offline_handoff.rs` |
| Android native shell, QR bundle exchange, BLE transport | `[PLANNED G2]` | KW-G2 |
| BLE, Wi-Fi Direct transports; optional Nostr/matrix relay integration | `[NOT IMPLEMENTED]` | KW-G2 (BLE); optional experimental Nostr under KW-G5 |
| Cashu / BDHKE e-cash, NUT-07 | `[NOT IMPLEMENTED]` | optional experimental backend only after KW-G4 (§3) |
| Semaphore / Groth16 anonymous membership | `[NOT IMPLEMENTED]` | KW-G3 research gate |
| Duress PIN / silent wipe | `[NOT IMPLEMENTED]` (not a v0.1 security claim) | threat model §6 |
| Full-database SQLCipher encryption | `[NOT IMPLEMENTED]` (field-level sealing exists) | security review (KW-G5 sub-record) / deployment |
| Real trusted-time anchors | `[NOT IMPLEMENTED]` | KW-G1 |
| Live Axioweave signing/revocation; Traceweave ingestion | `[PLANNED G5]` | KW-G5 |
| External ledger checkpoint / anti-rollback anchor | `[NOT IMPLEMENTED]` | KW-G5 security review sub-record |
| `SETTLED` final settlement state | `[NOT IMPLEMENTED]` in v0.1; simulated-authority evidence `[PLANNED G4]` | ADR-0004, KW-G4 |

**Reading the matrix.** "Implemented" means the v0.1 code path is in scope and built; it does not mean accepted. Acceptance is per gate record (`docs/acceptance/gates.md`), and no gate record may be inferred from this table.

---

## 8. Related documents

- `docs/adr/0001-independent-repository.md` — repository and protocol independence from Axioweave/Traceweave.
- `docs/adr/0002-six-kernel-architecture.md` — why four modules became six kernels.
- `docs/adr/0003-resource-ledger-before-ecash.md` — allocation-first, token skepticism.
- `docs/adr/0004-provisional-settlement.md` — state meanings and non-overwrite rule.
- `docs/adr/0005-claims-vs-deployment-authorization.md` — evidence is not authorization.
- `docs/security/threat-model.md` — adversaries, corrected limitations, claims register.
- `docs/acceptance/gates.md` — KW-G0..KW-G5, evidence template, performance plan.
- `docs/protocols/README.md` — protocol document index.

*Version: v0.1 — 2026-11-07.*
