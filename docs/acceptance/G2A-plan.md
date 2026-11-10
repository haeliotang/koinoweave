<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# KW-G2A — Real Two-Device Offline Handoff (Implementation Plan)

**Status:** `[PLANNED]` — planning only. No Android shell, no FFI crate and no hardware evidence
exist yet. This document does not claim any G2A validation.

**Date:** 2026-11-07 · **Candidate baseline:** `v0.1.0-rc.1` (`e29502c…`) with the G0/G1
producer evidence package under `docs/acceptance/records/G0-G1-2026-11-07/`.

## 1. Objective

Prove the same application-level contract that G0/G1 validated on one machine across **two
physical Android devices with no internet connection**, using the existing KW-001/KW-002/KW-003
artifacts and the existing `kw-kernel` state machine:

1. device A imports a valid capability and reserves stock;
2. the capability/receipt data crosses an offline medium (file or QR/text);
3. device B verifies signatures independently, records the delivery and signs a receipt;
4. both devices are force-stopped and restarted, imports are repeated, and state is recovered;
5. local event histories remain explainable and conflicting records are preserved, not resolved;
6. no device claims global inventory consistency or final settlement.

G2A is deliberately **not** a transport-feature gate. Its purpose is to prove that the offline
contract survives physical separation, process death, duplicate delivery of artifacts and clock
disagreement. New transports are added only after this loop is reproducible.

## 2. Scope and non-goals

### In scope

- Two physical Android devices, airplane mode / no Wi-Fi / no cellular data, no relays, no cloud.
- File exchange (SAF/document picker or app-private share) as the primary medium.
- QR/text bundle exchange using the existing KWQ1 text bundle format (`kw-transport`).
- Minimal native Android shell over the existing kernel through a narrow FFI boundary.
- Device identity public-key exchange, issuer trust setup, manual/operator time anchor.
- Capability import, stock registration, delivery prepare/commit, receipt bundle export/import,
  reconciliation and replay verification.
- Restart / force-stop recovery, duplicate imports, clock-drift and expiry-boundary tests,
  two-station offline double-spend conflict preservation.

### Explicit non-goals (must not creep into G2A)

- BLE, Wi-Fi Direct, mDNS, Nostr, libp2p or any radio driver (G2B/G2C).
- Multi-hop store-and-forward, routing, flood control (G2C).
- Semaphore/Groth16 anonymous qualification, nullifiers (G3).
- Cashu/BDHKE e-cash, NUT-07, final settlement (G4).
- Any new governance logic; Axioweave AW-001 frozen contracts must not be modified (G5).
- Production-grade secure key storage claims beyond app-private storage + `0600` key file.
- Claims that the demo is safe for a real protest, disaster zone or any field deployment.

## 3. Architecture boundary

```
┌───────────────────────────── Android app (Kotlin, no business logic) ─────────────────────────────┐
│  Screens: Identity · Trust · Capability · Stock · Delivery · Bundle · Status/Reconcile/Replay     │
│  File/SAF I/O · QR text display (and optional scan adapter) · operator confirmations             │
└───────────────────────────────────────────┬──────────────────────────────────────────────────────┘
                                            │ JSON commands / JSON responses over one narrow FFI API
┌───────────────────────────────────────────▼──────────────────────────────────────────────────────┐
│  crates/kw-ffi (new): C ABI, JSON envelope, stable KW-* error passthrough, no business logic       │
│  open(data_dir?, clock?) · close · command(json) -> json · version                                 │
└───────────────────────────────────────────┬──────────────────────────────────────────────────────┘
                                            │ existing public kernel API only
┌───────────────────────────────────────────▼──────────────────────────────────────────────────────┐
│  kw-kernel (unchanged state machine) · kw-contract · kw-transport · kw-storage etc.               │
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Rules:

1. **No second business state machine.** Kotlin must not re-implement validation, reservation,
   receipt or reconciliation logic. Every state change goes through `kw-kernel`.
2. `kw-ffi` is a transport adapter: it parses a JSON command, calls one public kernel method,
   serialises a JSON response, maps `KernelError` to `{"ok":false,"code":"KW-…","detail":"…"}`
   and never exposes secret key material.
3. Command names mirror the CLI subset (open/status/trust/peer/time/stock/capability/delivery/
   bundle/receipt/reconcile/replay/audit). Contract tests assert CLI vs FFI semantic equivalence
   for the same JSON inputs (same state digests), so the two entry points cannot drift.
4. Android keeps the device directory in app-private storage. v0.1 continues to use the `0600`
   keystore file + field-level sealed secrets; Android Keystore wrapping is a documented future
   hardening item, not a G2A claim.
5. QR scanning is optional in the first pass. If a scanner dependency is added, it may only
   decode KWQ1 text lines; decoding/validation of artifacts remains in the kernel.

## 4. Hardware and test protocol

### 4.1 Required rig

- Two physical Android devices, preferably different models (one low-end).
- Both with current OS build fingerprints captured; developer mode available for force-stop and
  clock changes.
- Build artifact: APK SHA-256 + Android build git SHA. Rust library built from the same candidate
  commit, `Cargo.lock` SHA-256 recorded.
- A clean operator checklist and network-off verification (airplane mode + Wi-Fi off + no SIM
  data; record screenshots of connectivity state).

### 4.2 Preconditions

1. Candidate commit/tag and G0/G1 evidence package identified.
2. Issuer public key + policy digest exchanged out of band; trust record configured on both
   devices (or imported via a trust exchange bundle — no open application endpoint).
3. Device identity public keys exchanged (QR text or file) and added as peer keys on the peer.
4. Operator time anchors recorded on both devices with explicit uncertainty.
5. A test capability issued with bounded quantity, bounded offline uses and no witnesses for the
   core loop (witnessed variant is a separate scenario).

### 4.3 Scenario matrix

| ID | Scenario | Steps (abridged) | Required outcome | Evidence |
| --- | --- | --- | --- | --- |
| S1 | Happy path, file medium | A admits capability + reserves; export bundle; transfer file; B imports, reconciles; A imports B receipt bundle | Both sides verify signatures; no conflicts; replay consistent; no settlement claim | Exported bundles, both replay outputs, screenshots, file hashes |
| S2 | Happy path, QR/text medium | Same as S1 with KWQ1 text bundle displayed/typed or scanned | Byte-identical bundle after decode; same state as S1 | QR frames/text, decoded bundle digest |
| S3 | Restart before commit | A prepares delivery, force-stop, restart, resume/cancel | Reservation durable; no receipt; cancel returns stock; replay consistent | Before/after status and replay logs |
| S4 | Restart after commit | A commits, force-stop, restart; B imports after restart | Receipt + outbox durable; duplicate import idempotent; replay consistent | Outbox count, receipt digest, logs |
| S5 | Duplicate import | Import the same bundle twice on B; re-run reconcile | Second import reports duplicate; conflicts/state unchanged | Import reports, reconciliation digest |
| S6 | Receiver restart mid-flow | B imports part of two bundles, restart, import the rest | Event history explains order; replay consistent; no partial state claimed | Logs, replay output |
| S7 | Clock drift | Set device clocks apart by ±2h; record anchors; attempt delivery | Window decisions respect anchors/uncertainty; unsafe boundary yields quarantine/reject/pending review, never silent admission | Status/replay logs with time confidence |
| S8 | Expiry boundary | Capability near expiry; attempt at boundary on both devices | STRICT policy quarantines/rejects uncertain boundary; no unsafe execution | Status screens |
| S9 | Offline double-spend | Same single-use capability copied to two isolated stations; each delivers; bundles later converge | `OVER_QUANTITY` / `OVER_USE` conflicts preserved; no `SETTLED`; no automatic punishment | Both bundles, reconciliation output, screenshots |
| S10 | Corrupted medium | Flip bytes / drop a QR line / truncate bundle file | Explicit KW-5002/KW-5007 rejection; no state change; retry works | Error screens, state hashes |
| S11 | Witness shortfall | Capability requires 2 witnesses; only 1 signs; pending-review allowed | Receipt stored as `PENDING_REVIEW`; reconciliation preserves `WITNESS_SHORTFALL` warning | Receipt JSON, reconciliation output |
| S12 | Replay integrity | Export audit snapshot + replay on each device after all steps | Chain verifies; projections match; mismatches reported, never silently repaired | Replay JSON, audit export digests |

For every scenario record: date/time, operator, device model, OS build, app build hash, commands/
screens, raw logs, bundle/receipt digests, and the final replay output.

### 4.4 Evidence capture

- In-app JSON export (status/replay/audit) saved off-device for the record.
- `adb logcat` capture around force-stops and imports (no secrets).
- Screenshots of key states and connectivity-off state.
- SHA-256 of every transferred bundle and of the APK.
- A signed/dated operator statement; no claim may exceed what the raw artifacts show.

## 5. G2A acceptance criteria

G2A passes only when all of the following hold:

1. S1–S12 executed on two physical devices with network disabled, each with recorded evidence.
2. No scenario produces a false `settled` claim; conflicts remain preserved and explainable.
3. Both devices' replay check passes after the final restart; exported audit snapshots are
   independently re-verifiable against the recorded digests.
4. Duplicate import and force-stop recovery never double-count stock or receipts.
5. Clock-drift/boundary scenarios never silently authorize an uncertain action.
6. The G2A record is dated, artifact-digest-bound, and marked `VALIDATED` (producer evidence) but
   **not** `GRANTED` until an independent reviewer reproduces it.
7. No BLE/ZK/Cashu/governance scope is mixed in; AW-001 remains untouched.

## 6. Task backlog (next executable work)

| ID | Task | Output / DoD | Depends on |
| --- | --- | --- | --- |
| G2A-T01 | Independent reproduction of G0/G1 evidence record | A reviewer-run record with own logs/env/statement; GRANTED decision by the authority, not by the agent | G0/G1 record |
| G2A-T02 | Create `crates/kw-ffi` skeleton | C ABI `kw_open`, `kw_command`, `kw_close`, `kw_version`; JSON error mapping; unit tests with in-memory/temp dirs; no business logic | — |
| G2A-T03 | FFI command surface (read-only) | `status`, `capability list`, `stock list`, `receipt list`, `replay`; contract tests comparing FFI vs CLI state digests | T02 |
| G2A-T04 | FFI command surface (state-changing) | `trust add`, `peer add`, `time anchor`, `stock add`, `capability import`, `delivery prepare/commit/cancel`, `bundle import/export`, `reconcile`; same contract tests | T03 |
| G2A-T05 | Android app skeleton | Minimal native Kotlin app, one Activity + screen nav, app-private device dir, file picker/SAF; no business logic | T02 |
| G2A-T06 | FFI JNI/NDK build integration | Reproducible `aarch64-linux-android` build; APK SHA recorded; debug build instructions | T05 |
| G2A-T07 | Identity + trust exchange UI | Show own public key as text/QR; import peer public key; trust issuer + policy digest; replay/status visibility | T04, T05 |
| G2A-T08 | Capability + stock UI | Import capability file/QR, display status/quarantine reason; register stock; recheck quarantines after anchor | T07 |
| G2A-T09 | Delivery prepare/commit UI | Two-phase flow with explicit reservation and witness policy display; pending-review visibility; crash-safe resume | T08 |
| G2A-T10 | Bundle export/import + QR text | Export receipt bundle; show KWQ1 lines; import via file or pasted/scanned text; show import report | T09 |
| G2A-T11 | Reconciliation + replay UI | Show provisional status, conflicts (kind/severity/observed/limit), replay result; never render "settled" | T10 |
| G2A-T12 | Force-stop/restart test harness | Scripted adb scenarios S3/S4/S6; captures status/replay before/after; evidence folder template | T11 |
| G2A-T13 | Duplicate-import & corruption harness | S5/S10 automation with bundle hash/state assertions | T10 |
| G2A-T14 | Clock-drift & boundary harness | S7/S8 procedure, expected outcomes and operator checklist | T11 |
| G2A-T15 | Two-station double-spend scenario | S9 on devices (or one device + second device as station); conflict preservation evidence | T11 |
| G2A-T16 | G2A evidence record + independent reproduction | Dated record with manifest, raw logs, device metadata, reviewer statement; GRANTED only by authority | T01, T12–T15 |
| G2A-T17 | Security/privacy review scope for G5 | Threat-model delta for Android shell/FFI; no implementation claims | T16 |

## 7. Risks and open questions

- **Android process lifetime**: force-stop/restart is not the same as kernel panic or power loss;
  G2A must state that limitation and leave true power-loss testing to a later hardware gate.
- **Keystore**: app-private file + `0600` is not hardware-backed key storage; the record must not
  claim post-seizure secrecy. Android Keystore wrapping is a future hardening item.
- **File system / SAF semantics**: document picker copies vs direct paths can change hashes; the
  record must capture the exact transfer method.
- **QR density and typing**: large bundles need chunked KWQ1 lines; test worst-case bundle size
  and whether text/QR is practical before promising it.
- **Clock manipulation**: device clock setting is operator-controlled in tests; the record must
  distinguish "operator set clock" from "attacker changed clock".
- **Witness independence**: G2A keeps witness scenarios minimal; do not overstate corroboration.
- **UI accidental double-commit**: the UI must rely on kernel idempotency, not disable-button
  logic alone.

## 8. G2A record template (to be filled only by an actual run)

```
record_id: G2A-<date>
candidate_tag / product_sha / evidence_revision
devices: [model, OS build fingerprint, serial-hash, app APK sha256]
build: target triple, rustc/cargo versions, Cargo.lock sha256
network_off_evidence: screenshots + adb state
scenarios: S1..S12 -> pass/fail/unknown + log paths + bundle digests
final_replay: both devices, chain_ok, projections_match, digest
conflicts: preserved conflict ids (if any)
status_vocabulary: IMPLEMENTED / VALIDATED / GRANTED; GRANTED=false until independent review
non_claims: no radio, no ZK, no e-cash, no final settlement, no pilot authorization
```

## 9. Progress (2026-11-07)

| Task | State |
| --- | --- |
| G2A-T01 kit | **kit present**, independent review still pending: `docs/acceptance/G2A-T01-reproduction-kit.md` |
| G2A-T02 read-only FFI | **interface draft + producer self-check**: `crates/kw-ffi`, header, tests; not `VALIDATED`, not reviewed |
| G2A-T03 CLI/FFI equivalence (read-only) | **producer self-check passed** (see `docs/acceptance/G2A-T02-T03.md`); not a gate record |
| G2A-T04 state-changing FFI | **blocked** until T02/T03 are reviewed |
| Android shell / NDK | **not started** |

## 10. Next actions

1. Request independent reproduction (G2A-T01); do not mark G0/G1 `GRANTED` locally.
2. Review the T02/T03 interface draft (`docs/acceptance/G2A-T02-T03.md`); resolve any ABI,
   ownership or error-model objections before T04.
3. After that review, implement G2A-T04 state-changing FFI with persisted-state/error-code
   equivalence tests; only then start G2A-T05/T06 (app skeleton + NDK build).
4. Keep BLE/ZK/Cashu entirely out of the G2A branch.
