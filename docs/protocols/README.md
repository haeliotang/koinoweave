<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave — Protocol Documents Index

**Document status:** corrected v0.1 baseline · **Version:** v0.1 — 2026-11-07 · **Scope:** index of protocol documents only. This file does not define any schema field, wire layout, or validation rule; the linked documents are normative for those.

---

## 1. How to read this index

- **Implementation status** describes the mechanism in the v0.1 build: `[IMPLEMENTED]`, `[PARTIAL]`, or `[PLANNED]`.
- **Document completion is tracked separately** by the protocol-docs workstream. A row may describe an implemented mechanism while its detailed document is still being authored; the implementation status is not a statement about prose completeness.
- Protocol documents are **normative for the wire format**. ADRs (`docs/adr/`) record rationale and boundaries; acceptance gates (`docs/acceptance/gates.md`) record evidence. If a protocol document and an ADR appear to conflict about a field, the protocol document wins; if they conflict about scope or philosophy, the ADR wins.
- Do not infer field-level schema, byte layout, or error semantics from this index. Read the linked protocol document.

---

## 2. Protocol documents

| Document | Subject | Implementation status | Notes |
|---|---|---|---|
| `docs/protocols/kw-001-capability.md` | KW-001 capability envelope: issuer-signed authorization object, bindings, time-confidence carriage, verification order | `[IMPLEMENTED]` | Types, canonical JSON, Ed25519 verification, time-confidence enum in `crates/kw-contract`; G0 fixtures, independent Python validator, and Rust fixture test are present, combined differential record pending |
| `docs/protocols/kw-002-receipt.md` | KW-002 execution receipt: signed delivery/consumption claim, witness signatures, conflict evidence | `[IMPLEMENTED]` | Receipt signing/verification in `crates/kw-contract`; reconciliation handling in `kw-settlement`; G0 fixtures present; evidence records pending KW-G0/KW-G4 |
| `docs/protocols/kw-003-transport.md` | KW-003 transport framing: offline bundle format, fragmentation/reassembly, content identity, CRC/SHA-256 integrity, dedupe, TTL | `[PARTIAL]` | Framing implemented in `crates/kw-transport` for file/removable-media carriers. QR bundle exchange, BLE, Wi-Fi Direct and Nostr/matrix relay are `[PLANNED]` (QR/BLE at KW-G2; Nostr optional experimental under KW-G5) and are outside the framing document's implemented scope |
| `docs/protocols/error-codes.md` | Closed error-code registry and meaning of each code | `[IMPLEMENTED]` | Registry in `crates/kw-contract`; unknown codes are invalid, not advisory |
| `docs/protocols/canonical-encoding.md` | Canonical JSON encoding, hashing/signature input construction, determinism rules | `[IMPLEMENTED]` | Canonical encoding in `crates/kw-contract`; cross-implementation determinism is the KW-G0 differential claim |
| `docs/protocols/validation.md` | KW-VALIDATION v1: deterministic validation pipeline order, fixture manifest format, and G0 fixture contract | `[IMPLEMENTED]` | Pipeline implemented in `crates/kw-contract` and the independent Python validator; the G0 differential record itself is pending |

### Status notes

- `[PARTIAL]` is used when a mechanism exists for one context and is absent for another explicitly named context. KW-003 framing is implemented for file/removable carriers; QR/BLE/Nostr channels are not implemented, and the note above must travel with any claim.
- `[PLANNED]` means no v0.1 code; the document may exist as a design placeholder but must not be cited as implemented behavior.
- Status here is not acceptance evidence. Acceptance is per gate record in `docs/acceptance/gates.md`; no document in this index has a passing record at the v0.1 baseline.
- Document availability: all six documents in the table above are present as files under `docs/protocols/`; status describes the mechanism, not prose completeness.
- No document in the main index is currently `[PLANNED]`; planned protocol documents are listed in §4 without allocated numbers.

---

## 3. Versioning and compatibility policy

1. **Koinoweave protocol versions are independent of Axioweave and Traceweave** (`docs/adr/0001-independent-repository.md`). A protocol version bump here does not imply or require a change in those systems.
2. **Schema shape is not compatibility.** The existence of KW-001/KW-002 object schemas does not constitute full Axioweave/Traceweave contract compatibility; that is a separate integration claim requiring a joint conformance record at KW-G5 (`docs/security/threat-model.md` §5e).
3. **Breaking wire changes require a new protocol version and an ADR.** Additive, ignorable fields require the versioning rule stated in the affected protocol document; they must not silently change validation outcomes for existing objects.
4. **Error codes are append-only.** A code's meaning is never redefined; a retired code stays documented and is rejected or mapped explicitly.
5. **Canonical encoding rules are shared across all protocol documents.** A change there is a protocol-level change, not an implementation detail.
6. **Unknown is invalid or unknown behavior.** Unknown fields/error codes must not be treated as permission; the affected protocol document states the exact rule.
7. **Tunable operational values are not protocol constants.** TTL, cache sizes, quotas, drift bounds, and retry windows are versioned policy configuration (`docs/acceptance/gates.md` §6); changing them must not change wire format.

---

## 4. Planned protocol documents (not v0.1)

Listed without numbers or schema detail; each requires its own design, review record, and (if implemented) an ADR before it appears in the table above.

| Planned subject | Gate prerequisite | Status |
|---|---|---|
| E-cash settlement backend interface (token presentation, issuer/mint state check, at-risk labeling) | Permitted only after KW-G4; ADR required (`docs/adr/0003-resource-ledger-before-ecash.md`) | `[PLANNED]` |
| Identity presentation boundary (replaceable nullifier/proof interface) | KW-G3 research gate; new ADR for any proof system | `[PLANNED]` |
| Transport channel profiles (QR, BLE, Wi-Fi Direct; optional Nostr/matrix relay) | KW-G2 measured two-device sync for QR/BLE; Nostr/matrix relay optional experimental under KW-G5 | `[PLANNED]` |
| External ledger checkpoint / anchor format | KW-G5 security-review sub-record; anti-rollback design | `[PLANNED]` |
| Cross-repository integration profile (Axioweave/Traceweave conformance) | KW-G5 cross-repo contract tests and a joint conformance record | `[PLANNED]` |

---

## 5. Related documents

- `docs/architecture/overview.md` — system boundary, six kernels, data flow, status matrix.
- `docs/security/threat-model.md` — adversaries, corrected limitations, Security Claims Register.
- `docs/acceptance/gates.md` — KW-G0..KW-G5, evidence records, measurement plan.
- `docs/adr/` — rationale for repository independence, kernel decomposition, ledger-first ordering, provisional settlement, and evidence/authorization separation.
- `docs/positioning.md` — mission, philosophical corrections, claim-language rules.
- `specs/` — machine-readable schemas for KW-001 (`specs/kw001-capability/schema.json`) and KW-002 (`specs/kw002-receipt/schema.json`); schemas are inputs to the protocol documents, not a substitute for them.
- `fixtures/` — generated conformance corpus consumed by KW-G0 (`fixtures/contract/`) and reconciliation scenarios for KW-G4 (`fixtures/reconciliation/`); fixture contents are not protocol documentation.

*Version: v0.1 — 2026-11-07.*
