<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave — Acceptance Gates and Measurement Plan

**Document status:** corrected v0.1 baseline · **Version:** v0.1.1 — 2026-11-07 · **Scope:** gates KW-G0..KW-G5, G2A sub-gate, the separate security-review sub-record, evidence-record format, v0.1 acceptance plan, and performance measurement plan.

**Revision note (2026-11-07):** the first dated G0/G1 producer evidence package is now recorded at
`docs/acceptance/records/G0-G1-2026-11-07/`. It moves G0/G1 from "no record" to **VALIDATED
(producer evidence)** but **not GRANTED**: independent reproduction and reviewer sign-off are still
missing. G2 is split into G2A/G2B/G2C; see `docs/acceptance/G2A-plan.md`.

**Note (2026-12-27):** this document and every existing record concern generation 0.1. The software now speaks only
generation 0.2 (ADR 0009, *Evidence does not carry over*), which has no gate record. The Rust test of the 0.1 corpus
is removed; `crates/kw-contract/tests/contract/corpus.rs` tests the 0.2 corpus.

Status tags follow the status-tag legend at the top of `docs/architecture/overview.md`. Gate status here is the status of the gate's **evidence**, not of the feature: code can exist while the gate is still `[NOT IMPLEMENTED]`.

---

## 1. Gate model

### 1.1 Rules

1. One gate produces exactly one **current** gate evidence record. Records are append-only; a corrected record supersedes the previous one by digest and names it. Deleting or editing a record is prohibited.
2. A gate passes only when its record has `status: passed` and every DoD item is backed by a reproducible command or artifact digest in that record.
3. Evidence is bound to an artifact set: repository commit, build digests, fixture manifest digest, and environment. A later commit does not inherit the record; reuse requires a new record or an explicit carry-over note with re-verification of the affected checks.
4. Unknown is not pass. An unresolved check is recorded as `unknown`, and a gate whose DoD requires that check does not pass.
5. No gate can pass on documentation, screenshots, marketing material, or verbal assurance.
6. A gate pass is technical evidence only. It is not a deployment authorization (§2.7) and not a safety guarantee (`docs/adr/0005-claims-vs-deployment-authorization.md`).

### 1.1a Status vocabulary — IMPLEMENTED / VALIDATED / GRANTED

These three words are not interchangeable and must be used precisely in every record, report and
release note:

| Term | Meaning | Who may assert it |
|---|---|---|
| **IMPLEMENTED** | The code path exists in the named candidate commit. It says nothing about correctness. | Any developer, from the tree |
| **VALIDATED** | A reproducible producer evidence package exists for the named candidate: commands, raw logs, exit codes, environment and artifact manifest. It is not an independent acceptance. | The producing team, about its own evidence |
| **GRANTED** | An independent reviewer/authority reproduced the evidence and accepted the gate. A granted gate is still not a deployment authorization. | Only the named independent reviewer/authority in a separate record |

Automation (including `scripts/evidence/freeze_g0_g1.py`) may never write `granted: true`.
Unknown is not pass; a missing independent reproduction keeps a gate un-granted.

### 1.2 Separate records that never substitute for each other

These five records are distinct artifacts. **A cryptographic-correctness record, a simulation pass, a device demo, a security review, and a real-pilot authorization are separate records that never substitute for each other.** None may be merged with, inferred from, or used in place of another.

| Record type | Produced at | What it establishes | What it does not establish |
|---|---|---|---|
| **Cryptographic correctness / conformance** | KW-G0 | Two independent implementations agree on canonical bytes, signature accept/reject behavior, error codes, and the frozen validation pipeline for the conformance corpus | That the cryptographic primitives are unbreakable; that the threat model is addressed; that real data behaves like fixtures |
| **Simulation pass** | KW-G1 | Kernel invariants hold under the injected fault/restart/replay matrix on the pure offline core | Field behavior; radio reliability; resistance to a determined adversary |
| **Device demo** | KW-G2 | Two-device field sync ran under stated conditions (QR/file first, then Android BLE), with integrity and conflict behavior reproduced | Reliability guarantees; participant safety; a general field-performance claim |
| **Security review** | KW-G5 sub-record | A named independent review occurred; findings were triaged; residual risks and privacy leakage documented | Absence of vulnerabilities; authorization for anyone to participate in a pilot |
| **Real-pilot authorization** | **Not a gate** — separate institutional record | Accountable humans/institutions authorized a scoped deployment after reviewing all evidence and risks | That the protocol is safe, or that the evidence would authorize a different scope/artifact set |

Additional gate records: KW-G3 research record (anonymous qualification) and KW-G4 settlement record. `docs/adr/0005-claims-vs-deployment-authorization.md` governs the separation.

### 1.3 Gate dependencies

```
KW-G0  contract & security baseline freeze (dual validators)
   |
   v
KW-G1  pure offline Rust core (fault recovery, deterministic replay)
   |
   v
KW-G2  two-device field sync (QR/file first, then Android-native BLE)
   |
   +----------------------------+
   |                            |
   v                            v
KW-G3  anonymous              KW-G4  resource settlement &
qualification proofs          recovery reconciliation
(research, [NOT IMPLEMENTED])  (provisional, conflicts preserved)
   |                            |
   +-------------+--------------+
                 v
KW-G5  matrix integration & independent review
       (Axioweave + Traceweave adapters, cross-repo tests,
        independent reproduction, security/privacy review sub-record)
                 |
                 v
       Deployment authorization (separate institutional record, not a gate)
```

Dependencies are sequencing rules for evidence, not claims that a passed lower gate implies a passing upper gate. KW-G3 is a research gate and cannot be represented as a v0.1 capability; G4's Cashu/BDHKE track is optional and permitted only after this gate. A G0-G5 pass never produces deployment authorization.

### 1.4 Repository coverage scope (stated once)

v0.1 baseline evidence covers **Linux processes and file/removable-media bundle carriers** only. The gates plan beyond that baseline: KW-G2 adds QR bundle exchange and an Android native shell with BLE transport; KW-G5 adds real exported Axioweave/Traceweave contracts. Anything not covered by the record's stated environment is outside that record's scope.

---

## 2. Gate definitions

### 2.1 KW-G0 — Contract and security baseline freeze

**Purpose.** Freeze the protocol and security baseline and prove that two independent implementations agree on it: KW-001/KW-002/KW-003 specs, KW-CJ canonicalization, the error-code registry, trust-root and version rules, the threat model, and the Security Claims Register. "Cryptographic correctness" here means implementation conformance, not a security proof.

**Entry conditions.** Canonical encoding rules, validation pipeline, error-code registry, trust-root/version rules frozen in `docs/protocols/`; `docs/security/threat-model.md` and its claims register reviewed for the freeze; fixture manifest `fixtures/contract/cases.json` frozen with a SHA-256 manifest; `fixtures/contract/keys.json` declared test-only; fixture generator `tools/pyvalidator/generate_fixtures.py` provenance recorded; Rust fixture test (of generation 0.1; removed with 0.2, see the note at the top) consumes the same committed manifest independently; both validators runnable from documented commands (`cargo test -p kw-contract --test fixtures`, and `python3 tools/pyvalidator/validator.py --fixtures fixtures/contract`); named reviewer; clean build environment recorded.

**Deliverables.** Frozen baseline record listing each frozen artifact with digest (protocol docs, schemas, error-code registry, trust-root/version rules, threat model, claims register); fixture manifest digest; Rust validator transcript; Python validator transcript; per-case differential table; canonical-byte hashes for accepted cases and all `fixtures/contract/canonicalization.json` vectors; divergence report; environment/build digests.

**Definition of Done.**
- Every case in the frozen manifest has a verdict from both validators.
- Accept/reject verdicts agree on every case, or every divergence is recorded as `unknown` with a protocol-doc citation and a named resolution owner; any unresolved divergence blocks the gate.
- For every accepted positive case, the canonical encoding bytes hash identically across validators; every canonicalization vector produces byte-identical output and `canonical_sha256`.
- For every rejected negative case, both validators reject and report the same registered error code (or an explicitly documented equivalent rule).
- The fixture generator's provenance is recorded; generator self-checks are not counted as the independent side of the differential.
- The trust-root/version rules and threat-model freeze are dated and digested in the record; claims register entries included in the freeze are marked.
- No bypass/debug flag is enabled in either run.
- The record includes commands, exit codes, artifact digests, and the list of cases excluded from the denominator, with reasons.

**Does not count as evidence.** One validator importing the other; fixtures produced by the same code path as one validator without review; skips without record; agreement measured only on a hand-picked favorable subset; a passing unit-test suite without the differential record; an unsigned or undated "freeze". A hard-coded fixture count in a test is a synchronization check, not conformance evidence.

**Status in this repo.** Contract source, protocol documents, independent Python validator, Rust fixture test, and the generated fixture corpus exist: `fixtures/contract/cases.json` (37 cases: 9 positive / 28 negative), `fixtures/contract/canonicalization.json` (20 vectors), `fixtures/contract/keys.json` (test-only), generator and README; the Rust side consumed the same manifest until generation 0.2 replaced it. The frozen baseline record and a combined differential evidence record are pending, and the Rust test currently asserts the manifest case count (37), so fixture regeneration and test updates must stay in lockstep. Gate record: none.

---

### 2.2 KW-G1 — Pure offline Rust core

**Purpose.** Establish that the offline core behaves correctly without any radio, any server, and any cryptographic anonymity: kernel state machine, encrypted local persistence, stock/reservation accounting, event log, durable outbox, deterministic replay, and fault recovery.

**Explicit scope exclusions for this gate:** no BLE or other radio, no ZK/anonymous qualification, no Cashu/token backend. Their presence in a G1 artifact set invalidates the record.

**Entry conditions.** KW-G0 record present; integration crate wired; storage layer (SQLite projections, field-level authenticated encryption for sealed secrets, durable outbox); fault-injection harness and scenario scripts in the repo; ledger/state hash tooling available.

**Deliverables.** Fault-injection matrix; per-scenario commands and outputs; state-hash and chain-verification results; projection rebuild parity report; deterministic-replay report; duplicate/replay results; crash-consistency notes per storage boundary; unresolved scenarios and their owners.

**Definition of Done.**
- Every scenario in the matrix has a reproducible command and an observed outcome.
- No invariant violation (reserved stock never exceeds availability; no reservation transition applied twice; no duplicate ledger transition; no receipt overwritten).
- After replay of the full event set on a fresh store, state hash equals the pre-crash state hash for every committed scenario.
- Deleting the projection and rebuilding from the ledger produces a byte-identical projection digest.
- Every injected fault maps to a defined outcome: recovered state or explicit failure with no partial commit — never silent partial state.
- No radio/ZK/token dependency is present in the G1 artifact set.
- Unknown outcomes are listed as residual unknowns; a required scenario with `unknown` blocks the gate.
- The record states the limitation of process-kill testing versus true power-loss testing.

**Does not count as evidence.** Running a single kill point; success judged only by process exit code; repairing the database by hand between runs; excluding injected scenarios because they "look unlikely"; comparing state after restarting only the clean path.

**Status in this repo.** Core crate layout exists; harness/scenarios and record pending. Gate record: none.

---

### 2.3 KW-G2 — Two-device field sync (device demo)

**Purpose.** Demonstrate and measure two-device offline synchronization: first QR/file bundle exchange on Linux, then Android-native BLE discovery, session establishment, fragmentation, and replication, with hardware and transport measurements. The Android native shell belongs here (G2/G2+ packaging), not to G1.

**Entry conditions.** KW-G1 record present; transport framing and CLI/daemon demo commands frozen; impairment tooling (delay/duplicate/reorder/corruption/truncation/expiry); QR bundle encoding (text framing) available for the first stage; Android target and BLE-capable hardware available for the second stage; measurement plan fixed before runs (M1, M2, M4, M5 in §5).

**Deliverables.** Demo runbook with exact commands and expected outputs; transcripts with timestamps; artifact digests; QR/file exchange results; Android BLE discovery/session/fragmentation/replication results on named hardware; impairment matrix results (duplicate, reorder, corruption, truncation, expiry); multi-hop/relay results; bundle size and carrier description; hardware/transport measurements with conditions; known-failure list; explicit environment statement (device models, OS versions, radio power/settings).

**Definition of Done.**
- Capability import validates offline; reservation is accounted once; delivery receipt is produced and framed; the second device ingests, dedupes, validates, and reconciles provisionally.
- Every impairment case has an explicit observed outcome: corruption/truncation rejected with an error, duplicates suppressed without a second state change, expiry explicit, reorder reassembled to identical bytes.
- The QR/file stage completes on Linux processes before the Android BLE stage is attempted.
- Android BLE stage reports measured discovery success rate and end-to-end latency by stage for the named hardware/conditions; failures are reported, not averaged away.
- A conflicting-receipt scenario is demonstrated at least once with preserved conflict records; the artifact set is available to KW-G4.
- Every claimed step traces to a command transcript and digest; no step is asserted from a screenshot alone.
- The record labels itself a two-device field sync, states that it is not a safety or reliability guarantee, and does not extrapolate radio behavior beyond the measured conditions.

**Does not count as evidence.** Single-process loopback only; hand-edited fixture files presented as imports; omitted corruption/truncation cases; screenshots without commands; a demo whose success criterion was written after the run; a BLE number without device/environment conditions; Nostr/matrix relay work presented as v0.1 capability (optional experimental integration may only be reported within KW-G5 scope, never as part of the two-device v0.1 sync).

**Status in this repo.** QR/file stage and Android/BLE stage pending. Gate record: none.

**Sub-gate split (2026-11-07).** G2 is executed as **G2A** (two physical devices, no internet, file/QR
exchange, restart/duplicate/clock-drift/conflict scenarios), then **G2B** (Android-native BLE), then
**G2C** (multi-node store-and-forward). The G2A plan and acceptance matrix are in
`docs/acceptance/G2A-plan.md`. New transports may only reuse the same application-level contract
tests; they may not redefine transaction semantics.

---

### 2.4 KW-G3 — Anonymous qualification proofs (research gate)

**Purpose.** Govern the anonymous-qualification research track: Semaphore version freeze, membership admission, offline proving/verifying, event-scoped nullifiers, and revocation. This gate exists so that anonymous membership cannot appear as a v0.1 capability and cannot be marketed as anonymity, sybil resistance, or accountability.

**Entry conditions.** An ADR proposing the construction and trust model; Semaphore version and parameters frozen; threat-model addendum naming the anonymity set and adversary; protocol document for the presentation payload; security-review scope; confirmation that no pilot depends on the mechanism.

**Deliverables.** Research report; construction specification; Semaphore version/parameter freeze; membership-admission procedure; offline proving/verifying benchmarks; event-scoped nullifier semantics and test vectors; revocation design and evidence; security analysis covering soundness assumptions, anonymity-set size, nullifier semantics, and coercion; claims-register update with explicit non-claims.

**Definition of Done.**
- v0.1 contains no ZK dependency and no anonymous-membership claim (verified by dependency inventory and doc review).
- Nullifier semantics are documented as reuse-detection only; no code path converts a nullifier conflict into automatic revocation of food, medical, or shelter access.
- The construction is reviewed independently and its non-properties are stated explicitly: it does not establish personhood, sincerity, uniqueness, resistance to a copied credential, or attribution of a wrongdoer.
- Membership admission and revocation are specified as governance processes, not as protocol verdicts.
- Integration evidence uses the KW-G0-style dual-implementation approach before any capability claim.

**Does not count as evidence.** Describing a design as implemented; treating a nullifier check as identity verification; claiming sybil resistance from anonymous proofs; adding a proof-system dependency without an ADR and review; any "untraceable" language.

**Status in this repo.** `[NOT IMPLEMENTED v0.1]` as a capability. The dev-only nullifier boundary exists in `crates/kw-identity`; error codes `KW-7001`..`KW-7003` reserve behavior. No G3 record exists. This is a research gate: no v0.1 marketing or docs may present anonymous membership as a shipped feature.

---

### 2.5 KW-G4 — Resource settlement and recovery reconciliation

**Purpose.** Establish provisional acceptance and receipt reconciliation with conflict preservation, including recovery after partition and a **simulated reconciliation with an authority** that proves final settlement is reachable only through explicit authority — never from an offline device. Cashu/BDHKE is only an optional experimental settlement backend after this gate.

**Entry conditions.** KW-G2 record; capability/receipt fixtures; reconciliation fixtures under `fixtures/reconciliation`; conflict scenario definitions frozen; authority-simulation harness and its known limitations defined; KW-002 evidence-basis fields and witness policy available.

**Deliverables.** Reconciliation reports for each scenario; per-classification evidence basis; conflict record digests; state-transition table showing final settlement only under the simulated authority; simulated-authority reconciliation transcript with its assumptions; denominator declarations for all rate metrics; partial-evidence reports marked unknown; optional-backend position statement (Cashu not integrated in this gate).

**Scenarios (minimum).** Clean single receipt; duplicate receipt; two overlapping reservations for the same stock; missing consumption record; expired receipt; partition merge with receipts from both sides; receipt for a capability unknown to this device; receipt below capability `minimum_witnesses` recorded as `PENDING_REVIEW`; recovery reconciliation after restart/partition; simulated-authority reconciliation.

**Definition of Done.**
- No receipt is deleted, rewritten, or silently deduplicated.
- Every conflict names both claims and their evidence pointers.
- Every classification states its evidence basis and is one of LOCALLY_VALID, ACCEPTED_AT_RISK, or explicitly unknown; no offline classification is presented as final.
- No offline code path emits `SETTLED`; the only path to final settlement is through the explicit authority interface exercised in the simulation, and the record states that simulation is not an institutional authorization.
- Missing data yields unknown, never "clean"; the number of observed receipts is stated; report wording is "no conflict detected in the observed set", never "settled".
- Every rate metric declares its denominator; conflict-detection rate is reported only where all consumption records are present, and partial-evidence cases are reported separately (§5, M6).
- Receipt execution status (`LOCALLY_COMPLETED` / `PENDING_REVIEW`, KW-002) is not confused with settlement classification.
- No e-cash/token dependency is present in the G4 artifact set; the optional experimental backend is a post-G4 track with its own ADR and review.

**Does not count as evidence.** Reporting a detection rate over incomplete records; treating LOCALLY_VALID as settled; hiding duplicate claims by content-hash de-duplication; aggregating scenarios to hide a failed case; a simulation authority described as a real institution.

**Status in this repo.** Settlement crate scope is in the v0.1 build (provisional only); scenario evidence, authority simulation, and record pending. Gate record: none.

---

### 2.6 KW-G5 — Matrix integration and independent review

**Purpose.** Integrate the v0.1 matrix with its neighbours and obtain independent reproduction and review: Axioweave adapter against real exported contracts, Traceweave optional minimal audit export, cross-repository contract tests, independent reproduction of the gate evidence, and a security/privacy review recorded as a distinct sub-record. Optional Nostr/matrix relay integration may be reported within this gate's scope; it is never a v0.1 capability.

**Entry conditions.** KW-G0–KW-G4 records; real exported Axioweave contracts available to the adapter test (not invented fixtures); Traceweave minimal-export consumer available; frozen commit and build digests; reviewer independence declared (at least one reviewer who did not author the code); review scope written before the review; cross-repo test harness reproducible by an outsider.

**Deliverables.** Integration record: adapter mapping table (action-name mapping vs unmapped actions, fail-closed behavior), cross-repo contract test results, Traceweave export/consumer test results, independent reproduction instructions and transcript; divergence/failure log; scope statement for what was not integrated. Security sub-record: review report with findings and severity; adversarial test results (tampered envelopes, replay, forged receipts, witness manipulation, key handling, plaintext bundle exposure, clock manipulation, conflict manipulation); cryptographic-usage review (Ed25519, AEAD nonce/key handling, randomness, zeroization); key provisioning/custody assessment; privacy-leakage measurement (M7); claims-register update; residual-risk list with owners.

**Definition of Done.**
- The Axioweave adapter is exercised against real exported contracts; every unmapped action fails closed and is reported, not guessed.
- The Traceweave export is opt-in, minimal, and consumable by the named consumer; internals of Traceweave are not treated as a stable API.
- An independent party can reproduce the gate evidence from the record's commands and digests; deviations are recorded.
- Every security review finding is triaged with status and owner; no untriaged critical/high finding remains.
- Claims register rows are updated with evidence pointers or explicit `NOT A GUARANTEE` / `NOT IMPLEMENTED` dispositions; limitations are reflected in documentation, not only the review report.
- Residual risks have named accountable owners for acceptance; anything not accepted blocks deployment-authorization discussion.
- The record states scope, environment, artifacts, reviewer independence, and what was not examined.

**Does not count as evidence.** Adapter tested only against self-authored fixtures; review by the author of the code under review presented as independent; "no findings" without a scope and examination log; review of a different commit; a security review presented as deployment authorization; Traceweave internals imported as a library.

**Status in this repo.** Adapters exist in `crates/kw-bridge-aw` and `crates/kw-bridge-trace`; no live Axioweave export, no Traceweave consumer, no independent review. Gate record: none. v0.1 adapters are `[IMPLEMENTED v0.1]` as mapping/export modules only; integration evidence is `[PLANNED G5]`.

---

### 2.7 Deployment authorization (real-pilot authorization, not a gate)

Real-pilot/deployment authorization is **not** a technical gate and cannot be derived from a KW-G0..KW-G5 pass. It is a separate institutional record signed by accountable humans/institutions after reviewing all gate evidence, the security review sub-record, and non-technical factors. It can be withheld indefinitely.

Minimum content: scope (site, population, duration, activities), artifact set (commit, build digests), environment, permitted and forbidden claims, stop conditions and kill-switch procedure, incident process, review cadence, expiry, accountable operator/safety lead/institutional approver names and signatures, and written acceptance of residual risks.

DoD: authorization signed by accountable humans, not by the engineering team alone; bound to the exact artifact set and environment; participant-facing material enumerates the non-guarantees (no safety guarantee; offline bearer tokens can be double-spent; no anonymity/untraceability; seizure and coercion not defended; a signed claim is not a proven fact); stop conditions are observable; residual risks accepted in writing; no gate record substituted for the authorization.

**Status.** No deployment authorization exists. `[NOT IMPLEMENTED]` and not planned in v0.1.

---

## 3. Evidence-record template

Gate records are canonical JSON files under `docs/acceptance/records/`, named `KW-G<0-5>-<YYYY-MM-DD>-<attempt>.json`. The security review sub-record inside G5 is `KW-G5-SR-<YYYY-MM-DD>-<attempt>.json`. Records are append-only and reference the previous record for the same gate by digest.

```json
{
  "record_version": "kw-acceptance-record/1",
  "record_id": "KW-G0-2026-11-07-01",
  "gate": "KW-G0",
  "record_type": "baseline-freeze | cryptographic-conformance | simulation | device-demo | identity-privacy-research | settlement-reconciliation | matrix-integration | security-review | deployment-authorization",
  "sub_record_of": "KW-G5 or null",
  "status": "passed | failed | partial | not_run",
  "created_utc": "YYYY-MM-DDTHH:MM:SSZ",
  "artifact": {
    "repository_commit": "<40-hex>",
    "source_tree_clean": true,
    "build_profile": "release",
    "binaries": [{"path": "target/release/kw", "sha256": "<64-hex>"}]
  },
  "environment": {
    "os": "<name/version>", "arch": "<arch>",
    "rustc": "<version>", "python": "<version or n/a>",
    "device_models": ["<model>"], "radio_settings": "<BLE power/channel/conditions or n/a>",
    "notes": "<conditions>"
  },
  "fixtures": {
    "manifest_path": "fixtures/contract/cases.json",
    "manifest_sha256": "<64-hex>",
    "frozen_at_utc": "YYYY-MM-DDTHH:MM:SSZ",
    "included": 0,
    "excluded": [{"id": "<case-id>", "reason": "<why>"}]
  },
  "frozen_artifacts": [
    {"path": "docs/protocols/kw-001-capability.md", "sha256": "<64-hex>"},
    {"path": "docs/security/threat-model.md", "sha256": "<64-hex>"}
  ],
  "commands": [
    {"name": "<step>", "command": "kw ...", "exit_code": 0, "output_sha256": "<64-hex>"}
  ],
  "results": {
    "checks": [
      {"id": "<check-id>", "expected": "<criterion>", "observed": "<observation>", "verdict": "pass|fail|unknown"}
    ],
    "metrics": {},
    "divergences": [{"id": "<id>", "detail": "<difference>", "resolution_owner": "<name>", "status": "open|resolved|out-of-scope"}]
  },
  "limitations": ["<what this record does not cover>"],
  "residual_unknowns": [
    {"id": "<UNK-id>", "severity": "low|medium|high|critical", "owner": "<name>", "probe": "<next action>"}
  ],
  "independence": {
    "implementations": ["rust/kw-contract", "python/pyvalidator"],
    "shared_code": "none",
    "reviewer": {"name": "<name>", "role": "<role>", "independent": true}
  },
  "approvers": [
    {"name": "<name>", "role": "<role>", "signature": "<detached signature or key id>", "signed_at_utc": "YYYY-MM-DDTHH:MM:SSZ"}
  ],
  "previous_record_sha256": "<64-hex or null>",
  "record_sha256": "<64-hex over canonical record excluding this field>"
}
```

Rules for the template:

- `status: passed` requires every DoD check to be `pass`; `unknown` blocks.
- `limitations` and `residual_unknowns` are mandatory even when empty; empty means "we checked and found none", not "we did not look".
- `sub_record_of` is set for the security review; a security-review sub-record is required before G5 can pass.
- `approvers` for a deployment authorization record must include the accountable operator, safety lead, and an institutional representative; for technical gates, the reviewer and gate owner sign.
- Machine-readable metrics carry units and denominators in `results.metrics`; prose claims without a metric path are not evidence.
- No deployment authorization is ever filed as a gate record. When the template is reused for a deployment authorization, `gate` is `"none"`, `sub_record_of` is `null`, `record_type` is `deployment-authorization`, and the file lives in a separate directory `authorizations/` in `docs/acceptance/`, never under `docs/acceptance/records/`.

---

## 4. v0.1 acceptance plan for this repository

### 4.1 KW-G0 plan: dual independent validators over the same fixtures

**Independence rules.** The Rust validator (`crates/kw-contract` exercised via `apps/kw-cli`) and the Python validator (`tools/pyvalidator/validator.py` + `tools/pyvalidator/kwcj.py`) are separate implementations with separate runtimes. They share only the frozen protocol documents and the fixture bytes. Neither may import or shell out to the other. Fixtures are frozen and hashed **before** either run; the manifest digest appears in the record.

**Fixture provenance and independence caveat.** The frozen corpus is generated by `tools/pyvalidator/generate_fixtures.py`, which self-asserts the Python validator's declared outcomes before writing `cases.json`. That is useful for reproducibility but is **not** an independent check. G0 independence rests on the Rust validator consuming the same frozen manifest without importing Python code or relying on the generator's self-check; the record must state the generator provenance (commit/digest) and treat Python-only self-agreement as insufficient.

**Fixture corpus (frozen for the gate).**

| Artifact | Path | Purpose |
|---|---|---|
| Case manifest | `fixtures/contract/cases.json` | `kw-fixture-manifest/1`: ordered `fixtures` entries with id, kind (`capability`/`receipt`), file, expected `VALID`/`INVALID`, registered error code for invalid cases. Generated, never hand-edited |
| Test keys | `fixtures/contract/keys.json` | Deterministic test-only key material; explicitly not deployment secrets |
| Canonicalization vectors | `fixtures/contract/canonicalization.json` | Values plus canonical bytes and `canonical_sha256` for byte-identical cross-implementation comparison |
| Adversarial fixtures | `fixtures/adversarial` | Additional edge cases beyond the frozen manifest; results recorded but not part of the manifest denominator |
| Reconciliation fixtures | `fixtures/reconciliation` | Conflict/duplicate/missing-record scenarios consumed at KW-G4 |

**Differential procedure.**

1. Freeze `cases.json` and `canonicalization.json` with a SHA-256 manifest; digest it into the record; declare test keys as test-only.
2. Run the Rust validator over the manifest (`cargo test -p kw-contract --test fixtures` or an equivalent documented command); capture per-case verdict, error code, canonical bytes SHA-256, exit code, transcript digest.
3. Run the Python validator over the same manifest; capture the same fields independently.
4. Produce the differential table: case id, expected, Rust verdict/code/hash, Python verdict/code/hash, agreement flag.
5. Classify divergences against the protocol documents; unresolved -> `unknown` + owner; resolved fixes require a new fixture freeze and a new record attempt.
6. Summarize counts and exclusions; a nonzero excluded set must be justified per case and cannot contain any DoD-required case.

**G0 DoD for this repo.** Both validators exist and run; every case accepted/rejected as expected; canonical bytes agree on positives and on every canonicalization vector; error codes agree on negatives; no excludes except explicitly documented out-of-scope cases; baseline freeze (protocol docs, threat model, claims register, trust-root/version rules) digested; record published. Current state: `crates/kw-contract` and `tools/pyvalidator/` are implemented, the generated fixture corpus is present (37 cases, 20 canonical vectors), and the Rust fixture test consumes the same manifest. The frozen baseline record and the combined differential evidence record are pending — gate `[PLANNED G0]`.

### 4.2 KW-G1 plan: fault, restart, and idempotency tests

**Independence from implementation.** Faults are injected externally (process signals, file truncation at the storage layer, duplicate command submission); the scenario script asserts on state hashes and invariant queries, not on internal function calls.

**Scenario matrix (minimum for a v0.1 record).**

| ID | Scenario | Injection | Required outcome | Invariant checked |
|---|---|---|---|---|
| G1-S1 | Kill before ledger append | `SIGKILL` at pre-append boundary | No state change; no orphan reservation | A-1, A-3 |
| G1-S2 | Kill after ledger append, before projection commit | `SIGKILL` between append and commit | Recovery replays or rebuilds; reservation appears exactly once | L-1, A-1, A-3 |
| G1-S3 | Kill after projection commit, before outbox write | `SIGKILL` at outbox boundary | Outbox reconstructed; bundle eventually emitted once | L-1, T-2 |
| G1-S4 | Duplicate bundle import | Import same bundle bytes twice | Second import acknowledged and suppressed; state hash unchanged | T-2, L-1 |
| G1-S5 | Duplicate reservation command | Same idempotency key submitted twice | One reservation; second rejected/absorbed explicitly | A-1, A-2 |
| G1-S6 | Kill during reconciliation | `SIGKILL` during conflict-record write | Reconciliation restarts cleanly; no partially written conflict; no receipt lost | S-2 |
| G1-S7 | Projection deletion + rebuild | Delete projection tables | Rebuild from ledger gives identical projection digest | A-3 |
| G1-S8 | Full event replay on fresh store | Re-ingest complete event set | State hash equals recorded pre-crash state hash | L-1, A-1 |
| G1-S9 | Clock rollback + restart | Move wall clock backwards; restart | Time confidence degrades; high-risk action refuses or records explicit acknowledgment | Overview §6 |
| G1-S10 | Corrupted/truncated storage | Truncate DB/log tail | Explicit failure, no silent partial state, no forged acceptance | L-2, S-1 |
| G1-S11 | Concurrent CLI + daemon access | Two processes act on one store | Defined lock/contention outcome; no double allocation | A-1, L-1 |
| G1-S12 | Replayed receipt with altered envelope | Modify then re-import | Signature validation rejects before state change | C-1 |

**G1 DoD for this repo.** All scenarios reproduce; invariant queries run after each; every outcome either equals the required outcome or is recorded as `unknown` and blocks; the artifact set contains no radio/ZK/token dependency. True power-loss (hardware, filesystem journal behavior) is **not** covered by process-kill tests and must be listed as a limitation of the G1 record; if needed, it becomes a separate hardware test at G2 or later.

**Current state.** The software comparison set for S1–S12 is implemented and passing in
`crates/kw-kernel/tests/flow.rs` and `crates/kw-kernel/tests/faults.rs` (process-level crash/restart,
duplicate import, projection tamper, conflict preservation/order-invariance, deterministic replay).
The first dated producer evidence package is `docs/acceptance/records/G0-G1-2026-11-07/`. True
hardware power-loss, concurrent multi-process access and database-file truncation remain untested
and are listed as limitations, not passes. Status: **VALIDATED (producer evidence), GRANTED: no**.

---

## 5. Performance measurement plan

Purpose: replace marketing numbers with distributions measured under stated conditions. These are measurement definitions, not targets. Targets, if any, are set by experiment and recorded as versioned policy configuration for a specific deployment (§6); a gate record may fix thresholds only for its own environment.

| ID | Metric | Definition | Method | Required conditions / denominator | Gate |
|---|---|---|---|---|---|
| M1 | Near-field delivery success rate | Fraction of initiated bundle transfers that complete and pass integrity verification within a stated time window, per distance and environment | Bench trials at fixed distances with obstruction/obstacle variants; log attempts, retries, failures | Report per distance/environment/channel and per device model; QR/file stage reported separately from BLE | KW-G2 |
| M2 | End-to-end latency p50/p95 by stage | Time between defined stage boundaries: import, validation, reservation commit, receipt signing, framing, transfer, ingest, reconciliation | Monotonic timestamps per stage; aggregate p50/p95 and report the wall-clock method and its limits | Report per stage and total; cross-device durations carry an anchor/clock caveat; BLE stages reported separately | KW-G2 |
| M3 | Offline data integrity after power loss / process kill / duplicate import | Fraction of injected scenarios with zero invariant violations and state-hash equality after recovery | Reuse G1 scenario matrix; count by injection point | All injection points reported, including failures; no cherry-picking | KW-G1 |
| M4 | Multi-hop delivery rate | Fraction of bundles that reach k hops with integrity intact and within TTL | Relay node(s) with store-and-forward; vary k and TTL | Report per hop count and TTL; declare relay behavior; duplicates/reorder counted | KW-G2 |
| M5 | Battery cost | Energy per hour of operation and per 100 bundles for a named device model and screen/radio state | Device-level power measurement; separate screen, CPU, radio | Device model, OS build, screen state, radio settings recorded; no universal number | KW-G2 |
| M6 | Reconnect conflict detection rate | Fraction of seeded conflicts detected after reconnection, **only when all consumption records are present** | Seed known conflicts across partitions, merge, compare detected-vs-seeded | Denominator = scenarios with complete record set; partial-evidence cases reported separately as unknown; no aggregated rate across mixed denominators | KW-G4 |
| M7 | Privacy leakage surface | Enumerated bytes/fields exposed in bundle payload, at rest, and over the radio; metadata sizes and correlation points | Checklist-driven inspection of encoded artifacts and storage; no numeric "anonymity score" | Report per surface and per field; include what is deliberately not carried; radio surfaces measured on the G2 hardware | KW-G5 security sub-record |

Reporting rules:

- Report N, conditions, and every failure; percentiles require the sample size to be stated. A success rate without its denominator and conditions is not a measurement.
- Do not convert a measured distribution into a capability guarantee; limitations of the test environment are part of the result.
- M6 exists specifically because conflict detection looks better when missing records are ignored. It is invalid to compute it over incomplete evidence.
- QR/file results do not transfer to BLE; BLE results do not transfer to another device model, power setting, or environment.

---

## 6. Policy configuration is versioned, not protocol constant

TTL values, cache sizes, quotas, retry windows, time drift bounds, and risk-class thresholds are **policy configuration**, not protocol constants. They are:

- versioned with the deployment configuration, recorded in gate records for the environment where measured;
- tunable without changing the wire format;
- decided by experiment and risk tolerance, not by convenience defaults;
- never silently changed: a changed value is a new configuration identifier, and affected measurements/records are re-evaluated.

v0.1 config defaults are placeholders. A gate record must state the configuration identifier used by its run. If a deployment changes TTL or quotas outside the recorded configuration, prior measurements do not carry over.

---

## 7. Evidence inventory at v0.1 baseline

Snapshot at the time this document was written. Gate records, when they exist, are the source of truth; this table is not evidence.

| Item | State | Notes |
|---|---|---|
| Architecture / threat model / ADRs / positioning docs | present | This doc set (`docs/architecture`, `docs/security`, `docs/adr`, `docs/positioning.md`) |
| Protocol documents | present | KW-001, KW-002, KW-003, error codes, canonical encoding, validation pipeline under `docs/protocols/` |
| Schemas | present | `specs/kw001-capability/schema.json`, `specs/kw002-receipt/schema.json` |
| v0.1 offline core crates and apps | present | All workspace crates build; kernel admission/delivery/bundle/reconciliation/replay tested; `kw` CLI and `koinod` run; scope matrix in `docs/architecture/overview.md` §7 |
| Contract fixture corpus | present | `fixtures/contract/cases.json` (37 cases: 9 positive / 28 negative), `keys.json` (test-only), `canonicalization.json` (20 vectors), README; generated by `tools/pyvalidator/generate_fixtures.py`; not hand-edited |
| Python validator | present | `tools/pyvalidator/validator.py` (CLI: `--fixtures fixtures/contract`), `kwcj.py`, `canonical_vectors.py`, `generate_fixtures.py`; differential record pending |
| Rust fixture test | present in 0.1, removed with 0.2 | read the same manifest, keys and canonicalization vectors independently; asserts a minimum corpus size rather than a hard-coded case count |
| Combined differential evidence record | **present (producer evidence)** | `docs/acceptance/records/G0-G1-2026-11-07/` binds candidate `e29502c`, tag `v0.1.0-rc.1`, commands/logs/exit codes and a SHA-256 manifest; independent reproduction pending |
| Adversarial fixtures | partial | `fixtures/adversarial/` reserved; executable adversarial cases (tamper, replay mismatch, double-spend, corrupted frames, duplicate imports) live in `crates/kw-kernel/tests/flow.rs`, `crates/kw-kernel/tests/faults.rs` and `tests/integration/tests/offline_handoff.rs` |
| Reconciliation fixtures | pending | `fixtures/reconciliation/` reserved; current reconciliation scenarios are exercised by `crates/kw-kernel/tests/flow.rs`; KW-G4 requires a dedicated fixture set |
| Integration tests | present (software path) | `tests/integration/tests/offline_handoff.rs`: two-device bundle transfer over KW-003 frames, corruption/missing-frame cases |
| Fault-injection tests | present (software) | `crates/kw-kernel/tests/faults.rs`: crash before/after commit, durable outbox, idempotent re-commit, duplicate import, import-order-invariant conflicts, replay detection of corrupted projections. Hardware power-loss/truncation remains pending (see G2A plan) |
| QR/file two-device demo | pending | G2A first stage; plan at `docs/acceptance/G2A-plan.md` |
| G2A-T01 independent reproduction kit | present (kit only) | `docs/acceptance/G2A-T01-reproduction-kit.md`; reviewer-run record not yet produced |
| G2A-T02 read-only FFI | interface draft (producer self-check) | `crates/kw-ffi`, include header, ABI tests; `docs/acceptance/G2A-T02-T03.md`; not reviewed/validated |
| G2A-T03 CLI/FFI read-only equivalence | producer self-check passed | `scripts/check_ffi_readonly_equivalence.py`; 35 checks, 0 failures; not a gate record |
| Android shell / BLE hardware runs | pending | KW-G2 second stage |
| Axioweave/Traceweave live integration | pending | KW-G5; adapters exist as mapping/export modules only |
| Acceptance records | G0/G1 producer evidence present | `docs/acceptance/records/G0-G1-2026-11-07/` (VALIDATED, not GRANTED). No G2+ record. |
| Security review record | none | KW-G5 sub-record; prerequisite for deployment authorization |
| Performance measurements | none | Plan only (§5) |
| Deployment authorization | none | No pilot authorized; not a gate |

---

## 8. Gate status summary

| Gate | Required record | Status | Blocking absences |
|---|---|---|---|
| KW-G0 | Baseline freeze + cryptographic conformance record | `[VALIDATED — producer evidence; GRANTED: no]` | `docs/acceptance/records/G0-G1-2026-11-07/`: dual validators agree over 37 fixtures + 20 vectors, commands/logs/manifest recorded. Missing: independent reproduction + reviewer sign-off. |
| KW-G1 | Simulation pass record | `[VALIDATED — producer evidence; GRANTED: no]` | Same record: 4 fault-injection tests + 11 flow tests + 165 workspace tests + demo + replay pass. Missing: independent reproduction, hardware power-loss limitation sign-off. |
| KW-G2A | Two-device offline QR/file handoff | `[IN PROGRESS — T02/T03 interface draft]` | Plan in `docs/acceptance/G2A-plan.md`; T01 reproduction kit present; read-only FFI + CLI equivalence producer-self-checked; no Android shell, no state-changing FFI, no independent review |
| KW-G2B/G2C | Android BLE; multi-node store-and-forward | `[NOT STARTED]` | Blocked on G2A acceptance |
| KW-G3 | Identity/privacy research record | `[NOT IMPLEMENTED]` | No construction, ADR, Semaphore freeze, or review; no v0.1 ZK capability |
| KW-G4 | Settlement/reconciliation record | `[PARTIAL FOUNDATION — not granted]` | Receipt reconciliation and conflict preservation exist and are tested; final settlement, e-cash and authority simulation are not implemented; dedicated reconciliation fixtures pending |
| KW-G5 | Matrix integration record + security review sub-record | `[PLANNED G5]` | Real Axioweave export, Traceweave consumer, cross-repo tests, independent reviewer |
| — | Deployment authorization (institutional, not a gate) | `[NOT IMPLEMENTED]` | Every gate; security review; safety/legal/community authorization; not planned for v0.1 |

*Version: v0.1.2 — 2026-11-07 (G0/G1 producer evidence recorded; G2A-T01 kit + T02/T03 read-only interface draft; GRANTED: none).*
