<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0002: Six isolated kernels instead of four modules

**Status:** Accepted · **Date:** v0.1 — 2026-11-07 · **Scope:** crate decomposition and invariants.

---

## Context

The reviewed proposal grouped functionality into four modules: **contract**, **identity**, **transport**, and one **combined value/ledger module** that implicitly handled tokens, stock, and settlement. The review found this decomposition could not state or test its own invariants:

- Stock allocation was implicit in the value/ledger module and depended on identity/token concepts it did not need.
- "Settlement" had no separate existence, so offline acceptance and final settlement could not be distinguished or refused.
- The ledger shared a module with business rules, which made replay safety hard to reason about and impossible to test independently.
- Transport and contract semantics were mixed, so corruption/replay handling and authorization rules could not be validated separately.

The failure mode was structural: with one invariant per module, a single bug can violate several promises at once, and no test can localize the violation.

## Decision

Decompose into six kernels, each owning exactly one invariant, all communicating through `kw-contract` objects and `kw-ledger` events:

| Kernel | Invariant |
|---|---|
| KW-Contract | No un-authorized resource mutation |
| KW-Identity | Qualification verification decoupled from identifying a person |
| KW-Transport | Network may delay, duplicate, or reorder, but never change message meaning |
| KW-Allocation | Reserved stock cannot be re-allocated |
| KW-Settlement | Offline acceptance is provisional, never final settlement |
| KW-Ledger | Re-ingesting an event never changes state twice |

Supporting decisions:

1. **`crates/kw-storage` is infrastructure, not a kernel.** It provides SQLite projections, authenticated-encryption-sealed secret material, and a durable outbox. It has no invariant of its own beyond durability and rebuildability.
2. **`crates/kw-kernel` is the composition root** (device state machine, offline ingestion/delivery/replay). Cross-kernel orchestration lives here, so kernels stay independently testable.
3. **`crates/kw-transport` depends on no other Koinoweave crate.** Framing moves opaque bytes; it cannot interpret or mutate business meaning.
4. **Each kernel's invariant must hold when its peers are absent or faulty.** Tests target this property; it is a `[PLANNED G1]` behavioral claim, not a proven one.
5. **Nothing shares mutable state across kernel boundaries.** Exchange is via owned contract values and appended ledger events.

## Consequences

**Positive.**

- Invariants are individually stated, individually testable, and localizable when violated.
- Allocation no longer depends on identity or tokens; offline stock coordination works with neither.
- Settlement can honestly refuse finality because it exists as a separate kernel.
- Ledger can be replayed and rebuilt without executing business logic; transport can be fuzzed without touching accounting.
- Bridge and shell additions do not require touching core kernels.

**Negative.**

- More crates, more manifests, and more wiring than four modules.
- The composition root (`kw-kernel`) carries orchestration complexity and becomes the place where ordering bugs hide.
- Contract-envelope shape is shared vocabulary; changing it ripples across kernels even though their invariants are independent.
- Some types and validation logic are duplicated at boundaries to avoid coupling.

**Neutral.**

- The six-kernel structure is a design discipline, not a microservice boundary; all kernels ship in one binary.
- `kw-storage` being outside the kernel set is deliberate and documented so that durability claims are reviewed separately.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Keep four modules with internal submodules | Submodules do not enforce dependency direction or give independently testable invariants; allocation would still depend on identity/token concerns. |
| One monolithic kernel | A single invariant violation can corrupt unrelated promises; cannot test the invariants separately; encourages implicit coupling. |
| Event-sourced single kernel with policy plugins | Plugins share mutable state and ordering; invariants become runtime configuration rather than structural properties. |
| Microservices / separate processes per kernel | Contradicts offline single-device operation; introduces IPC failure modes, deployment cost, and crash-consistency problems across processes on Android. |
| Split ledger into "append" and "apply" modules | The invariant is about idempotent re-ingestion; splitting the write path invites divergent duplicate handling. |
| Merge allocation and settlement | Would make provisional settlement depend on stock state and vice versa; finality could leak into allocation. |

## Compliance and verification

- Crate boundaries are visible in `Cargo.toml` dependency edges; the dependency map is in `docs/architecture/overview.md` §2.7 and reviewed at ADR acceptance.
- Each kernel has an invariant table with enforcement and violation handling (`docs/architecture/overview.md` §2.1–2.6).
- KW-G1 tests fault/restart/replay behavior against the invariants; without that record, isolation remains a design claim.
- Review checklist: a kernel invariant may not be weakened by another kernel's convenience path; no kernel may import a peer's internal mutable state.
- `kw-kernel` currently does not depend on `kw-transport`; bundle exchange is composed at the CLI/daemon boundary in v0.1. If the composition changes, this ADR and the dependency map are updated rather than silently reinterpreted.

## References

- `docs/architecture/overview.md` §2 (kernels and invariants), §3 (why allocation is the foundation)
- `docs/adr/0003-resource-ledger-before-ecash.md`
- `docs/adr/0004-provisional-settlement.md`
- `docs/acceptance/gates.md` KW-G1

*Version: v0.1 — 2026-11-07.*
