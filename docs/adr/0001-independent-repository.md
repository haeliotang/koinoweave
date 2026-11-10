<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0001: Koinoweave is an independent repository and protocol

**Status:** Accepted · **Date:** v0.1 — 2026-11-07 · **Scope:** repository, protocol namespace, release and integration boundaries.

---

## Context

The original proposal described Axioweave, Koinoweave, and Traceweave as one integrated system with co-evolving contracts. The architecture review found three problems with that framing:

1. **Axioweave contracts are frozen.** Koinoweave cannot rely on modifying them to carry its own fields, error behavior, or versioning; it consumes them as external inputs.
2. **Release cadence and failure domains differ.** Koinoweave must ship offline-capable device software with crash-consistency requirements; Axioweave owns authorization and appeals; Traceweave owns recording and audit. Coupling their release cycles couples unrelated outages.
3. **Schema shape is not compatibility.** New KW-001/KW-002 JSON Schemas do not make Koinoweave compatible with Axioweave or Traceweave; semantic compatibility would require versioning, error behavior, evolution rules, and joint conformance (`docs/security/threat-model.md` §5e).

Additionally, Traceweave's internal data model serves audit workloads and has no stability obligation toward Koinoweave.

## Decision

1. **Koinoweave is its own repository, its own protocol namespace, and its own release line.** It is versioned independently (`v0.1`), and its protocol documents (KW-001, KW-002, KW-003, error codes, canonical encoding) are governed here.
2. **Koinoweave does not modify Axioweave frozen contracts.** Axioweave artifacts cross the boundary as signed inputs carried in Koinoweave envelopes; the bridge (`crates/kw-bridge-aw`) performs action-name mapping only and fails closed on unmapped actions.
3. **Traceweave internals are not a stable external API.** Koinoweave exposes an opt-in minimal export (`crates/kw-bridge-trace`); it does not link Traceweave libraries, import its internal types, or ship code coupled to its storage/schema internals.
4. **Integration is a separate, gated claim.** Live Axioweave signing/revocation import and Traceweave ingestion are `[PLANNED G5]`; any compatibility claim requires a joint conformance record agreed by the owning projects at KW-G5 (matrix integration and independent review).
5. **No cross-repository breaking changes are made unilaterally.** A Koinoweave change that would require an Axioweave change is rejected or handled by version negotiation and an explicit migration record.

## Consequences

**Positive.**

- Koinoweave can release on its own schedule and keep offline-correctness requirements inside its own test/gate system.
- Axioweave's contract freeze remains meaningful; Koinoweave cannot quietly expand it.
- Traceweave's audit internals can evolve without granting Koinoweave a compatibility veto.
- Failure isolation is structural: a Traceweave outage cannot block offline delivery.

**Negative.**

- Version skew is unavoidable; adapters must encode mapping and version rules.
- Additional conformance work for each integration; no shared type crate to compile against.
- Mapping code can drift from Axioweave semantics; this is a known risk requiring the integration record.

**Neutral.**

- Koinoweave's protocol documents are normative for its own wire format; that fact does not imply any external adoption.
- Duplicate mapping logic is accepted in exchange for decoupling.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Monorepo containing Axioweave, Koinoweave, Traceweave | Couples release cadence and failure domains; requires modifying frozen Axioweave contracts for Koinoweave needs; contradicts review outcome. |
| Vendor Axioweave contract sources into this repo | Creates a second source of truth and a silent fork; adapter mapping is honest about the boundary. |
| Depend on Traceweave's internal crates as a library | Grants Traceweave internals de-facto stability obligations and couples builds; conflicts with "audit does not adjudicate and is not an API". |
| One shared protocol repository owned jointly | Blocks Koinoweave v0.1 on cross-project governance; no owning project has agreed to it. |

## Compliance and verification

- The repository has no path dependency on Axioweave or Traceweave; only the two bridge crates reference external concepts, and they depend on `kw-contract` (and `kw-ledger` for export).
- `docs/protocols/README.md` records protocol document status and versioning policy.
- Integration evidence belongs to KW-G5; the v0.1 records and adapters claim no live Axioweave/Traceweave compatibility.
- Review checklist item: no change may edit Axioweave frozen contracts, and no doc may claim full external compatibility.

## References

- `docs/security/threat-model.md` §5e (schema does not equal compatibility)
- `docs/architecture/overview.md` §1 (responsibility split) and §7 (status matrix)
- `docs/adr/0005-claims-vs-deployment-authorization.md` (evidence is not authorization)

*Version: v0.1 — 2026-11-07.*
