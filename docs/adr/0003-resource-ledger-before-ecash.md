<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0003: Physical resource ledger first; e-cash is an optional settlement backend

**Status:** Accepted · **Date:** v0.1 — 2026-11-07 · **Scope:** v0.1 scope ordering, research tracks, settlement backend.

---

## Context

The original proposal made two cryptographic tracks central: **Semaphore/Groth16 anonymous membership** and **Cashu blind-signature e-cash** with NUT-07 token-state checks. The review found that neither can carry the v0.1 mission:

1. **Offline bearer tokens cannot prevent double-spend.** A Cashu token is a bearer secret; blind signatures unlink issuance from redemption but do not make the secret un-copyable. Two disconnected recipients can both verify and accept a copy. Only an online mint state check (e.g. NUT-07) or explicit at-risk acceptance can address this.
2. **Anonymous membership proofs do not establish uniqueness or sincerity.** A valid proof shows some credential was used; copied credentials still verify, and a nullifier detects reuse of a presentation, not a person or a wrongdoer (`docs/security/threat-model.md` §5b).
3. **The scarce resource in mutual aid is physical stock.** The first operational failure is promising the same goods twice, not issuing value. Stock accounting needs no mint, no token, and no network.
4. **Both tracks add trust surfaces and dependencies** (mint availability, ceremony/trusted setup or verifying-key management, parameter choices) before the base coordination layer is trustworthy.

## Decision

1. **Physical stock accounting is the foundation.** v0.1 implements stock, reservation, and delivery accounting (KW-Allocation) on top of the append-only ledger (KW-Ledger), with provisional settlement (KW-Settlement). Receipts are evidence of delivery claims, not money.
2. **Cashu/BDHKE e-cash is an optional settlement backend**, not the accounting source of truth and not on the v0.1 or pilot critical path. It is permitted only after KW-G4, and any future integration must:
   - define the issuer/mint trust model and token-state check policy;
   - either require an online state check or label offline acceptance `ACCEPTED_AT_RISK` (never `SETTLED`);
   - keep Koinoweave's physical stock accounting authoritative for goods.
3. **Semaphore/Groth16 anonymous membership is a research track** (`[NOT IMPLEMENTED]`), gated at KW-G3. It has its own gate record outside the v0.1 pilot path and may not be represented as a v0.1 security feature.
4. **Research tracks cannot change the KW-001/KW-002 wire semantics** without a protocol version and an ADR. Identity proofs and token types remain behind replaceable interfaces (`kw-identity` boundary).
5. **No token, mint, or zero-knowledge dependency is added to the v0.1 workspace.** A token on the pilot critical path is a scope change requiring a new ADR and gate.

## Consequences

**Positive.**

- The base layer works with no mint, no internet, no issuer for allocation, and no trusted setup.
- Failure modes are ordinary accounting failures, observable and reconcilable, rather than exotic cryptographic assumptions.
- v0.1 dependency surface stays small; if the e-cash track is cancelled, nothing in the critical path is lost.

**Negative.**

- v0.1 has no value-transfer feature; communities cannot use it to move redeemable value.
- The optional backend will later require an issuer interface, redemption/state-check policy, and conflict semantics for contested tokens.
- The project may be judged less ambitious than the original proposal; this is an accepted trade.

**Neutral.**

- Receipts remain useful without tokens; tokens without receipts would still need stock accounting.
- Research tracks can proceed in parallel but cannot claim deployment readiness through v0.1 gates.

## State of the tracks

| Track | v0.1 status | Required before any integration |
|---|---|---|
| Physical stock ledger, reservations, deliveries, provisional settlement | `[IMPLEMENTED v0.1]` | KW-G1, KW-G4 records |
| Cashu / BDHKE tokens and NUT-07 state check | `[NOT IMPLEMENTED]` | KW-G4 pass, new ADR, protocol version, issuer/trust model, online-check or explicit at-risk policy, separate research gate records |
| Semaphore / Groth16 anonymous membership | `[NOT IMPLEMENTED]` | KW-G3 research gate; new ADR, ceremony/verifying-key management, threat-model update; must not imply personhood or sybil resistance |

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Cashu-first (tokens as the primary coordination layer) | Cannot prevent offline double-spend; makes value issuance the prerequisite for stock coordination; expands trust and dependency surface. |
| Semaphore-first (anonymous membership as the base) | Does not solve stock allocation; cannot identify members, moles, or copied identities; introduces setup complexity before base semantics exist. |
| Blockchain-backed ledger | Requires connectivity/consensus, energy, and a global state assumption that contradicts offline-first and adds cost without solving physical stock truth. |
| Central server ledger with offline cache | Reintroduces a single online authority and a partition/failure mode the project exists to reduce; acceptable only as an optional later sync backend, not the base. |
| Implement both tracks in v0.1 alongside the ledger | Scope and review load inappropriate for v0.1; conflates research with deployable capability. |

## Compliance and verification

- The workspace has no Cashu/BDHKE or Semaphore/Groth16 dependency; inventory of `Cargo.toml` files is the check.
- KW-Settlement never emits `SETTLED` offline (`docs/adr/0004-provisional-settlement.md`).
- Threat model records the token and ZK limitations as `NOT A GUARANTEE` / `NOT IMPLEMENTED` (`docs/security/threat-model.md` §5a, §5b, §11).
- Review checklist: no doc or UI may describe token acceptance as final or membership proofs as personhood/sybil resistance.

## References

- `docs/security/threat-model.md` §5a, §5b
- `docs/architecture/overview.md` §3 (why allocation is the foundation)
- `docs/adr/0002-six-kernel-architecture.md`
- `docs/adr/0004-provisional-settlement.md`

*Version: v0.1 — 2026-11-07.*
