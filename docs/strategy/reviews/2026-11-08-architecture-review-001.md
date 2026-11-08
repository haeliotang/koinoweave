# Koinoweave Strategy Architecture Review — 001

| 字段 | 值 |
| --- | --- |
| Reviewed revision | `219900ac8bd75289a12d5e81e57d8b1da762fe01` |
| Base revision | `cbe552c015b9b217c00df6c8e69a8c3a4d9b94cd` |
| Review date | 2026-11-08 |
| Decision | `ACCEPT_WITH_MINOR_REVISIONS` |
| Adoption status at review | `CONDITIONALLY_ACCEPTED` |
| Merge status at review | `PENDING_DOCUMENT_CORRECTIONS` |
| Corrections applied | `d34eb42410c27df53d145bbc3d3ac77730a7f718` |
| Current merge status | `READY_FOR_DOCS_ONLY_MERGE` |

## Accepted strategic direction

1. Adopt *Infrastructure for Independent Social Life* as the proposed long-term positioning.
2. Preserve the existing six-kernel architecture and protocol ownership boundaries.
3. Treat Commons Compiler and Institution IR as non-normative architectural concepts.
4. Prioritize voluntary resource communities as the first proposed vertical domain.
5. Preserve exit, dissent, correction, privacy and peaceful dissolution as fundamental design
   requirements.

## Required documentation corrections

- Correct the cryptographic identity and timestamp guarantee.
- Distinguish proposed institutional invariants from approved protocol invariants.
- Rename or explicitly constrain `DP-TRUTH`.
- Clarify that Commons Compiler validation is a future capability, not an existing implementation.

## Corrections applied in this revision

Commit `d34eb42` applies all four corrections:

- signatures now prove key-signed data and integrity, not real-world identity, trusted time or
  factual truth;
- invariants are split into proposed machine-enforceable constraints, governance-protected rights
  and real-world commitments, with future protocol design/validation/approval required;
- `DP-TRUTH` is renamed `DP-TESTIMONY` and explicitly does not adjudicate truth;
- compiler validation is marked as a target capability; no Institution IR specification or
  verified cross-system authorization interface is claimed.

## Authority boundaries

This review does not authorize implementation, protocol changes, G0/G1 acceptance, T02/T03
progression, T04 execution, field deployment or production security claims.

G0/G1 remain `VALIDATED` with `GRANTED=false`.

This architecture review does not constitute external third-party verification or independent
technical reproduction (G2A-T01).

## Adoption procedure

After the four documentation corrections were reviewed, a separate strategy adoption decision may
authorize a docs-only merge. The adoption record is
[`adoption/2026-11-08-strategy-adoption.md`](../adoption/2026-11-08-strategy-adoption.md).
