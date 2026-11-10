<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Koinoweave — Positioning

**Document status:** corrected v0.1 baseline · **Version:** v0.1 — 2026-11-07 · **Scope:** mission, philosophical corrections, application-domain framing, and claim-language rules. This document overrides the original proposal's positioning language.

---

## 1. Revised mission statement

**English.** Koinoweave is an offline-first resource coordination protocol for mutual aid. It lets a community verify issuer authorizations without a network, account for physical stock without double-allocation, coordinate delivery, and keep provisional, auditable records that can be reconciled when devices meet again — without requiring a live server or a central authority to be online. It verifies and records; it does not adjudicate, identify people, or guarantee safety.

**Chinese (one sentence).** Koinoweave 是一个面向互助场景的离线优先资源协调协议：在没有实时服务器的情况下，社区可以离线验证授权、以不可重复分配的方式管理实物库存、协调交付，并保留可审计的暂定记录，待重新连接后核对；它只负责验证与记录，不裁决、不识别个人，也不承诺安全。

**What the mission commits to (and to what status):**

| Commitment | Status |
|---|---|
| Offline verification of signed capability envelopes (KW-001) | `[IMPLEMENTED v0.1]` |
| Physical stock reservation accounting without double allocation on one device | `[IMPLEMENTED v0.1]` |
| Append-only, replay-safe local ledger and durable outbox | `[IMPLEMENTED v0.1]` |
| Delay-tolerant bundle movement preserving message meaning | `[IMPLEMENTED v0.1]` |
| Provisional settlement with preserved conflicts, never silent overwrite | `[IMPLEMENTED v0.1]` |
| Opt-in minimal audit export | `[IMPLEMENTED v0.1]` (export only; no Traceweave ingestion) |
| Multi-device and field-hardware operation | `[PLANNED G2]` and beyond |
| Any promise of safety, anonymity, or unbreakable double-spend prevention | Never claimed (`docs/security/threat-model.md` §11) |

---

## 2. Three philosophical corrections

The original proposal carried three claims that were inspiring, quotable, and wrong for an engineering baseline. Each is corrected here, with the consequence for docs and code.

### 2.1 "Inalienable parallel polis" is an aspiration, not a shipped feature

| | |
|---|---|
| **Original framing** | Koinoweave enables an inalienable, parallel polity that can operate outside existing institutions. |
| **Problem** | A physical mutual-aid network still depends on energy, transport, supply chains, storage, medical systems, property, and law. Software can make coordination cheaper and more resilient; it cannot make a community inalienable, autonomous from material constraints, or immune to institutions. Presenting this as a property of the protocol invites communities to underprepare for exactly the failures that matter. |
| **Corrected position** | "Parallel resilience" is a long-term aspiration about reducing coordination dependence on any single online authority — not a characteristic of v0.1 and not a claim about political or material independence. Koinoweave reduces *coordination* dependency; it does not remove *material* dependency. |
| **Consequence** | Roadmaps, pilot plans, and participant materials must describe concrete capabilities, not polities. Any "inalienable" language is removed from claims; the long-term direction, if stated, is labeled as aspiration with no shipping status. |

### 2.2 "Code is law, cryptography is sanctuary" becomes "code constrains power, cryptography verifies commitments"

| | |
|---|---|
| **Original framing** | Code is law; cryptography is sanctuary. The protocol's rules and proofs replace institutional judgment. |
| **Problem** | Code as unappealable law is a governance failure, not a feature. Software cannot hear context, proportionality, error, coercion, or a person's appeal; making it the final judge converts bugs and adversarial edge cases into irreversible harm. Cryptography does not create safety; it verifies commitments. A signature proves a key was used, not that an action was right. |
| **Corrected position** | Code constrains power by making commitments auditable and replay-safe; cryptography verifies commitments but does not sanctify them. The protocol is deliberately not an adjudicator: Koinoweave verifies, allocates, records provisionally, and preserves conflicts for human and institutional review. A conflict — including a nullifier conflict — is evidence, and **must never automatically and permanently revoke food, medical, or shelter access**. |
| **Consequence** | No kernel may emit an irreversible punitive verdict (`crates/kw-settlement`, `crates/kw-identity` boundaries). Repeated-presentation and double-claim signals escalate with preserved evidence; they do not execute revocation. Appeals live outside this protocol (Axioweave or human governance) and are not implemented here. Final settlement is reserved and requires authority (`docs/adr/0004-provisional-settlement.md`). |

### 2.3 Youth mutual aid is the first application domain, not the protocol's identity

| | |
|---|---|
| **Original framing** | Koinoweave is a protocol for youth mutual aid. |
| **Problem** | A first deployment is not an identity. Binding the protocol's identity to one demographic narrows the design, invites the wrong threat assumptions (a youth social context is not a disaster or refugee context), and makes the project read as a niche product rather than an infrastructure substrate. |
| **Corrected position** | Youth mutual aid is the **first application domain** and the first pilot candidate. The protocol is domain-neutral: disaster relief, community governance, remote medicine, refugee aid, off-grid research, and infrastructure-failure response are equally valid application domains, each with its own threat model, consent regime, and gate evidence. |
| **Consequence** | Docs describe domain-neutral mechanisms and name domains as examples. Any domain pilot requires its own deployment authorization record (institutional, outside KW-G0..KW-G5); a successful youth pilot does not authorize a disaster-response deployment. Threat models are re-evaluated per domain, because adversaries and consequences differ. |

---

## 3. What Koinoweave is and is not

| Is | Is not |
|---|---|
| Offline-first verification and resource-coordination protocol | An online service, platform, or app store product |
| Reference implementation in Rust with a Linux CLI/daemon | A finished field system; Android shell, QR scanning, and radio channels are not implemented |
| A provisional, audit-friendly record system | A payment network, final settlement layer, or blockchain |
| A verifier of issuer-signed claims | An identity system, personhood oracle, or sybil-resistance mechanism |
| A coordinator of physical stock and delivery claims | A guarantee that goods arrive, that counts are honest, or that people are safe |
| An evidence-preserving component of human governance | An adjudicator whose verdicts are final |

---

## 4. Application domains

The same kernels are intended to serve several domains, with separate pilots and separate authorization records:

| Domain | Why the mechanisms fit | Domain-specific risk to add before any pilot |
|---|---|---|
| Youth mutual aid (first domain) | Low connectivity, small stocks, trust through people and institutions | Coercion among peers, safeguarding, minors' data protection |
| Disaster relief | Partitioned infrastructure, urgent stock allocation, later reconciliation | Physical danger, mass displacement, authority coordination |
| Community governance | Auditable commitments and provisional records for shared resources | Political capture, majoritarian misuse, appeal mechanism |
| Remote medicine | Offline qualification checks and delivery receipts for supplies | Medical harm, clinical liability, privacy of health data |
| Refugee aid | Offline operation, minimal identity exposure, portability across devices | State surveillance, trafficking, documentation coercion |
| Off-grid research | Resource accounting without infrastructure | Isolation, equipment trust, long delays |
| Infrastructure-failure response | Delay-tolerant records, provisional settlement, conflict preservation | Time pressure, degraded devices, no institutional backstop |

Domain fit is a hypothesis until a domain-specific threat model and a separate deployment authorization record exist. Do not present one domain's evidence as another domain's safety case.

---

## 5. Claim-language rules

These rules apply to docs, README, participant materials, and public statements.

1. **Tag non-trivial technical claims** with a status: `[IMPLEMENTED v0.1]`, `[PLANNED Gx]`, or `[NOT IMPLEMENTED]`, or the register statuses in `docs/security/threat-model.md` §11.
2. **No physical-safety promise.** Never say the protocol protects people, guarantees delivery, or makes a community safe. Say what evidence it records and what it cannot establish.
3. **No untraceability or anonymity claim.** MAC randomization, transport encryption, and database encryption do not produce anonymity or post-seizure secrecy (`docs/security/threat-model.md` §5d). Say "reduces casual leakage"; never "anonymous".
4. **No absolute detection claim.** Say "the protocol can detect X when Y evidence is present". Never "100% detection", "cannot double-spend", or "prevents fraud".
5. **Separate evidence from authorization.** A passed gate is technical evidence; a pilot requires the separate deployment authorization record defined in `docs/acceptance/gates.md` §2.7 (`docs/adr/0005-claims-vs-deployment-authorization.md`). No lab result is a safety guarantee.
6. **No "inalienable", "sanctuary", "law", or "trustless" framing** as a description of shipped capability. Describe mechanisms and their limits; mark aspirations as aspirations.
7. **State the environment with every number.** A range, latency, success rate, or battery figure is meaningless without device, conditions, sample size, and denominator.
8. **Non-claims are mandatory in pilot material.** Participant-facing documents must state: no safety guarantee; offline bearer tokens can be double-spent; no anonymity; device seizure and coercion are not defended; a signed claim is not a proven fact.
9. **Label research and settlement limits where they apply.** Anonymous qualification proofs (KW-G3) are a `[NOT IMPLEMENTED]` research track; e-cash is `[NOT IMPLEMENTED]` and optional only after KW-G4; final settlement is simulated-only in v0.1. These must not be presented as shipped features.

---

## 6. Audience and status

| Audience | What they should take from this document |
|---|---|
| Implementers | Scope: kernel boundaries and provisional semantics; no adjudication APIs. |
| Reviewers | The claim-language rules are part of the deliverable; overclaiming is a defect. |
| Deployment partners | The system is v0.1: Linux processes and file carriers; any field use needs a deployment authorization record and domain-specific evidence. |
| Participants | What the system records, what it does not promise, and why appeals are human. |

**Status.** Positioning is a corrected baseline, not a marketing release. v0.1 is a research-grade reference implementation with substantial gaps listed in `docs/architecture/overview.md` §7 and `docs/acceptance/gates.md` §8. No pilot is authorized.

*Version: v0.1 — 2026-11-07.*
