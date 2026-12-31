<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# ADR-0012: Engineering principles for cryptography

**Status:** Proposed; describes the code on branch `crypto/pq-agility`, not accepted by the maintainer · **Date:** 2026-12-27 · **Scope:** every later change that touches cryptography, identity or claims about them.

---

## Context

ADR 0009 to 0011 choose algorithms and formats. Those choices will age. This ADR records the constraints that must outlive them, and says for each what enforces it today: a test, a check, a
code path, or only a reviewer. "Review only" is a gap that a person must cover; it is not a guarantee.

## Principles

| # | Principle | Enforced by |
|---|---|---|
| P1 | **No algorithm is an irreplaceable base.** Every signature names its suite; at least two operational suites work; the recovery root rests on another assumption. Both operational suites contain ML-DSA, so this does not hold for ML-DSA itself. | Code: closed `Suite` enum, exhaustive `match`. Tests: `algorithm_failure_drill`, `commands_accept_only_known_and_permitted_suites`. Gaps: ML-DSA, SHA-256 and the recovery suite, see *Limits*. |
| P2 | **Data ownership and logical identity are not bound to one algorithm.** `identity_id` is a hash of the genesis record; keys and suites change under it. | Code: identity records (KW-004), registry lookup by identity, epoch and key id. Tests: `peers_follow_a_rotation`, `history_replays_after_every_kind_of_change`. |
| P3 | **An algorithm update does not break business semantics.** Stock, limits, receipts and reconciliation do not depend on the suite. | Code: no crate outside `kw-crypto` branches on an operational suite. Checked by the experiment below; not repeated by CI. |
| P4 | **Policy is explicit, verifiable and versioned.** Default deny; one table per build; a device can only tighten it. | Tests: `committed_policy_file_is_current` compares `security/crypto-policy.json` with the code, `tightening_only_lowers`. Check: `scripts/check_crypto_inventory.py`. |
| P5 | **No silent downgrade.** An unknown suite, another version or a forbidden pair is an error; nothing is negotiated and nothing falls back. | Tests: `p2_p3_protocol_and_version`, `p5_suites`, `artifacts_of_0_1_are_refused`, `weaker_unknown_and_mixed_suites_are_refused`, `policy_is_enforced_by_sign_and_verify`. |
| P6 | **Standards and mature implementations first.** | Tests: RFC 10073, ACVP and Wycheproof vectors, for signatures run against two code bases. Exact versions in `Cargo.lock`; `cargo deny`. The choice itself: review only. |
| P7 | **No invented primitive, combiner or KDF construction.** | Check: `scripts/check_crypto_inventory.py` finds primitives and random sources outside `kw-crypto` and every new package. A home-made construction *inside* `kw-crypto`, or one built from `sha2`: review only. |
| P8 | **Claims match evidence.** No claim of certification, independent audit or absolute security. What was not run is reported as not run. | `scripts/run_checks.sh` reports NOT RUN and is then not green. The text of documents: review only. |
| P9 | **External limits are recorded, not hidden**, for example the Ed25519-only `weave-record/1` format. | Code: capabilities derived from it carry `CLASSICAL_ONLY` and need explicit trust (KW-1212, `source_assurance_is_accepted_one_by_one`). Completeness of the list in `security/RESIDUAL-RISKS.md`: review only. |
| P10 | **A future KEM starts with a standardized hybrid** and its own ADR. None exists now. | The rule is a member of `security/crypto-policy.json`. A new KEM package fails the inventory check until it is entered. The choice itself: review only. |
| P11 | **Old sign-offs do not carry over.** A new generation, suite or policy needs its own evidence. | Check: `scripts/check_frozen_corpora.py` keeps 0.1 fixtures unchanged. ADR 0005. Not citing old records for new code: review only. |

## Experiment of 2026-12-27

Run on a copy of commit `69c4c02`; none of the changes is in the repository. Unchanged copy: 633 tests pass.

| Change in the copy | Result |
|---|---|
| Preferred suite `Forbidden` in the built-in policy | 87 tests fail and one test program aborts. All of them name that suite, use the default suite, pin the policy or read fixtures signed with it |
| The other operational suite `Forbidden`, suite constants of the tests swapped | 97 fail and the same program aborts, for the same reasons or because the test fakes key bytes of a certain suite |
| Both of the above, only tests of delivery, exchange, authorization, reconciliation, faults, crashes, checkpoints, `koinod`, FFI and the offline handoff | all pass in both directions |
| A third composite suite made of components already present | non-test code changes in three files, all in `kw-crypto`, and two of its test files to compile; then 631 pass, 2 fail (both pin the suite list); the offline demo passes with the new suite |
| Preferred suite `HistoryOnly` in the built-in policy, devices made by the unchanged build | signing and new acceptance refused, `recover` to the other suite works and deliveries go on, but full replay failed. Fixed since: replay judges recorded identity records under usage `History`; test `a_ledger_replays_after_its_suite_was_retired` |

The steps that follow from this are in `crates/kw-crypto/README.md`.

## Limits

- **Both operational suites share ML-DSA** (87 and 65) and the ML-DSA code of AWS-LC. The drill covers a failure of one parameter set or of one classical half. If ML-DSA itself or that code fails, both suites
  rest on their classical half only; a way out needs a new suite and a new protocol version.
- **Retiring a suite stops new use only.** After a build lowers it to `HistoryOnly`, artifacts of that suite that have not arrived yet are refused.
- **One recovery suite.** `SLH-DSA-SHA2-192s` is the only suite for `identity-recovery`, and its name is fixed in the recovery file format. If it fails there is no second one; adding one needs a new format version.
- **SHA-256** is fixed in digests, identity ids, key ids and the ledger chain, and **XChaCha20-Poly1305** and **Argon2id** in the formats `KWS2` and `kw-recovery-key/1`. Each can be replaced only by a new format version.
- **The set of suites is part of the protocol version.** A device with an older build refuses a new suite (KW-8001).

## Consequences

**Positive.** A later author can see which rules a machine holds and which need a person.

**Negative.** Principles P6 to P11 depend at least partly on review, and there has been no independent review. The experiment is a snapshot and has to be repeated before a suite is added or retired.

**Evidence does not carry over.** This ADR is not acceptance evidence for generation 0.2.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Leave the rules in ADR 0009 | They would be tied to the algorithms chosen there |
| State the principles without how they are enforced | Reads as a promise that nobody checks |
| Test every business test with every suite in CI | Doubles the test time; two suites already appear in the suite-specific tests. May be added later |

## References

- `security/DESIGN.md`; ADR 0005, 0009, 0010, 0011; `docs/protocols/signatures-0.2.md`; `crates/kw-crypto/README.md`; `AGENTS.md`.
