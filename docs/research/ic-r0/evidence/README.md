<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# IC-R0 evidence

`ic-r0-evidence.json` is generated deterministically by:

```bash
python3 scripts/ic-r0/ic_r0.py --run \
  --out docs/research/ic-r0/evidence/ic-r0-evidence.json
```

It is a **simulation evidence package**, not a Koinoweave Gate record and not
real-world validation. It contains:

- the fixed seed and per-scenario event traces/state hashes;
- invariant results, expected rejections, partition conflicts;
- compiler dry-run outcomes;
- the domain-pack adapter registry, C1 contract vectors, full B2 loop and
  scripted prototype results;
- `interactive-session.jsonl`, a deterministic terminal-prototype transcript;
- 30 deterministic scenarios, including simulator-to-v1 IR export/roundtrip, event-trace replay, corrupt-history blocking, portability import, merge semantic preflight and auditable decisions, explicit-consent merge with collision refusal/ID namespacing, a multi-community merge/bootstrap/collective/fission cycle, grant expiry, collective grants with holder/founder exit (active and pending), delegated revocation and a 24-step seeded lab run;
- `visual-prototype.png`, a headless-browser screenshot of the local visual prototype;
- `domain-pack-conformance.json`, shared vectors executed against Python and JavaScript;
- `acceptance.json`, the generated IC-R0 acceptance audit;
- `traceability.json`, the operation/event/authorization mapping audit;
- `ir-semantics.json`, an independent data-only audit of the exported IR;
- `ir-cross-runtime.json`, Python/JavaScript comparison of that audit;
- `verification.json`, the full research-check summary;
- `review-manifest.json`, deterministic review-package manifest;
- `review-manifest-check.json`, independent manifest hash/coverage check;
- `user-study-protocol.json`, protocol presence/boundary check;
- `formal-evidence.json`, TLA/Alloy model/log/metadata consistency;
- `review-bundle.json`, deterministic review bundle metadata;
- `external-contract-self-test.json`, synthetic validator self-test;
- `tla-trace-conformance.json`, collective event/TLA action conformance;
- `tla-workshop-trace.json`, workshop event/TLA action conformance;
- `federation-trace.json`, delegated shutdown replay;
- `federation-roundtrip.json`, failed federation through v1 IR;
- `fission-roundtrip.json`, fission successors through v1 IR;
- `exit-roundtrip.json`, retained obligations through v1 IR;
- `export-coverage.json`, state-to-export field mapping;
- `export-consistency-mutations.json`, per-field corruption detection;
- `ir-semantics-parity.json`, cross-language illegal-case agreement;
- `compiler-submission-reference.json`, validated submission example;
- `external-submissions.json`, external submission intake;
- `external-intake-selftest.json`, intake accept/reject path;
- `docs-links.json`, local documentation link audit;
- `event-schema.json`, event sequence/field audit;
- `evidence-replay.json`, all-scenario hash replay;
- `digest-links.json`, derived digest freshness;
- `fuzz-federation.json`, 10-seed federation failure fuzz;
- `ci-consistency.json`, CI/document check-count agreement;
- `doc-claims.json`, numeric documentation claims vs evidence;
- `user-study-materials.json`, study kit completeness/PII audit;
- `schema-strictness.json`, closed core contract schemas;
- `migrated-roundtrip.json`, migrated v1 load/export/compile;
- `research-isolation.json`, static isolation scan;
- `status-consistency.json`, overview vs acceptance/intake;
- `reproduce-script.json`, one-command script contract;
- `rejection-codes.json`, refusal/blocking code registry;
- `status-vocabulary.json`, evidence status vocabulary;
- `merge-conflicts.json`, merge conflict preservation;
- `merge-federation-guard.json`, explicit federated-merge rejection;
- `founder-exit-gap.json`, recorded authority-creation limitation;
- `succession-design.json`, hypothesis-boundary audit;
- `s26-state-space.json`, bounded founder-exit recovery model;
- `doc-counts.json`, cross-document numeric consistency;
- `branch-scope.json`, research-branch path isolation;
- `path-hygiene.json`, host-path audit;
- `seed-sweep.json`, multi-seed invariant/replay sweep;
- `fuzz.json`, randomized adversarial policy sweep;
- `fuzz-long.json`, 100 additional fuzz seeds;
- `fuzz-multi.json`, multi-community merge/fission fuzz;
- `fuzz-recovery.json`, portability/recovery fuzz;
- `termination-semantics.json`, retained obligations after dissolution;
- `conflict-roundtrip.json`, open conflict through v1 IR;
- `conflict-trace.json`, conflict event/TLA ordering;
- `compiler-conflicts.json`, compiler plan outcomes for conflicts;
- `compiler-plans.json`, schema-validated compiler outcomes;
- `compiler-contract-self-test.json`, compiler vector self-test;
- `illegal-ir-cases.json`, executable illegal-state fixtures;
- the IC-R0 acceptance mapping;
- explicit limitations and `SIMULATION_ONLY` scope.

Running the command twice with the same seed must produce identical bytes. The
Alloy/TLA+ drafts are not checked by this command. The TLA+ positive and
counterexample checks are recorded separately in `tlc-workshop.log` and
`tlc-counterexample.log`.
