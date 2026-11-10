<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# G2A-T01 — Independent Reproduction Kit (G0/G1)

**Status:** `[PENDING INDEPENDENT REPRODUCTION]`. The producer cannot perform the independent
review of its own evidence. This kit lets a reviewer execute and sign a separate record. Nothing
here grants a gate.

**Target record:** [`records/G0-G1-2026-11-07/`](records/G0-G1-2026-11-07/README.md), revision 2,
bound to tag `evidence-G0-G1-2026-11-07-r2`, candidate product `e29502c` (`v0.1.0-rc.1`), evidence
revision `beb1174`. The defective revision 1 is retained as `…-r1-superseded`.

## 1. Start from a clean, independent environment

Do not use the producer's checkout, `target/`, Cargo cache, Python environment, logs, or any
untracked file. Use a fresh machine/container or at least a fresh user account with a cold build
directory. Record the OS, Rust/Python versions, `Cargo.lock` SHA-256, `CARGO_HOME`, and whether a
package cache was reused.

```bash
git clone https://github.com/haeliotang/koinoweave.git kw-review
cd kw-review
git fetch --tags
git checkout evidence-G0-G1-2026-11-07-r2
git status --porcelain            # must be empty
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-2026-11-07
```

## 2. Four required checks

### Check 1 — provenance and source independence

- Verify `v0.1.0-rc.1` peels to `e29502c`, and the evidence tag peels to the record commit.
- Verify `e29502c` is an ancestor of the evidence revision `beb1174`, and that the product-code
  diff between them is empty (test/tooling/docs only).
- Verify the record's `candidate.json` matches the observed SHAs and manifest digest.
- Confirm no untracked files were used to produce the evidence.

### Check 2 — result independence

Run all commands from the record on the reviewer's own environment and save raw output:

```bash
cargo build -p kw-cli -p koinod
cargo test --workspace
cargo test -p kw-kernel --test faults -- --nocapture
cargo test -p kw-contract --test fixtures -- --nocapture
python3 tools/pyvalidator/validator.py --fixtures fixtures/contract
./scripts/demo_offline_handoff.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Compare exit codes, test counts, raw logs and the artifact manifest. Distinguish deterministic
results (exit codes, fixture outcomes, replay digests) from environment-dependent output (paths,
durations, wall-clock fields).

### Check 3 — independent counterexamples (reviewer-designed)

Do not only replay the producer's 37 fixtures. Design a small independent set that tries to break
the frozen contract, for example:

- mutate the signed capability/receipt payload and confirm the expected `KW-1005` / `KW-1006`;
- craft abnormal timestamps (calendar-invalid, fractional-edge, leap-second `:60`) and record the
  observed codes;
- send duplicate bundles/messages and confirm idempotency and conflict preservation;
- corrupt a frame/bundle and confirm non-zero rejection with no state change;
- attempt recovery after a killed process and compare replay digests;
- test the CLI/FFI read-only boundary with malformed/oversized requests (see
  `docs/acceptance/G2A-T02-T03.md`);
- attempt to make a read-only FFI command change state (event count/replay digest must not move).

Each counterexample needs its own command, raw output, expected result, and observed result. A
reviewer-designed failure that contradicts the frozen contract is a blocking defect, even if the
producer's fixtures pass.

### Check 4 — independent conclusions

The reviewer's record must answer separately:

1. Is the evidence complete and traceable to a specific commit/tag/manifest digest?
2. Does the implementation satisfy the frozen KW-001/KW-002/KW-003 contract?
3. Are the declared invariants (allocation, ledger, provisional settlement, time handling,
   idempotency) adequately tested?
4. Are there blocking defects affecting G0/G1?

A positive technical reproduction only means the evidence is eligible for a gate decision. It is
**not** an independent governance authorization, does not authorize a pilot, and does not permit
`GRANTED` to be set by the reviewer's tooling.

## 3. Producing the independent record

Create a **new** record (never edit revision 2):

```
docs/acceptance/records/G0-G1-<reviewer-date>-independent/
  README.md                  # four conclusions + reviewer identity/affiliation
  environment.json           # machine/OS/tool versions, CARGO_HOME, cache reuse statement
  provenance.md              # SHA/tag/manifest observations
  commands.json              # command, exit code, duration, log path, log SHA-256
  logs/                      # raw logs
  counterexamples.md         # reviewer-designed tests, expected vs observed
  manifest.json              # reviewer's own artifact manifest
  GRANTED                    # only if a separate authorized signer decides to grant
```

`GRANTED` is a decision, not a test result. Until a named authority signs it, G0/G1 remain
`VALIDATED (producer evidence)` and not granted. The unversioned `evidence-G0-G1-2026-11-07` tag is
a deprecated alias and must not be moved.

## 4. Reviewer checklist shorthand

```bash
git status --porcelain                      # clean
git describe --tags --exact-match e29502c   # v0.1.0-rc.1
git describe --tags --exact-match HEAD      # evidence-G0-G1-2026-11-07-r2
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-2026-11-07
git diff --name-only e29502c..beb1174 -- crates apps Cargo.toml Cargo.lock specs fixtures/contract tools/pyvalidator
# expected product diff: none (review the output; test-only files may appear)
```

Record everything. Do not rely on this kit's summary; it is the reviewer's raw artifacts that
matter.
