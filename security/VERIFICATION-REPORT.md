<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Verification report for generation 0.2

What the producers checked on branch `crypto/pq-agility`, how to repeat it, and what was not checked. It is producer evidence ([ADR 0005](../docs/adr/0005-claims-vs-deployment-authorization.md)):
**not an independent audit, not a certification, not an acceptance.** The gates G0 to G9 here are those of the change of cryptography. They are not the gates of [`docs/acceptance`](../docs/acceptance/gates.md), of which 0.2 has passed none.

Grades: **VERIFIED**: everything named was run and passed. **PARTIAL**: something named was not run or is missing. **BLOCKED**: could not be judged. **NOT APPLICABLE**: there is nothing to judge.

## Verdict

**PARTIALLY ESTABLISHED.**

Shown on one platform (macOS on arm64): KW artifacts carry hybrid signatures as standardized, keys can be replaced and recovered, and two implementations agree on the formats. Not shown: any run on Linux, on GitHub Actions, on a phone or with the oldest supported Rust;
resistance to side channels; behaviour at power loss. The weave boundary stays classical, and there is no confidentiality between devices.

## Gates

| Gate | Grade | Reason | Commands |
|---|---|---|---|
| G0 Inventory and threat model | PARTIAL | Checked by machine: [`CRYPTO-INVENTORY.json`](CRYPTO-INVENTORY.json) agrees with the lock file, the code and the policy; planted violations are found. **Not verified:** the descriptions in the inventory (a review found one wrong, now corrected; R-61) and whether [`THREAT-MODEL.md`](THREAT-MODEL.md) is complete | `scripts/run_checks.sh crypto-inventory crypto-inventory-controls links` |
| G1 Primitives, dependencies, policy | VERIFIED | Official RFC 10073, ACVP and Wycheproof vectors pass in Rust, for signatures over two code bases, and in Python. Argon2id and XChaCha20-Poly1305 have one Rust code base, published values, and Python as the second for the recovery file; the policy file equals the code; no advisory is open. Scope: correct results, not constant time | `cargo test --locked -p kw-crypto`; `scripts/run_checks.sh vectors-0.2 deny apache-licences` |
| G2 Agility and key lifecycle | PARTIAL | Rotation, recovery, revocation, KEK rotation, change of suite and retirement of a suite pass, also with a crash at each step. The retirement was shown in a test, not repeated with two real builds; power loss was not tested; both operational suites share ML-DSA (R-01) | `cargo test --locked -p kw-kernel --test rotation --test key_crash`; `cargo test --locked -p kw-storage` |
| G3 Key establishment and communication | NOT APPLICABLE | There is no key establishment, no encryption to others and no network code. The policy reserves the rule for a first one, and `deny.toml` refuses the usual packages for it | `scripts/run_checks.sh crypto-inventory deny` |
| G4 Authentication and signatures | PARTIAL | All KW artifacts need both halves; stripped, exchanged, forbidden and unknown forms are refused. Weave records, grants and declarations stay Ed25519 (R-10). A device cannot sign as a witness (R-34) | `cargo test --locked -p kw-contract`; `cargo test --locked -p kw-cli --test downgrade` |
| G5 Protocol, data and history | PARTIAL | Rust and Python agree on the corpus; replay compares every row; history survives rotation, recovery and a retired suite. Artifacts and databases of 0.1 are refused by decision, without migration. Conflicts of a report are stored without a limit (R-45) | `scripts/run_checks.sh validator-0.2 validator-0.2-tests frozen-corpora demo`; `cargo test --locked -p kw-kernel` |
| G6 Adversarial verification | PARTIAL | Changed inputs with fixed seeds for every parser, killed and competing processes, removed checks (113 of 114 noticed), reviews; the findings of two early rounds (16 and 17) and of the design review are not listed. **Not done:** fuzzing guided by coverage, measurement of side channels, power loss, anybody independent | `cargo test --locked -p kw-contract --test hostile`; `cargo test --locked -p kw-kernel --test hostile_input --test hostile_processes --test tamper` |
| G7 Platforms, languages, performance | PARTIAL | Run on macOS arm64 only. Android arm64 was built, never run. Linux and Rust 1.89 were not run. Windows does not compile. Two languages agree. Speed was measured on one laptop, not on a phone | `scripts/run_checks.sh ffi-library ffi-equivalence android msrv`; commands in [`measurements/2026-12.json`](measurements/2026-12.json) |
| G8 Supply chain and CI | PARTIAL | Exact versions with hashes, licence and source rules, secret scan, frozen files, tests that the checks find planted violations. The workflow has never run on GitHub. Releases are not signed | `scripts/run_checks.sh deny secrets sbom reuse gate-controls no-test-hooks` |
| G9 Clean reproduction and final audit | PARTIAL | A fresh clone of commit `05ff97b` with an empty build directory: 26 of 27 gates PASS and the tree stayed clean. **Not done:** `msrv` (toolchain absent), another machine or system, a comparison of the binaries bit by bit, an independent audit | `scripts/run_checks.sh` in a clean clone |

## How to repeat it

```bash
python3 -m venv VENV    # outside the repository
VENV/bin/python -m pip install --require-hashes --only-binary :all: -r tools/pyvalidator_v2/requirements.txt
KW_PYTHON=VENV/bin/python scripts/run_checks.sh
```

A missing tool gives NOT RUN, and the result is then not green. `scripts/run_checks.sh --list` names the gates of the script.

## State of the runs

The run that counts is the last one: a fixed commit, a fresh clone, an empty build directory. After it only this report and `PROGRESS.md` were changed.

| Run | State of the code | Result |
|---|---|---|
| Complete `scripts/run_checks.sh`, first | before the last commit | 26 of 27 gates PASS; `msrv` NOT RUN, the toolchain is absent |
| Complete `scripts/run_checks.sh`, second | shortly before the last commit | 25 PASS; `msrv` NOT RUN; `android` FAIL: the program was built, the check of its architecture refused it. The scripts of this gate were changed afterwards |
| `frozen-corpora validator-0.1 validator-0.2 validator-0.2-tests vectors-0.2 apache-licences deny crypto-inventory secrets` and the tests of `kw-crypto` | while the rulings were being implemented | PASS |
| `links reuse gate-controls crypto-inventory-controls` | same | PASS |
| Complete `scripts/run_checks.sh`, third | with the rulings, not committed | 26 of 27 gates PASS, also `android` (a build only); `msrv` NOT RUN |
| Complete `scripts/run_checks.sh`, fourth | with the corrections after the review of the rulings, not committed | 26 of 27 gates PASS (733 tests in the workspace, 206 with test hooks); `msrv` NOT RUN. Only this report was edited afterwards |
| Complete `scripts/run_checks.sh`, fifth, 2026-12-27 | commit `05ff97b` in a clean clone, macOS arm64, 14 minutes | 26 of 27 gates PASS (733 tests in the workspace, 206 with test hooks, 1 with the external container vectors); `msrv` NOT RUN, so the script ends with 3, not green. Packages came from the local cargo cache, checked against `Cargo.lock`; the Python environment existed before |
| All gates of `scripts/run_checks.sh` in three parallel runs, 2026-12-29 | with the import rule of ADR 0013, not committed, in the working directory, macOS arm64 | 26 of 27 gates PASS (738 tests in the workspace, 211 with test hooks, 1 with the external container vectors); `msrv` NOT RUN. Not a clean clone. The five new tests are in `crates/kw-weave-intake/tests/rooted.rs`; six parts of the rule were removed one at a time and a test failed each time. Only this report and `PROGRESS.md` were edited afterwards |
| Tests `refused_receipts`, `receipt_id_collision`, `checkpoint`, `tamper` of `kw-kernel`, `contract` of `kw-contract`, all of `kw-settlement` | with the rulings | PASS |

The complete runs are from the producers' logs. The number of removed checks in G6 is from before the rulings.

## Not run

| What | Consequence |
|---|---|
| GitHub Actions, any job | the workflow may fail for reasons that do not show locally |
| Linux | file modes, durable renames and linking of AWS-LC were not seen there |
| Rust 1.89, gate `msrv` | the oldest supported version is a claim for this code. `cargo build --workspace --locked` passed once with 1.89.0 on an earlier state of the tree; it was not repeated |
| Android on a device or emulator | only a build |
| Windows | does not compile: the code uses Unix file modes |
| Fuzzing guided by coverage | only inputs changed with fixed seeds |
| Side channels | no statement about constant time |
| Power loss | only killed processes; syncing was not tested against real loss |
| Retiring a suite with two real builds | a test simulates it since the defect was fixed |
| Independent review | nobody outside the project has looked at 0.2 |

## What would change the verdict

1. The gate `msrv` with Rust 1.89, and with it a green run of the whole script in a clean clone.
2. A green run of the workflow on GitHub, which adds Linux.
3. A run on an Android device, with times.
4. An independent review of `kw-crypto`, KW-004 and the key storage.

Even then the scope stays: KW artifacts, not weave records, and authentication, not confidentiality.
