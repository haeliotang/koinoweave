# G0/G1 Candidate Acceptance Evidence — 2026-11-07

**Status vocabulary.** IMPLEMENTED means the code path exists. VALIDATED means this record
contains reproducible producer evidence. GRANTED means an independent reviewer accepted the gate
after reproduction. **This record claims VALIDATED for G0 and G1 only; GRANTED is false and no
deployment authorization is granted.**

**Record revision 2 (pre-publication correction).** Revision 1 was committed as `0d76dbd` and
withdrawn before any independent review: its manifest bound an untracked macOS metadata file, so a
clean clone could not verify it. This revision binds only git-tracked files plus the raw evidence
logs, and a clean-clone verification has passed. No behavioral result changed.

## Candidate baseline

| Field | Value |
| --- | --- |
| Product candidate commit | `e29502cf39b9581807a73386364d5dae770a4431` |
| Candidate tag | `v0.1.0-rc.1` (expected `v0.1.0-rc.1`) |
| Evidence revision | `beb1174a1c230cf3c7a11d861eb98bdc130f42ab` |
| Changed files since candidate | ['README.md', 'crates/kw-kernel/tests/faults.rs', 'docs/acceptance/G2A-plan.md', 'docs/acceptance/gates.md', 'docs/acceptance/records/README.md', 'scripts/evidence/freeze_g0_g1.py', 'tests/fault-injection/README.md'] |
| Product-code diff vs candidate | none (test/tooling/docs changes only) |
| Worktree dirty before run | `False` |
| Rust | `rustc 1.94.0 (4a4ef493e 2026-03-02) (Homebrew)` |
| Python | `3.14.0` |
| `Cargo.lock` SHA-256 | `1cb6d82cfa82dba3d2cd92a9d8280b8b901efba1af8a8ae94a3759f60ef9cede` |
| Artifact manifest | `manifest.json` — aggregate `2f59ebe6f6d4a5673860dcfd844d77f65f41908bfd3e7b320f6fb403204c9492` over 126 files |

## Commands and raw results

| Name | Command | Exit | Duration | Log |
| --- | --- | ---: | ---: | --- |
| `cargo_build_bins` | `cargo build -p kw-cli -p koinod` | 0 | 0.113s | [logs/cargo_build_bins.log](logs/cargo_build_bins.log) |
| `cargo_test_workspace` | `cargo test --workspace` | 0 | 3.988s | [logs/cargo_test_workspace.log](logs/cargo_test_workspace.log) |
| `cargo_test_faults` | `cargo test -p kw-kernel --test faults -- --nocapture` | 0 | 0.203s | [logs/cargo_test_faults.log](logs/cargo_test_faults.log) |
| `cargo_test_g0_fixtures` | `cargo test -p kw-contract --test fixtures -- --nocapture` | 0 | 0.108s | [logs/cargo_test_g0_fixtures.log](logs/cargo_test_g0_fixtures.log) |
| `python_validator` | `python3 tools/pyvalidator/validator.py --fixtures fixtures/contract` | 0 | 0.249s | [logs/python_validator.log](logs/python_validator.log) |
| `offline_demo` | `./scripts/demo_offline_handoff.sh` | 0 | 0.904s | [logs/offline_demo.log](logs/offline_demo.log) |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` | 0 | 0.29s | [logs/clippy.log](logs/clippy.log) |
| `fmt_check` | `cargo fmt --all -- --check` | 0 | 0.211s | [logs/fmt_check.log](logs/fmt_check.log) |
| `faults_list` | `cargo test -p kw-kernel --test faults -- --list` | 0 | 0.203s | [logs/faults_list.log](logs/faults_list.log) |

All commands passed: **True**.

## Gate status

| Gate | IMPLEMENTED | VALIDATED (producer evidence) | GRANTED | Basis |
| --- | --- | --- | --- | --- |
| G0 — contract/crypto conformance | yes | yes | **no** | Dual validators agree on the fixture corpus; independent reproduction pending. |
| G1 — offline kernel | yes | yes | **no** | Workspace tests, fault-injection suite, offline demo and replay pass; independent reproduction pending. |
| G2A — real two-device offline handoff | no | no | no | Planned; see `docs/acceptance/G2A-plan.md`. |
| G2 — hardware transport | no | no | no | Not started. |
| G3 — anonymous identity | no | no | no | Not implemented. |
| G4 — settlement | partial foundation | no | no | Receipt reconciliation exists; final settlement is not implemented. |
| G5 — matrix integration | no | no | no | Adapter boundaries only. |
| Real pilot authorization | — | — | **no** | Separate institutional decision; not derivable from this record. |

## Fault-injection evidence (G1)

| Test | In suite | Claim exercised |
| --- | --- | --- |
| `crash_before_commit_keeps_reservation_and_cancel_recovers_stock` | MISSING | Crash before commit: reservation survives; cancel restores stock; replay consistent. |
| `crash_after_commit_keeps_receipt_and_outbox_and_recommit_is_idempotent` | MISSING | Crash after commit: receipt and durable outbox survive; re-commit is idempotent. |
| `duplicate_import_and_import_order_do_not_change_preserved_conflicts` | MISSING | Duplicate imports are idempotent; preserved conflict ids are stable and independent of bundle arrival order. |
| `replay_detects_corrupted_projection_and_refuses_to_claim_consistency` | MISSING | Corrupted projection is detected by replay; no silent repair or false consistency claim. |

## What this record does NOT establish

- It is producer-produced evidence, not an independent review. No reviewer has signed it.
- It does not establish production-grade privacy, security, anonymity, or hardware behavior.
- It does not authorize a field pilot or real-device deployment.
- It does not claim G2–G5 are passed.
- A later product-code change invalidates this record; generate a new candidate record.

## Reproduction

See `reproduction.md` in this directory. Verify the artifact manifest with:

```bash
python3 scripts/evidence/freeze_g0_g1.py --verify docs/acceptance/records/G0-G1-2026-11-07
```
