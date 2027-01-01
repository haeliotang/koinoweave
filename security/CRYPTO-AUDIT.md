<!--
SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
SPDX-License-Identifier: CC-BY-4.0
-->

# Audits by the producers

Findings of the producers about their own work, with severity and state. **None of this is an independent audit.** Two parts: the audit of generation 0.1 before the change, and the reviews of generation 0.2.
It also explains the labels used in [`DESIGN.md`](DESIGN.md).

States: **fixed** means changed, with a test or check named; **accepted** means it stays, with an entry R-.. in [`RESIDUAL-RISKS.md`](RESIDUAL-RISKS.md) or a reason here; **external** means it can only be changed by others.
Names in `code` without a path are tests.

# Part 1: generation 0.1

The labels S-01 to S-23 in this part belong to this audit. S-01, S-19 and S-20 under "Follow-up on the external verifier" in part 2 are labels of another review and mean other findings.

Commit audited: `33c8d7c`, with throwaway tests and by reading, repeated once by a second pass that tried to refute it. Four parts: signatures (S), identity and storage (IDS), formats and interoperability (FI), supply chain (SC).
The second pass confirmed 76 of 77 findings, refuted IDS-22, and added M-01 to M-11. Many labels describe one cause twice.

## Severity after the second pass

| Severity | Labels |
|---|---|
| high | S-01 S-02 S-03 S-14 S-15 S-21 S-22, IDS-02 IDS-03 IDS-04 IDS-05 IDS-15, FI-01 FI-02 FI-04 FI-05, SC-01 SC-02, M-01 M-02 M-03 |
| medium | S-04 S-05 S-06 S-07 S-08 S-09 S-10 S-16 S-17, IDS-01 IDS-06 IDS-08 IDS-09 IDS-10 IDS-11 IDS-12 IDS-13 IDS-14 IDS-20, FI-03 FI-06 FI-07 FI-08 FI-10 FI-13, SC-03 SC-04 SC-05 SC-07 SC-11, M-04 M-05 M-06 M-07 M-08 M-11 |
| low | S-11 S-12 S-13 S-18 S-19 S-20, IDS-07 IDS-16 IDS-17 IDS-18 IDS-19 IDS-21 IDS-23, FI-09 FI-11 FI-12 FI-14, SC-06 SC-08 SC-09 SC-10 SC-12 SC-14, M-09 M-10 |
| info | S-23, IDS-24, FI-15 FI-16, SC-13 |

## State by cause

| Cause | Labels | State and where |
|---|---|---|
| Trust was checked only at admission; revocation could not be set, and adding a key again cleared it | S-01 S-02 S-06 IDS-05 IDS-12 | fixed: `crates/kw-kernel/src/authorize.rs`; `revoked_trust_stops_prepare_and_commit`, `trust_is_written_once`, `trust_window_is_enforced_on_both_sides` |
| Replacing a key broke replay and export; keys were found by a free-text id | S-03 IDS-02 IDS-03 IDS-04 FI-13 | fixed: `crates/kw-contract/src/chain.rs`; `history_replays_after_every_kind_of_change`, `a_peer_is_written_once` |
| Ed25519 was the only protection, with its sizes fixed in types, schemas and storage | S-15 S-21 IDS-15 IDS-20 FI-04 FI-08 | fixed: `crates/kw-crypto`. Accepted from IDS-20: each change reads the whole ledger, R-46 |
| Commit signed a draft read from the database without comparing it | M-02 | fixed: `a_tampered_draft_is_not_signed`, `a_tampered_preparation_event_is_not_signed` |
| Limits of a capability were taken from unsigned columns | M-03 | fixed: `limits_are_read_from_the_signed_envelope` |
| Replay compared neither trust rows nor contents of receipts | S-10 IDS-13 M-04 | fixed: `replay_reports_a_change_in_any_column` |
| A revoked human key did not stop derivation from another import; an unverifiable revocation was skipped | M-01 S-17 | fixed: `crates/kw-weave-intake/tests/revocation.rs` |
| A digest over the signature made a second run fail once signing is randomized | S-22 FI-05 | fixed: `duplicates_are_judged_by_content`, `a_repetition_never_signs_twice` |
| A peer key could take over the device's key id; one key counted as several witnesses; no roles | S-04 S-07 S-08 IDS-11 | fixed: `the_own_identity_is_not_a_peer`, `a_witness_cannot_execute`, `registry_pins_and_keeps_keys_apart` |
| Reconciliation counted unverified witnesses; the stored count never changed | S-05 M-06 | fixed: `witnesses_count_as_they_are_authorized_now` |
| One receipt of a witness and a reconciliation could freeze a capability | M-05 | fixed for a peer that is only a witness: `a_witness_cannot_execute`. Accepted: once an accepted receipt was reconciled, no more is delivered under that capability |
| Trust windows used the raw clock | S-09 | fixed: `the_wall_clock_does_not_authorize`; rest R-47 |
| The device key signed two formats, partly without domain separation | S-16 FI-03 | fixed: purposes and a separate WR key; `signatures_are_bound_to_purpose_key_and_suite` |
| Two processes could create two identities; opening created one | IDS-01 | fixed: `concurrent_creation_has_one_winner`, `opening_never_creates_a_device` |
| Sealed secrets were not bound to their place; a missing key file was replaced; writes were not durable; modes too open; old ciphertext stayed | IDS-06 IDS-07 IDS-08 IDS-09 IDS-17 IDS-19 IDS-21 | fixed: `crates/kw-storage/tests/keystore.rs`, `crates/kw-storage/tests/lifecycle.rs`. Power loss was not tested, R-48 |
| Key files had several loaders with different checks; one checked and read in two steps | IDS-18 M-09 | fixed: `crates/kw-storage/src/files.rs`; for `owner.key` only at the end of 0.2, `an_owner_key_that_is_not_private_is_not_used` |
| Events were deduplicated by second and content | IDS-10 | fixed: `every_append_is_an_event_and_the_chain_verifies` |
| A consistent rollback is invisible | IDS-14 | fixed in part: checkpoints, `a_rewritten_ledger_is_found`. Accepted: R-40, R-41 |
| A failing random source caused a panic | IDS-16 | fixed: `random_failure_is_an_error`; rest R-06 |
| Proposals crossed a key change; the time in a receipt was that of the preparation | M-07 M-08 | fixed: `a_rotation_replaces_the_key_and_destroys_the_old_one`, `preparation_and_commit_times_are_separate` |
| Rejected input went into the log without limits | M-10 | fixed: `rejection_events_are_bounded`; number of events: ruling R4 below |
| Duplicate JSON members accepted; the two validators differed on small-order keys; unusable keys accepted; wrong error code first | S-11 S-12 S-19 FI-11 | fixed: `crates/kw-contract/tests/contract/pipeline.rs`, `every_rejected_ed25519_encoding_is_refused` |
| Algorithm names ignored or overwritten | S-13 S-18 FI-12 | fixed: `a_signature_must_name_its_algorithm` |
| A grant with more than one signature is refused | FI-14 | accepted: it is refused, not misread |
| `weave-record/1` accepts Ed25519 only, ignores larger values, and has short key ids | S-14 S-20 FI-01 FI-02 SC-01 SC-02 | external: R-10, R-12; marked `CLASSICAL_ONLY` |
| Exports could exceed limits of the receiver; an audit export was called minimal and was not | FI-09 FI-10 IDS-23 | fixed: `long_chains_are_exported_in_files_of_their_own`, `containers_are_split_by_size_too`, `kw-traceweave-export/2`; the help no longer calls it minimal |
| Frozen fixtures could be regenerated by accident; some samples cannot be made again | FI-06 SC-03 SC-12 | fixed: gate `frozen-corpora`. The old samples stay as history |
| Checks: old Python library, skipped feature tests, lenient licence rule, unhashed packages, sources that only warn, a wrong licence comment | FI-07 SC-04 SC-05 SC-06 SC-08 SC-10 SC-14 | fixed: `scripts/run_checks.sh`, `deny.toml` |
| Targets were not built | SC-11 | fixed in part: jobs exist for macOS, Android and the oldest Rust; what was run is in [`VERIFICATION-REPORT.md`](VERIFICATION-REPORT.md). Rest R-63 |
| Choice of the ML-DSA library; duplicate packages | SC-07 SC-09 | SC-07 decided in `DESIGN.md` D4, rest R-07. SC-09 accepted: `deny.toml` warns about duplicates |
| No action needed: scope statement, symmetric primitives, old evidence, bridges without signatures, no secrets found, duplicates among the labels | S-23 IDS-24 FI-15 FI-16 SC-13 M-11 | - |

Not covered: side channels, power loss, memory after a crash, Android, the source of the ML-DSA libraries, and whether new attacks on ML-DSA have been published. The search for the last was incomplete, so nothing is claimed about it.

# Part 2: generation 0.2

Reviews by a second pass of the producers' tools, each trying to refute the code before it. `major` and `minor` are the reviewers' words.

Three earlier rounds have no list here: the four-part design review that led to revision 2 of `DESIGN.md`, 16 findings on `kw-crypto`, `kw-contract` and the Python validator, closed in commit `6ae15ee`, and 17 on storage and kernel, closed before commit `3375bbc`. Only their number and that all were confirmed and fixed is recorded, in
`security/PROGRESS.md`. This is a gap in the record.

## Weave boundary (W5)

| Label | Severity | Finding | State and where |
|---|---|---|---|
| W5-01 | major | A copied sidecar made a foreign container look bound to a pinned identity | fixed: `the_binding_of_a_container_is_the_one_of_its_signer`, `a_copied_sidecar_does_not_establish_a_foreign_origin` |
| W5-02 | minor | A long issuer history no longer fitted one file and stopped rotation and recovery | fixed: `a_long_history_does_not_stop_the_issuer` |
| W5-03 | minor | Recovery of an issuer always failed with the default file names | fixed: `the_default_declaration_never_meets_an_older_one` |
| W5-04 | minor | Repeated elements in a sidecar cost much time | fixed: `a_sidecar_with_repeated_or_unsorted_elements_establishes_nothing` |
| W5-05 | minor | A zip was read again for each revocation in it | fixed here: `many_key_revocations_do_not_cost_more_reads`. External: the pinned verifier itself still grows with the square of their number, and `kw weave grants` still runs it once for each grant, a number chosen by the sender: R-13 |
| W5-06 | minor | A repeated derivation reported success for a revoked capability | fixed: `a_repetition_does_not_finish_with_a_revoked_capability` |

## Command line, daemon and FFI (C)

| Label | Severity | Finding | State and where |
|---|---|---|---|
| C-01 | major | An output file could replace a recovery file or the database | fixed: `no_output_replaces_a_key_or_another_file_of_the_command` |
| C-02 | major | Text from a bundle could control the terminal | fixed: `an_error_message_cannot_control_the_terminal` |
| C-03 | major | Forbidding the recovery suite ended recovery without a warning | fixed: `the_policy_is_not_tightened_beyond_recovery_by_accident` |
| C-04 | major | The walkthrough in the README used commands of 0.1 | fixed: `the_walkthrough_runs_as_printed` |
| C-05 | minor | An import that refused everything ended with success | fixed: `a_bundle_is_reported_honestly` |
| C-06 | minor | An interrupted passphrase prompt left the terminal without echo | fixed: `an_interrupted_prompt_restores_the_terminal`. Accepted: not for a termination signal from outside, R-49 |
| C-07 | minor | A failed output hid that the state had changed | fixed: `a_delivery_with_a_bad_output_changes_nothing_and_can_be_cancelled_by_id` |
| C-08 | minor | One bad line ended the daemon; lines had no limit | fixed: `a_bad_line_does_not_end_the_daemon` |
| C-09 | minor | The FFI text described the audit output wrongly | fixed: gate `ffi-equivalence` |
| C-10 | minor | Default file name as in W5-03; missing hints after changing issuer keys | fixed: as W5-03. No test for the hints is recorded |
| C-11 | minor | `status` did not show that the policy stops the device's key | fixed: field `signing_purposes` and a warning, `apps/kw-cli/src/identity.rs` |
| C-12 | minor | `reassemble` refused frames that `frames` had made | fixed: `the_largest_message_survives_every_frame_size` |
| C-13 | minor | A closed output pipe caused a panic | fixed: `a_reader_that_goes_away_is_no_failure` |

## Missing tests, found by removing checks (MUT)

The code was right; nothing would have noticed if it changed. After the fix 114 such changes were tried and 113 were found by a test. The one left is a second check of a state that an earlier check already excludes
(number of uses, `crates/kw-kernel/src/replay.rs`).

| Label | Severity | What had no test | Fixed by |
|---|---|---|---|
| MUT-01 | major | witness signatures in reconciliation | `a_witness_value_for_another_draft_never_counts` |
| MUT-02 | major | which records may vouch for ancestors | `a_rotation_does_not_vouch_for_a_forbidden_suite`, `an_invalid_or_forbidden_recover_vouches_for_nothing` |
| MUT-03 | major | conditions for co-signing and accepting an issuer declaration | `only_a_self_signed_program_declaration_of_this_owner_is_cosigned`, `only_the_cosigned_declaration_of_the_registered_key_is_ingested` |
| MUT-04 | major | comparison of rows with the ledger in several operations | `every_operation_compares_its_rows_with_the_ledger` |
| MUT-05 | major | added rows; checkpoint and binding signatures in replay | `replay_reports_an_added_row_in_every_table`, `replay_verifies_checkpoints_and_bindings` |
| MUT-06 | minor | events that contradict themselves | `replay_reports_every_event_that_contradicts_itself` |
| MUT-07 | major | class and unit of reserved stock | `stock_of_another_class_or_unit_is_not_reserved` |
| MUT-08 | major | state and policy when a sidecar is judged | `an_ended_identity_or_a_retired_suite_establishes_nothing` |
| MUT-09 | major | parts of C-01, C-02, C-05, C-07, C-13 | `apps/kw-cli/tests/hostile.rs` |
| MUT-10 | minor | choice of the parent of a recovery | `a_recovery_follows_one_that_was_made_elsewhere`, `a_stopped_identity_is_recovered_into_a_new_directory` |
| MUT-11 | minor | chain check of a read-only device | `a_changed_ledger_is_not_opened` |
| MUT-12 | minor | adding a changed or revoked peer | `a_peer_is_written_once` |
| MUT-13 | minor | side conditions of prepare and commit | `a_witness_the_draft_does_not_name_is_refused`, `a_witness_that_cannot_sign_is_refused_at_prepare`, `a_changed_proposal_row_is_not_committed` |
| MUT-14 | minor | second check of stored weave originals | `a_stored_original_is_not_exchanged_for_another_valid_container`, `derive_needs_a_container_that_is_valid_now` |
| MUT-15 | minor | binding role, keys in use, place of the recovery file for issuers | `crates/kw-weave-intake/tests/issuer.rs` |
| MUT-16 | minor | checks before the old KEK is deleted | `a_rotation_ends_only_after_the_new_file_opened_every_secret`, `a_rotation_that_was_not_stored_deletes_no_kek` |
| MUT-17 | minor | local faults taken for refusals; two bounds | `a_storage_failure_is_not_recorded_as_a_refusal`, `compromised_epochs_are_bounded_and_ascending`, `a_changed_row_does_not_revoke_its_capability` |

## Gates that could be passed by mistake (GC)

All fixed. Each rule has a control that plants a violation, in `scripts/test_gates.py` or `scripts/test_crypto_inventory.py`.

| Label | Severity | Gap |
|---|---|---|
| GC-01 | major | a cryptographic package added by path was invisible |
| GC-02 | major | an unlisted algorithm inside `kw-crypto` was not noticed |
| GC-03 | major | removed or ignored tests stayed green |
| GC-04 | major | test hooks could reach a production build unseen |
| GC-05 | major | three ways to hide a committed secret from the scan |
| GC-06 | minor | frozen files were not anchored and only partly covered |
| GC-07 | minor | source rule avoided by ordinary Rust syntax |
| GC-08 | minor | statements in the inventory that contradict the policy |
| GC-09 | minor | two incomplete inventory entries |
| GC-10 | minor | library gates could examine old files |
| GC-11 | minor | an empty gate name ran nothing and succeeded |
| GC-12 | minor | no check of licence headers inside a crate |

Rest: R-60 to R-64.

## Claims and rules (CL)

| Label | Severity | Finding | State and where |
|---|---|---|---|
| CL-01 | major | A receipt with an id already used was refused without a trace; another executor could block an id | fixed: rulings R1 and R2 below; rest R-30 |
| CL-02 | major | Receipts of a key that was recovered later vanished from the report | warnings in `recover` and `receipt export`: `receipts_of_a_compromised_key_are_named`; the report lists them: ruling R3 below; rest R-24 |
| CL-03 | major | A build that retires a suite could not replay old ledgers | fixed: `a_ledger_replays_after_its_suite_was_retired`. Shown in a test, not repeated with two real builds |
| CL-04 | major | No device can sign as a witness | accepted: R-34 |
| CL-05 | major | The README showed the gate status of 0.1 as if it were that of 0.2 | fixed: `README.md` |
| CL-06 | major | Two suites were called a full alternative although both contain ML-DSA | fixed in the text (ADR 0012); accepted: R-01 |
| CL-07 | minor | Too much was promised for a break of lattices and curves together | fixed in the text (ADR 0009); R-03 |
| CL-08 | minor | Advice of BSI and NSA was overstated | fixed in the text (ADR 0009) |
| CL-09 | minor | One issuer could block a capability id of another | fixed: ruling R5 below; rest R-31 |
| CL-10 | minor | A replaced recovery key keeps power | accepted: R-21; the help says so |
| CL-11 | minor | A new device loses local restrictions | accepted: R-25; warning and help |
| CL-12 | minor | Documents that others refer to did not exist | fixed: gate `links` |
| CL-13 | minor | "Only `kw-crypto` uses primitives" ignored the weave verifier | fixed in the text; R-11 |
| CL-14 | minor | A checkpoint of a forbidden suite looked like a rolled-back ledger | fixed: ruling R6 below; rest R-42 |
| CL-15 | minor | Outdated facts in the README | fixed: `README.md` |
| CL-16 | minor | Incomplete commands for retiring a suite | fixed: `crates/kw-crypto/README.md` |

## Found by hostile input and by building (no label or severity recorded)

| Finding | State and where |
|---|---|
| Reassembly of frames had no limit for the buffered bytes | fixed: `a_message_cannot_announce_less_than_it_sends` |
| The FFI accepted a repeated `cmd` member and used the last | fixed: strict JSON; `malformed_and_oversized_requests_are_rejected_without_touching_state` |
| Each operation read the ledger several times | fixed: `the_ledger_of_a_transaction_is_current_and_verified`; rest R-46 |
| A bundle of junk made one event for each item | fixed: ruling R4 below; rest R-45 |
| Replay accepted a stored checkpoint of any known identity | fixed: ruling R7 below |
| `kw-weave-intake` did not build for Android | fixed: gate `android` |

## Rulings

Decided by the lead for generation 0.2, which is unreleased.

Signed bytes, content digests and artifact versions did not change. The local tables and the digests of conflicts and reports did. All seven are in the code; the tests are in `crates/kw-kernel/tests` unless another place is named.

| Ruling | Rule | Tests |
|---|---|---|
| R1 | A receipt is identified by its digest, and by executor identity with `receipt_id`; two executors may use one id. Conflicts, conflict ids and reports go by digest (`kw-conflict-v2`, `kw-reconciliation-capability-v2`, `kw-reconciliation-report-v2`) | `two_executors_may_use_one_receipt_id`; `receipts_of_two_executors_with_one_id_are_two_receipts` in `crates/kw-settlement`; `artifacts_with_a_used_id_get_a_record_id_of_their_own` in `crates/kw-bridge-weave` |
| R2 | A second receipt of one executor with a used id stays refused (KW-3013), but is kept in full as evidence, once, and becomes the critical conflict `RECEIPT_ID_REUSE`. The executor is authorized first | `a_reused_receipt_id_becomes_a_conflict`, `only_an_accepted_executor_can_reuse_a_receipt_id`, `same_receipt_id_with_different_content_is_rejected_atomically` |
| R3 | A receipt that a pinned identity signed and that is not accepted is kept in the same way, once for each digest and code, and listed as unaccepted: not counted, no conflict, no change of status. It leaves the list if it is accepted later. The report in the ledger has number and digest of the list. Exception: a receipt by the device's own identity stops further deliveries under its capability on that device, R-27 | `an_unaccepted_receipt_is_listed_and_blocks_nothing`, `a_receipt_that_is_accepted_later_leaves_the_list`, `a_recovered_identity_does_not_deliver_twice`; `two_devices_deliver_through_a_rotation_and_a_recovery` in `apps/kw-cli` |
| R4 | Everything in one import without a signature verified for a pinned identity is one event; the report still names each item | `junk_in_a_bundle_is_one_event`; times in R-45 |
| R5 | An `envelope_id` is unique for its issuer only | `two_issuers_may_use_one_envelope_id` |
| R6 | A checkpoint whose signature cannot be judged here is `NOT_VERIFIABLE` with the code of the reason, never KW-4006, and never success | `a_checkpoint_that_cannot_be_judged_is_no_mismatch` |
| R7 | Replay accepts a stored checkpoint only if the device's own key in force at that event signed it | `replay_reports_a_checkpoint_of_another_identity`, `replay_reports_a_checkpoint_by_a_replaced_key_of_the_device` |

R2 replaced one assertion in `receipt_id_collision.rs`: it had pinned that the refusal leaves no event. What the rulings leave open is in R-24, R-27, R-30, R-31, R-32, R-41, R-42 and R-45.

## Review of the rulings (ADV)

| Label | Severity | Finding | State and where |
|---|---|---|---|
| ADV-1 | major | The list of unaccepted receipts went into each reconciliation event. A holder of a stolen or revoked key could make the event larger than a weave record may be, which ended the export of the ledger for good | fixed: the report has number and digest; `a_reconciliation_event_does_not_grow_with_the_unaccepted_receipts`, `a_ledger_with_many_refused_receipts_is_still_exported`. Accepted for conflicts of an accepted executor: R-45 |
| ADV-2 | minor | No test noticed if replay accepted a checkpoint by a replaced own key, or a report that hides an unaccepted receipt | fixed: `replay_reports_a_checkpoint_by_a_replaced_key_of_the_device`, `replay_reports_a_reconciliation_that_hides_an_unaccepted_receipt` |
| ADV-3 | minor | Three rules of the split between verified and unverified refusals had no test | fixed: `a_storage_failure_is_not_recorded_as_a_refusal`, `a_storage_failure_is_not_recorded_as_a_bad_capability`, `two_issuers_may_use_one_envelope_id`, `a_single_capability_that_does_not_verify_is_recorded` |

## Follow-up on the external verifier

An AI review of the embedded verifier 1.0.2 reported S-01, S-19 and S-20 (its own labels, not those above) and tested them against the path from grant to capability. It is not an independent audit.

| Label | Finding | State and where |
|---|---|---|
| S-20 | A key known only from a rotation signs `valid` records. No capability can be gained (KWW-3003), but such a sender could stop grants of others for good, in five ways | fixed at import: ADR 0013, `crates/kw-weave-intake/tests/rooted.rs`. Open for declared senders: R-14 |
| S-19 | A key revocation can be disabled inside one container | repeated here for both ways of the attack, `crates/kw-weave-intake/tests/revocation.rs`. It works against the verifier if its keyset has the revocation; the keyset commands take declarations only (KWW-2008). In one container the whole is refused (KWW-2001). From another container it undoes neither a key revocation (check 14, KWW-3019) nor a grant revocation (check 4, KWW-3005). A revocation file put into the keyset directory by hand is not covered |
| S-01 | A timestamp receipt rescues a revoked key | not reachable by reading: every call has an empty `tsa_trust`. Not tested with a real receipt |

## Claims

A review of the claims in these documents, at the time of the rulings, gave 19 findings, 4 of them major: too much was claimed for G0, G6, the tests behind `DESIGN.md` and the effect of a refused receipt. All were corrected in the texts, except that `owner.key` was corrected in the code.
