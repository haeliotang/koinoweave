#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that a green test run ran the tests: `cargo test` also ends with 0 if they were removed,
compiled out or ignored.

LOG is the output of `cargo test`, IGNORED that of `cargo test -- --ignored --list`. At least the
minimum number of tests must have passed, every test in REQUIRED among them, and exactly the tests
in IGNORED_TESTS may be ignored. Lowering a minimum or removing a name needs a reason in the commit.

Usage: python3 scripts/check_test_run.py workspace|test-hooks|weave-vectors LOG [IGNORED]
Exit 0 complete, 1 not. Controls: scripts/test_gates.py.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# 2027-01-02: 796 and 272 tests passed.
MINIMUM = {"workspace": 790, "test-hooks": 269, "weave-vectors": 2}
# Runs in the gate weave-vectors, because it needs the vectors of another repository.
IGNORED_TESTS = {"g5a_import_decision_on_the_container_vectors", "reports_and_imports_of_the_public_vectors"}
REQUIRED = {
    "workspace": {
        # Signatures, policy and identity.
        "acvp_ml_dsa_sigver", "wycheproof_ml_dsa", "wycheproof_ecdsa_p384", "rfc9106_argon2id",
        "committed_policy_file_is_current", "a_rotation_does_not_vouch_for_a_forbidden_suite",
        "recorded_records_of_a_retired_suite_are_history", "a_ledger_replays_after_its_suite_was_retired",
        # Ledger, authorization and recovery.
        "a_changed_ledger_is_not_opened", "every_operation_compares_its_rows_with_the_ledger",
        "replay_reports_every_event_that_contradicts_itself", "a_changed_row_does_not_revoke_its_capability",
        "a_recovered_identity_does_not_deliver_twice", "receipts_of_a_compromised_key_are_named",
        # Refused receipts and ids that are used twice.
        "two_executors_may_use_one_receipt_id", "two_issuers_may_use_one_envelope_id",
        "a_reused_receipt_id_becomes_a_conflict", "only_an_accepted_executor_can_reuse_a_receipt_id",
        "an_unaccepted_receipt_is_listed_and_blocks_nothing", "junk_in_a_bundle_is_one_event",
        "a_checkpoint_that_cannot_be_judged_is_no_mismatch", "replay_reports_a_checkpoint_of_another_identity",
        "replay_reports_a_checkpoint_by_a_replaced_key_of_the_device",
        "replay_reports_a_reconciliation_that_hides_an_unaccepted_receipt",
        "a_reconciliation_event_does_not_grow_with_the_unaccepted_receipts",
        "a_ledger_with_many_refused_receipts_is_still_exported",
        # Secrets on disk.
        "a_changed_row_does_not_open", "a_crash_at_any_step_of_a_rotation_loses_nothing",
        "a_rotation_ends_only_after_the_new_file_opened_every_secret",
        # The boundary to weave-record and the program.
        "only_the_cosigned_declaration_of_the_registered_key_is_ingested",
        "only_a_self_signed_program_declaration_of_this_owner_is_cosigned",
        "a_stored_original_is_not_exchanged_for_another_valid_container",
        "no_output_replaces_a_key_or_another_file_of_the_command", "an_error_message_cannot_control_the_terminal",
        "the_retired_weave_format_is_off_by_default", "the_retired_version_is_not_written",
        "a_revoked_grant_is_refused", "a_recovery_received_elsewhere_ends_the_old_key",
        "a_lost_original_stops_every_decision", "a_rotation_replaces_both_keys", "the_samples_are_accepted",
        "a_refused_container_still_takes_away", "a_recovery_beside_the_old_grant_ends_it",
        "a_refused_container_gives_nothing", "an_interrupted_derivation_uses_up_the_grant_for_every_issuer",
        "a_revocation_that_counts_only_for_a_while_is_enough",
        "a_compromise_cuts_off_every_key_that_was_here_since",
        "the_keyset_takes_no_revocation_that_a_thief_could_undo",
        "a_revocation_undone_in_its_own_container_is_refused_with_it",
        "a_key_revocation_is_not_undone_from_another_container",
        "a_grant_revocation_is_not_undone_by_an_end_of_the_granter_key",
    },
    "test-hooks": {
        "a_crash_leaves_no_container_without_its_sidecar", "a_repetition_never_signs_twice",
        "adopt_finishes_an_interrupted_rotation", "an_interrupted_recovery_is_finished_and_not_repeated",
        "an_interrupted_rotation_is_finished_and_not_repeated", "derive_fault_points_then_rerun",
        "a_rotation_is_finished_or_made_once", "a_recovery_is_finished_or_made_once",
        "an_interrupted_import_is_repeated",
        "import_killed_at_random_points_then_rerun", "promote_fault_then_rerun",
    },
    "weave-vectors": IGNORED_TESTS,
}


def problems(run: str, log: str, ignored: str | None) -> list[str]:
    found = []
    passed = sum(int(count) for count in re.findall(r"^test result: ok\. (\d+) passed", log, re.M))
    if passed < MINIMUM[run]:
        found.append(f"{passed} tests passed, at least {MINIMUM[run]} are expected")
    names = {name.split("::")[-1] for name in re.findall(r"^test (\S+) \.\.\. ok$", log, re.M)}
    found += [f"{name} did not run and pass" for name in sorted(REQUIRED[run] - names)]
    if ignored is not None:
        listed = {name.split("::")[-1] for name in re.findall(r"^(\S.*): test$", ignored, re.M)}
        found += [f"{name} is ignored" for name in sorted(listed - IGNORED_TESTS)]
        found += [f"{name} is not ignored any more: update this script" for name in sorted(IGNORED_TESTS - listed)]
    return found


def main(arguments: list[str]) -> int:
    if len(arguments) not in (2, 3) or arguments[0] not in MINIMUM:
        print(__doc__, file=sys.stderr)
        return 2
    texts = [Path(name).read_text("utf-8", "replace") for name in arguments[1:]]
    found = problems(arguments[0], texts[0], texts[1] if len(texts) > 1 else None)
    print("\n".join(found) or "every expected test ran")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
