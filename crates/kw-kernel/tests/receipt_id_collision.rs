// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regression for the confirmed A1 defect: an imported receipt must not reuse an
//! existing `receipt_id` of the same executor with different canonical content. Identity is the
//! canonical receipt content; a collision is rejected atomically, leaving no receipt row and the
//! first receipt unchanged. The refusal itself is recorded once.

mod common;

use common::*;
use kw_kernel::{FixedClock, PeerRole};

const RECEIPT_ID: &str = "11111111-1111-4111-8111-111111111111";

#[test]
fn same_receipt_id_with_different_content_is_rejected_atomically() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    device
        .add_peer(peer().id(), &peer().file(), "peer", &[PeerRole::Executor])
        .unwrap();
    let capability = capability(|_| {});
    admit(&mut device, &capability);
    let capability_digest = capability.content_digest().unwrap();

    let make_receipt = |operation: &str, quantity: u64| {
        foreign_receipt(
            &peer().signer(),
            &peer().key,
            &capability_digest,
            &[],
            NOW,
            |draft| {
                draft.receipt_id = RECEIPT_ID.into();
                draft.operation_id = operation.into();
                draft.resource.quantity = quantity;
            },
        )
    };
    let first = make_receipt("22222222-2222-4222-8222-222222222222", 1);
    let collision = make_receipt("33333333-3333-4333-8333-333333333333", 2);
    let first_bundle = bundle(&[], &[&capability], &[&first]);
    let collision_bundle = bundle(&[], &[&capability], &[&collision]);

    // Baseline state after admitting the capability.
    let baseline_replay = device.verify_replay().unwrap();
    let baseline_events = baseline_replay.events;
    let baseline_digest = baseline_replay.digest_live.clone();
    let baseline_outbox = device.pending_outbox().unwrap().len();

    let first_report = device.import_receipt_bundle(&first_bundle).unwrap();
    assert_eq!(first_report.receipts_imported, 1);
    assert_eq!(device.list_receipts().unwrap().len(), 1);
    let after_first_events = device.verify_replay().unwrap().events;
    assert_eq!(after_first_events, baseline_events + 1);

    // Same receipt_id, different canonical content: rejected atomically.
    let collision_report = device.import_receipt_bundle(&collision_bundle).unwrap();
    assert_eq!(collision_report.receipts_imported, 0);
    assert_eq!(collision_report.receipts_duplicate, 0);
    assert_eq!(collision_report.receipts_rejected, 1);
    assert_eq!(
        collision_report.issues[0].code, "KW-3013",
        "collision must use the dedicated error code: {:?}",
        collision_report.issues
    );
    // No row was overwritten, added, or left half-written.
    let receipts = device.list_receipts().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].quantity, 1);
    assert_eq!(receipts[0].execution_status, "LOCALLY_COMPLETED");
    // Ruling R2 for generation 0.2: the refusal leaves one event as evidence. Until then this
    // test pinned that there is none.
    let after_collision_replay = device.verify_replay().unwrap();
    assert_eq!(after_collision_replay.events, after_first_events + 1);
    assert!(after_collision_replay.projections_match);
    assert!(after_collision_replay.chain_ok);
    // Rejected collision did not disturb outbox or later state.
    assert_eq!(device.pending_outbox().unwrap().len(), baseline_outbox);

    // Re-importing the original bundle is an idempotent duplicate, not a
    // collision and not a new event.
    let duplicate_report = device.import_receipt_bundle(&first_bundle).unwrap();
    assert_eq!(duplicate_report.receipts_imported, 0);
    assert_eq!(duplicate_report.receipts_duplicate, 1);
    assert_eq!(duplicate_report.receipts_rejected, 0);
    let final_replay = device.verify_replay().unwrap();
    assert_eq!(final_replay.events, after_collision_replay.events);
    assert!(final_replay.projections_match);
    // Event log and projection equality is the invariant this regression pins.
    assert_ne!(final_replay.digest_live, baseline_digest);
    assert_eq!(final_replay.digest_live, final_replay.digest_replayed);
}
