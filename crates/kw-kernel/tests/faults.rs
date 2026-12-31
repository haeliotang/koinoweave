// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gate G1 fault-injection evidence.
//!
//! These tests exercise the failure boundaries called out in the G0/G1 evidence
//! closure instruction:
//!
//! - crash before delivery commit (reservation durable, no receipt)
//! - crash after commit (receipt + outbox durable in the same transaction)
//! - idempotent re-commit and duplicate bundle import
//! - cross-node conflict preservation and import-order invariance
//! - replay detection of a corrupted projection snapshot
//!
//! No network and no hardware are involved. A "crash" is simulated by dropping
//! the `Device` (all SQLite writes are already committed transactionally) and
//! reopening the same data directory.

mod common;

use common::*;
use kw_contract::CapabilityEnvelope;
use kw_kernel::{Device, FixedClock};
use std::collections::BTreeSet;
use tempfile::TempDir;

fn limited(max_quantity: u64, max_uses: u32) -> CapabilityEnvelope {
    capability(|envelope| {
        envelope.capability.maximum_quantity = max_quantity;
        envelope.constraints.maximum_offline_uses = max_uses;
    })
}

fn request(capability_digest: &str, item_id: &str, quantity: u64) -> kw_kernel::DeliveryRequest {
    kw_kernel::DeliveryRequest {
        item_id: item_id.to_owned(),
        ..common::request(capability_digest, quantity, &[])
    }
}

#[test]
fn crash_before_commit_keeps_reservation_and_cancel_recovers_stock() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = ready_device(0, &clock);
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = limited(10, 1);
    let admitted = device.import_capability(&json(&envelope)).unwrap();
    let proposal = device
        .prepare_delivery(request(&admitted.capability.content_digest, "food-1", 2))
        .unwrap();
    assert_eq!(device.list_stock().unwrap()[0].reserved, 2);
    // Simulated crash before commit: drop in-memory state, reopen the directory.
    drop(device);
    let mut device = open(&dir, &clock);
    let stock = device.list_stock().unwrap();
    assert_eq!(
        stock[0].reserved, 2,
        "reservation must be durable across a crash"
    );
    assert!(device.list_receipts().unwrap().is_empty());
    assert_eq!(device.list_proposals().unwrap()[0].status, "PREPARED");
    assert_replays(&device);

    device.cancel_delivery(&proposal.proposal_id).unwrap();
    let stock = device.list_stock().unwrap();
    assert_eq!(stock[0].reserved, 0);
    assert_eq!(
        stock[0].available, 10,
        "cancelled reservation returns stock"
    );
    assert_replays(&device);
}

#[test]
fn crash_after_commit_keeps_receipt_and_outbox_and_recommit_is_idempotent() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = ready_device(0, &clock);
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = limited(10, 2);
    let admitted = device.import_capability(&json(&envelope)).unwrap();
    let proposal = device
        .prepare_delivery(request(&admitted.capability.content_digest, "food-1", 2))
        .unwrap();
    let receipt = device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    let receipt_digest = receipt.receipt_digest.clone();
    assert_eq!(device.pending_outbox().unwrap().len(), 1);
    drop(device);
    let mut device = open(&dir, &clock);
    assert_eq!(device.list_receipts().unwrap().len(), 1);
    assert_eq!(
        device.list_receipts().unwrap()[0].receipt_digest,
        receipt_digest
    );
    let outbox = device.pending_outbox().unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].kind, "receipt_sync");
    assert!(outbox[0].delivered_at_unix.is_none());
    assert_replays(&device);

    // Repeating commit after restart returns the stored receipt, not a second
    // delivery and not a second outbox entry.
    let again = device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    assert_eq!(again.receipt_digest, receipt_digest);
    assert_eq!(device.list_receipts().unwrap().len(), 1);
    assert_eq!(device.pending_outbox().unwrap().len(), 1);
    let stock = device.list_stock().unwrap();
    assert_eq!(stock[0].delivered, 2);
    assert_eq!(stock[0].available, 8);
    assert_replays(&device);
}

fn conflict_coordinator(clock: &FixedClock, stations: &[&Device]) -> (TempDir, Device) {
    let (dir, mut coordinator) = ready_device(2, clock);
    for station in stations {
        add_station(&mut coordinator, station);
    }
    (dir, coordinator)
}

fn conflict_ids(device: &mut Device) -> BTreeSet<String> {
    let summary = device.reconcile().unwrap();
    assert_eq!(
        summary.report.conflicts_total, 2,
        "expected over-quantity and over-use"
    );
    summary
        .report
        .capabilities
        .iter()
        .flat_map(|capability| capability.conflicts.iter())
        .map(|conflict| conflict.conflict_id.clone())
        .collect()
}

#[test]
fn duplicate_import_and_import_order_do_not_change_preserved_conflicts() {
    let clock = FixedClock::new(NOW);
    let envelope = limited(4, 1);
    let capability_json = json(&envelope);

    let mut stations = Vec::new();
    for index in 0..2 {
        let (dir, mut station) = ready_device(index, &clock);
        station
            .register_stock(&format!("food-{index}"), "FOOD", "RATION", 10)
            .unwrap();
        let admitted = station.import_capability(&capability_json).unwrap();
        let proposal = station
            .prepare_delivery(request(
                &admitted.capability.content_digest,
                &format!("food-{index}"),
                3,
            ))
            .unwrap();
        station
            .commit_delivery(&proposal.proposal_id, vec![])
            .unwrap();
        let bundle = exported(&station);
        stations.push((dir, station, bundle));
    }

    // Coordinator one imports A then B, then re-imports both (idempotency).
    let (_dir, mut coordinator_one) =
        conflict_coordinator(&clock, &[&stations[0].1, &stations[1].1]);
    coordinator_one
        .import_receipt_bundle(stations[0].2.as_bytes())
        .unwrap();
    let second = coordinator_one
        .import_receipt_bundle(stations[1].2.as_bytes())
        .unwrap();
    assert_eq!(second.receipts_imported, 1);
    let first_ids = conflict_ids(&mut coordinator_one);

    let duplicates = coordinator_one
        .import_receipt_bundle(stations[0].2.as_bytes())
        .unwrap();
    assert_eq!(duplicates.receipts_imported, 0);
    assert_eq!(duplicates.receipts_duplicate, 1);
    let second_run = coordinator_one.reconcile().unwrap();
    let second_ids: BTreeSet<String> = second_run
        .report
        .capabilities
        .iter()
        .flat_map(|capability| capability.conflicts.iter())
        .map(|conflict| conflict.conflict_id.clone())
        .collect();
    assert_eq!(first_ids, second_ids);
    assert!(second_run.new_conflict_ids.is_empty());
    assert_replays(&coordinator_one);

    // Coordinator two receives the same bundles in the opposite order.
    let (_dir, mut coordinator_two) =
        conflict_coordinator(&clock, &[&stations[0].1, &stations[1].1]);
    coordinator_two
        .import_receipt_bundle(stations[1].2.as_bytes())
        .unwrap();
    coordinator_two
        .import_receipt_bundle(stations[0].2.as_bytes())
        .unwrap();
    let reversed_ids = conflict_ids(&mut coordinator_two);
    assert_eq!(
        first_ids, reversed_ids,
        "conflict ids must not depend on bundle arrival order"
    );
    assert_replays(&coordinator_two);
}

#[test]
fn replay_detects_corrupted_projection_and_refuses_to_claim_consistency() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = limited(10, 1);
    let admitted = device.import_capability(&json(&envelope)).unwrap();
    let proposal = device
        .prepare_delivery(request(&admitted.capability.content_digest, "food-1", 1))
        .unwrap();
    device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    assert_replays(&device);

    // Corrupt the inventory projection, simulating a damaged snapshot. Replay
    // must identify the divergence and must NOT silently repair or bless it.
    device
        .storage()
        .connection()
        .execute("UPDATE stock SET total = total + 5", [])
        .unwrap();
    let report = device.verify_replay().unwrap();
    assert!(!report.projections_match);
    assert!(report.chain_ok, "the event log itself is still intact");
    assert!(
        report
            .mismatches
            .iter()
            .any(|mismatch| mismatch.contains("stock")),
        "replay must report the stock projection divergence: {:?}",
        report.mismatches
    );
    // The corrupted projection is still present: replay reports, it does not
    // rewrite data behind the operator's back.
    let stock = device.list_stock().unwrap();
    assert_eq!(stock[0].total, 15);
}
