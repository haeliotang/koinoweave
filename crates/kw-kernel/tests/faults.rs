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

use ed25519_dalek::SigningKey;
use kw_contract::{
    Action, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope, CapabilityGrant,
    CapabilitySignature, CapabilitySource, Digest, EvidenceKind, ResourceClass, SourceSystem,
    TimePolicy, Timestamp, Unit, public_key_hex, sign_capability,
};
use kw_kernel::{DeliveryRequest, Device, FixedClock};
use std::collections::BTreeSet;
use std::sync::Arc;
use tempfile::TempDir;
use time::OffsetDateTime;
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[31u8; 32])
}

fn policy() -> Digest {
    Digest::of_bytes(b"fault-test-policy")
}

fn capability(max_quantity: u64, max_uses: u32) -> CapabilityEnvelope {
    let mut envelope = CapabilityEnvelope {
        protocol: "kw-capability".to_owned(),
        version: "0.1.0".to_owned(),
        envelope_id: Uuid::new_v4().to_string(),
        source: CapabilitySource {
            system: SourceSystem::Test,
            contract_version: "aw001-test".to_owned(),
            record_digest: Digest::of_bytes(b"fault-upstream"),
        },
        authority: CapabilityAuthority {
            issuer_id: "fault-issuer".to_owned(),
            key_id: "fault-issuer-key".to_owned(),
            policy_digest: policy(),
            authorization_digest: Digest::of_bytes(b"fault-auth"),
        },
        capability: CapabilityGrant {
            ticket_ref: "AW/TEST/fault-ticket".to_owned(),
            action: Action::ReleaseResource,
            resource_class: ResourceClass::Food,
            unit: Unit::Ration,
            maximum_quantity: max_quantity,
        },
        constraints: CapabilityConstraints {
            not_before: ts(NOW - 3600),
            expires_at: ts(NOW + 604_800),
            maximum_offline_uses: max_uses,
            minimum_witnesses: None,
            allow_pending_review: Some(true),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: CapabilitySignature {
            algorithm: String::new(),
            value: String::new(),
        },
    };
    sign_capability(&mut envelope, &issuer()).unwrap();
    envelope
}

fn configure(device: &mut Device) {
    device
        .add_trusted_issuer(
            "fault-issuer",
            "fault-issuer-key",
            &public_key_hex(&issuer()),
            vec![policy().to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    device.record_time_anchor("fault-test", NOW, 0).unwrap();
}

fn new_device(clock: &FixedClock) -> (TempDir, Device) {
    let dir = tempfile::tempdir().unwrap();
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
    configure(&mut device);
    (dir, device)
}

fn request(capability_digest: &str, item_id: &str, quantity: u64) -> DeliveryRequest {
    DeliveryRequest {
        capability_digest: capability_digest.to_owned(),
        item_id: item_id.to_owned(),
        quantity,
        evidence_digest: Digest::of_bytes(b"fault-evidence"),
        evidence_kind: EvidenceKind::DeliveryAttestation,
        witness_key_ids: vec![],
    }
}

#[test]
fn crash_before_commit_keeps_reservation_and_cancel_recovers_stock() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = new_device(&clock);
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = capability(10, 1);
    let admitted = device
        .import_capability(&serde_json::to_vec(&envelope).unwrap())
        .unwrap();
    let proposal = device
        .prepare_delivery(request(&admitted.capability.canonical_digest, "food-1", 2))
        .unwrap();
    assert_eq!(device.list_stock().unwrap()[0].reserved, 2);
    // Simulated crash before commit: drop in-memory state, reopen the directory.
    drop(device);
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
    let stock = device.list_stock().unwrap();
    assert_eq!(
        stock[0].reserved, 2,
        "reservation must be durable across a crash"
    );
    assert!(device.list_receipts().unwrap().is_empty());
    assert_eq!(device.list_proposals().unwrap()[0].status, "PREPARED");
    assert!(device.verify_replay().unwrap().projections_match);

    device.cancel_delivery(&proposal.proposal_id).unwrap();
    let stock = device.list_stock().unwrap();
    assert_eq!(stock[0].reserved, 0);
    assert_eq!(
        stock[0].available, 10,
        "cancelled reservation returns stock"
    );
    assert!(device.verify_replay().unwrap().projections_match);
}

#[test]
fn crash_after_commit_keeps_receipt_and_outbox_and_recommit_is_idempotent() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = new_device(&clock);
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = capability(10, 2);
    let admitted = device
        .import_capability(&serde_json::to_vec(&envelope).unwrap())
        .unwrap();
    let proposal = device
        .prepare_delivery(request(&admitted.capability.canonical_digest, "food-1", 2))
        .unwrap();
    let receipt = device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    let receipt_digest = receipt.receipt_digest.clone();
    assert_eq!(device.pending_outbox().unwrap().len(), 1);
    drop(device);
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
    assert_eq!(device.list_receipts().unwrap().len(), 1);
    assert_eq!(
        device.list_receipts().unwrap()[0].receipt_digest,
        receipt_digest
    );
    let outbox = device.pending_outbox().unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].kind, "receipt_sync");
    assert!(outbox[0].delivered_at_unix.is_none());
    assert!(device.verify_replay().unwrap().projections_match);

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
    assert!(device.verify_replay().unwrap().projections_match);
}

fn conflict_coordinator(clock: &FixedClock, stations: &[&Device]) -> (TempDir, Device) {
    let (dir, mut coordinator) = new_device(clock);
    for station in stations {
        coordinator
            .add_peer_key(
                station.device_key_id(),
                &station.device_public_key_hex(),
                "station",
            )
            .unwrap();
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
    let envelope = capability(4, 1);
    let capability_json = serde_json::to_vec(&envelope).unwrap();

    let mut stations = Vec::new();
    for index in 0..2 {
        let (dir, mut station) = new_device(&clock);
        station
            .register_stock(&format!("food-{index}"), "FOOD", "RATION", 10)
            .unwrap();
        let admitted = station.import_capability(&capability_json).unwrap();
        let proposal = station
            .prepare_delivery(request(
                &admitted.capability.canonical_digest,
                &format!("food-{index}"),
                3,
            ))
            .unwrap();
        station
            .commit_delivery(&proposal.proposal_id, vec![])
            .unwrap();
        let bundle = station.export_receipt_bundle_json().unwrap();
        stations.push((dir, station, bundle));
    }

    // Coordinator one imports A then B, then re-imports both (idempotency).
    let (_, mut coordinator_one) = conflict_coordinator(&clock, &[&stations[0].1, &stations[1].1]);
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
    assert!(coordinator_one.verify_replay().unwrap().projections_match);

    // Coordinator two receives the same bundles in the opposite order.
    let (_, mut coordinator_two) = conflict_coordinator(&clock, &[&stations[0].1, &stations[1].1]);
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
    assert!(coordinator_two.verify_replay().unwrap().projections_match);
}

#[test]
fn replay_detects_corrupted_projection_and_refuses_to_claim_consistency() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = new_device(&clock);
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = capability(10, 1);
    let admitted = device
        .import_capability(&serde_json::to_vec(&envelope).unwrap())
        .unwrap();
    let proposal = device
        .prepare_delivery(request(&admitted.capability.canonical_digest, "food-1", 1))
        .unwrap();
    device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    assert!(device.verify_replay().unwrap().projections_match);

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
