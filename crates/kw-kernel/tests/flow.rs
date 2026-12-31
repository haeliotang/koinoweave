// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end kernel flow tests for Gate G1:
//! admission, delivery with witnesses, offline bundle exchange, double-spend
//! reconciliation, quarantine recovery, restart/replay and tamper detection.

mod common;

use common::*;
use kw_contract::CapabilityEnvelope;
use kw_kernel::{
    AdmissionOutcome, CapabilityStatus, DeliveryRequest, Device, FixedClock, IssuerTerms,
    ObservedSetStatus, ReconciliationSummary,
};
use tempfile::TempDir;

fn limited(
    maximum_quantity: u64,
    maximum_offline_uses: u32,
    minimum_witnesses: u32,
    not_before: i64,
    expires_at: i64,
) -> CapabilityEnvelope {
    capability(|envelope| {
        envelope.capability.maximum_quantity = maximum_quantity;
        let constraints = &mut envelope.constraints;
        constraints.maximum_offline_uses = maximum_offline_uses;
        constraints.minimum_witnesses = (minimum_witnesses > 0).then_some(minimum_witnesses);
        constraints.not_before = ts(not_before);
        constraints.expires_at = ts(expires_at);
    })
}

fn commit_with_witness(
    device: &mut Device,
    proposal: &kw_kernel::DeliveryProposalView,
) -> kw_kernel::ReceiptView {
    let block = sign_as_witness(&draft(proposal), witness1().id(), &witness1().key);
    device
        .commit_delivery(&proposal.proposal_id, vec![block])
        .unwrap()
}

/// A device that trusts the issuer and knows the stations as executors.
fn coordinator(clock: &FixedClock, stations: &[&Device]) -> (TempDir, Device) {
    let (dir, mut device) = ready_device(2, clock);
    for station in stations {
        add_station(&mut device, station);
    }
    (dir, device)
}

#[test]
fn admitted_delivery_with_witness_bundle_and_replay() {
    let clock = FixedClock::new(NOW);
    let (_dir_a, mut station) = ready_device(0, &clock);
    add_witness(&mut station, witness1());
    station
        .register_stock("food-1", "FOOD", "RATION", 20)
        .unwrap();
    let envelope = limited(10, 2, 1, NOW - 3600, NOW + 604_800);
    let digest = admit(&mut station, &envelope);

    let proposal = station
        .prepare_delivery(request(&digest, 2, &[witness1()]))
        .unwrap();
    assert_eq!(proposal.status, "PREPARED");
    assert_eq!(
        station.list_stock().unwrap()[0].reserved,
        2,
        "prepare must reserve stock"
    );
    let receipt = commit_with_witness(&mut station, &proposal);
    assert_eq!(receipt.quantity, 2);
    assert_eq!(receipt.execution_status, "LOCALLY_COMPLETED");
    assert_eq!(receipt.witness_count, 1);
    assert_eq!(receipt.verified_witness_count, 1);
    assert_eq!(receipt.origin, "local");

    let cap = station.get_capability(&digest).unwrap().unwrap();
    assert_eq!(cap.local_uses, 1);
    assert_eq!(cap.local_executed_quantity, 2);
    let stock = station.list_stock().unwrap();
    assert_eq!(stock[0].reserved, 0);
    assert_eq!(stock[0].delivered, 2);
    assert_eq!(stock[0].available, 18);
    assert_eq!(station.status().unwrap().pending_outbox, 1);

    let report = station.verify_replay().unwrap();
    assert!(report.chain_ok);
    assert!(
        report.projections_match,
        "mismatches: {:?}",
        report.mismatches
    );
    assert_eq!(
        report.artifacts_verified, 2,
        "capability + receipt artifacts"
    );

    // Export and import into a coordinator device that knows the station key.
    let bundle_json = exported(&station);
    let (_dir_c, mut coordinator) = coordinator(&clock, &[&station]);
    // Only a witness this device knows as one satisfies the minimum of the capability.
    add_witness(&mut coordinator, witness1());
    let report = coordinator
        .import_receipt_bundle(bundle_json.as_bytes())
        .unwrap();
    assert_eq!(report.receipts_imported, 1);
    assert_eq!(report.receipts_rejected, 0);
    assert_eq!(report.capabilities_imported, 1);
    assert_eq!(coordinator.list_receipts().unwrap().len(), 1);

    let summary = coordinator.reconcile().unwrap();
    assert_eq!(summary.report.conflicts_total, 0);
    assert!(summary.new_conflict_ids.is_empty());
    assert_eq!(
        summary.report.capabilities[0].status,
        ObservedSetStatus::NoConflictDetected
    );
    let cap = coordinator.get_capability(&digest).unwrap().unwrap();
    assert_eq!(cap.status, CapabilityStatus::ReconciledPendingAuthority);
    assert_replays(&coordinator);
}

#[test]
fn duplicate_bundle_import_is_idempotent() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = ready_device(0, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = limited(10, 2, 0, NOW - 3600, NOW + 604_800);
    let digest = admit(&mut station, &envelope);
    let proposal = station.prepare_delivery(request(&digest, 1, &[])).unwrap();
    station
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    let bundle_json = exported(&station);

    let (_dir_c, mut coordinator) = coordinator(&clock, &[&station]);
    let first = coordinator
        .import_receipt_bundle(bundle_json.as_bytes())
        .unwrap();
    let second = coordinator
        .import_receipt_bundle(bundle_json.as_bytes())
        .unwrap();
    assert_eq!(first.receipts_imported, 1);
    assert_eq!(second.receipts_imported, 0);
    assert_eq!(second.receipts_duplicate, 1);
    assert_eq!(coordinator.list_receipts().unwrap().len(), 1);
    assert_replays(&coordinator);
}

#[test]
fn offline_double_spend_is_detected_at_reconciliation() {
    let clock = FixedClock::new(NOW);
    // A single-use capability of 4 rations is copied to two isolated stations,
    // each of which delivers 3 offline. Neither can see the other.
    let envelope = limited(4, 1, 0, NOW - 3600, NOW + 604_800);
    let (_dir_1, mut station_one) = ready_device(0, &clock);
    let (_dir_2, mut station_two) = ready_device(1, &clock);
    station_one
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    station_two
        .register_stock("food-2", "FOOD", "RATION", 10)
        .unwrap();
    let digest_one = admit(&mut station_one, &envelope);
    let digest_two = admit(&mut station_two, &envelope);
    assert_eq!(
        digest_one, digest_two,
        "same capability bytes on both stations"
    );

    for (device, item) in [(&mut station_one, "food-1"), (&mut station_two, "food-2")] {
        let proposal = device
            .prepare_delivery(DeliveryRequest {
                item_id: item.to_owned(),
                ..request(&digest_one, 3, &[])
            })
            .unwrap();
        device
            .commit_delivery(&proposal.proposal_id, vec![])
            .unwrap();
        // Local use limit is enforced per device; each station sees one use.
        let replay = device.verify_replay().unwrap();
        assert!(
            replay.projections_match,
            "mismatches: {:?}",
            replay.mismatches
        );
    }

    let bundle_one = exported(&station_one);
    let bundle_two = exported(&station_two);
    let (_dir_c, mut coordinator) = coordinator(&clock, &[&station_one, &station_two]);
    coordinator
        .import_receipt_bundle(bundle_one.as_bytes())
        .unwrap();
    coordinator
        .import_receipt_bundle(bundle_two.as_bytes())
        .unwrap();
    let summary: ReconciliationSummary = coordinator.reconcile().unwrap();

    assert_eq!(summary.report.receipts_observed, 2);
    let kinds: Vec<&str> = summary
        .report
        .capabilities
        .iter()
        .flat_map(|capability| capability.conflicts.iter())
        .map(|conflict| conflict.kind.as_str())
        .collect();
    assert!(kinds.contains(&"OVER_QUANTITY"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"OVER_USE"), "kinds: {kinds:?}");
    assert_eq!(
        summary.report.capabilities[0].status,
        ObservedSetStatus::ConflictsPendingReview
    );
    let cap = coordinator.get_capability(&digest_one).unwrap().unwrap();
    assert_eq!(cap.status, CapabilityStatus::Conflict);
    assert!(cap.conflict_flag);
    // Conflicts are preserved, not auto-resolved: a second run keeps them.
    let again = coordinator.reconcile().unwrap();
    assert_eq!(again.report.conflicts_total, summary.report.conflicts_total);
    assert!(
        again.new_conflict_ids.is_empty(),
        "conflicts must not be re-created as new"
    );
    assert_replays(&coordinator);
}

#[test]
fn quarantine_until_time_anchor_then_reevaluate() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    trust_issuer(&mut device);
    let envelope = limited(5, 1, 0, NOW - 3600, NOW + 604_800);
    let report = device.import_capability(&json(&envelope)).unwrap();
    assert_eq!(report.outcome, AdmissionOutcome::Quarantined);
    assert_eq!(report.capability.status, CapabilityStatus::Quarantined);
    // Quarantined capabilities cannot be used.
    let error = device
        .prepare_delivery(request(&report.capability.content_digest, 1, &[]))
        .unwrap_err();
    assert_eq!(error.code(), "KW-6002");

    device.record_time_anchor("manual", NOW, 0).unwrap();
    let reports = device.reevaluate_quarantined().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].capability.status, CapabilityStatus::Admitted);
    assert_replays(&device);
}

#[test]
fn expired_and_not_yet_valid_capabilities_are_rejected() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    let expired = limited(5, 1, 0, NOW - 7200, NOW - 3600);
    let error = device.import_capability(&json(&expired)).unwrap_err();
    assert_eq!(error.code(), "KW-1102");
    let future = limited(5, 1, 0, NOW + 3600, NOW + 7200);
    let error = device.import_capability(&json(&future)).unwrap_err();
    assert_eq!(error.code(), "KW-1101");
    // Rejected capabilities are not stored, but rejection events are recorded.
    assert!(device.list_capabilities().unwrap().is_empty());
    assert_replays(&device);
}

#[test]
fn policy_digest_must_be_accepted() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let other_policy = IssuerTerms {
        accepted_policy_digests: vec![format!("sha256:{}", "b".repeat(64))],
        ..terms()
    };
    device
        .add_trusted_issuer(issuer().id(), &issuer().file(), other_policy)
        .unwrap();
    device.record_time_anchor("anchor", NOW, 0).unwrap();
    let envelope = limited(5, 1, 0, NOW - 3600, NOW + 604_800);
    let error = device.import_capability(&json(&envelope)).unwrap_err();
    assert_eq!(error.code(), "KW-1208");
}

#[test]
fn tampered_bundle_receipt_is_rejected() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = ready_device(0, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = limited(10, 2, 0, NOW - 3600, NOW + 604_800);
    let digest = admit(&mut station, &envelope);
    let proposal = station.prepare_delivery(request(&digest, 1, &[])).unwrap();
    station
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    let mut bundle: serde_json::Value = serde_json::from_str(&exported(&station)).unwrap();
    bundle["receipts"][0]["resource"]["quantity"] = serde_json::json!(5);

    let (_dir_c, mut coordinator) = coordinator(&clock, &[&station]);
    let report = coordinator
        .import_receipt_bundle(serde_json::to_vec(&bundle).unwrap().as_slice())
        .unwrap();
    assert_eq!(report.receipts_imported, 0);
    assert_eq!(report.receipts_rejected, 1);
    assert_eq!(report.issues[0].code, "KW-1005");
}

#[test]
fn restart_preserves_state_and_replay_detects_projection_tamper() {
    let clock = FixedClock::new(NOW);
    let dir = device_dir(0);
    let envelope = limited(10, 1, 0, NOW - 3600, NOW + 604_800);
    let digest;
    let receipt_digest;
    {
        let mut device = open(&dir, &clock);
        trust_issuer(&mut device);
        device.record_time_anchor("anchor", NOW, 0).unwrap();
        device
            .register_stock("food-1", "FOOD", "RATION", 10)
            .unwrap();
        digest = admit(&mut device, &envelope);
        let proposal = device.prepare_delivery(request(&digest, 2, &[])).unwrap();
        let receipt = device
            .commit_delivery(&proposal.proposal_id, vec![])
            .unwrap();
        receipt_digest = receipt.receipt_digest;
        let replay = device.verify_replay().unwrap();
        assert!(replay.projections_match);
    }
    {
        let device = open(&dir, &clock);
        assert_eq!(device.list_receipts().unwrap().len(), 1);
        assert_eq!(
            device.list_receipts().unwrap()[0].receipt_digest,
            receipt_digest
        );
        assert_eq!(
            device.get_capability(&digest).unwrap().unwrap().local_uses,
            1
        );
        let replay = device.verify_replay().unwrap();
        assert!(
            replay.projections_match,
            "mismatches: {:?}",
            replay.mismatches
        );
        // Tamper with a projection row: replay must notice.
        device
            .storage()
            .connection()
            .execute("UPDATE capabilities SET local_uses = 99", [])
            .unwrap();
        let replay = device.verify_replay().unwrap();
        assert!(!replay.projections_match);
        assert!(!replay.mismatches.is_empty());
    }
}

#[test]
fn witness_shortfall_produces_pending_review_receipt() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = ready_device(0, &clock);
    add_witness(&mut station, witness1());
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    // Policy requires 2 witnesses but allows an under-witnessed review receipt.
    let envelope = limited(10, 1, 2, NOW - 3600, NOW + 604_800);
    let digest = admit(&mut station, &envelope);
    let proposal = station
        .prepare_delivery(request(&digest, 1, &[witness1()]))
        .unwrap();
    let receipt = commit_with_witness(&mut station, &proposal);
    assert_eq!(receipt.execution_status, "PENDING_REVIEW");
    let summary = station.reconcile().unwrap();
    let kinds: Vec<&str> = summary
        .report
        .capabilities
        .iter()
        .flat_map(|capability| capability.conflicts.iter())
        .map(|conflict| conflict.kind.as_str())
        .collect();
    assert!(kinds.contains(&"WITNESS_SHORTFALL"), "kinds: {kinds:?}");
    assert_replays(&station);
}

#[test]
fn insufficient_stock_does_not_leave_reservations() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = ready_device(0, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 1)
        .unwrap();
    let envelope = limited(10, 1, 0, NOW - 3600, NOW + 604_800);
    let digest = admit(&mut station, &envelope);
    let error = station
        .prepare_delivery(request(&digest, 2, &[]))
        .unwrap_err();
    assert_eq!(error.code(), "KW-2002");
    assert!(station.list_proposals().unwrap().is_empty());
    assert_eq!(station.list_stock().unwrap()[0].reserved, 0);
    assert_replays(&station);
}

#[test]
fn event_chain_tamper_is_detected_by_replay() {
    let clock = FixedClock::new(NOW);
    let (_dir, device) = bare_device(0, &clock);
    // Event log has at least device_initialized.
    device
        .storage()
        .connection()
        .execute(
            "UPDATE events SET payload_json = '{\"tampered\":true}' WHERE seq = 1",
            [],
        )
        .unwrap();
    let replay = device.verify_replay().unwrap();
    assert!(!replay.chain_ok);
    assert!(!replay.projections_match);
}
