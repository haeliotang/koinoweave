// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end kernel flow tests for Gate G1:
//! admission, delivery with witnesses, offline bundle exchange, double-spend
//! reconciliation, quarantine recovery, restart/replay and tamper detection.

use ed25519_dalek::SigningKey;
use kw_contract::{
    Action, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope, CapabilityGrant,
    CapabilitySignature, CapabilitySource, Digest, EvidenceKind, ResourceClass, SourceSystem,
    TimePolicy, Timestamp, Unit, public_key_hex, sign_capability, sign_receipt_witness,
};
use kw_kernel::{
    AdmissionOutcome, CapabilityStatus, DeliveryRequest, Device, FixedClock, ObservedSetStatus,
    ReconciliationSummary,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;
use time::OffsetDateTime;
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;
const POLICY_HEX: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn ts(unix: i64) -> Timestamp {
    let at = OffsetDateTime::from_unix_timestamp(unix).expect("valid unix timestamp");
    Timestamp::from_datetime_utc(at)
}

struct Fixture {
    issuer: SigningKey,
    witness1: SigningKey,
    witness2: SigningKey,
    policy_digest: Digest,
}

impl Fixture {
    fn new() -> Self {
        Self {
            issuer: SigningKey::from_bytes(&[11u8; 32]),
            witness1: SigningKey::from_bytes(&[12u8; 32]),
            witness2: SigningKey::from_bytes(&[13u8; 32]),
            policy_digest: Digest::parse_prefixed(POLICY_HEX).unwrap(),
        }
    }

    fn issuer_id(&self) -> &'static str {
        "test-issuer"
    }

    fn issuer_key_id(&self) -> &'static str {
        "test-issuer-key-1"
    }

    fn capability(
        &self,
        maximum_quantity: u64,
        maximum_offline_uses: u32,
        minimum_witnesses: u32,
        allow_pending_review: bool,
        not_before: i64,
        expires_at: i64,
    ) -> CapabilityEnvelope {
        let mut envelope = CapabilityEnvelope {
            protocol: "kw-capability".to_owned(),
            version: "0.1.0".to_owned(),
            envelope_id: Uuid::new_v4().to_string(),
            source: CapabilitySource {
                system: SourceSystem::Test,
                contract_version: "aw001-test".to_owned(),
                record_digest: Digest::of_bytes(b"upstream-record"),
            },
            authority: CapabilityAuthority {
                issuer_id: self.issuer_id().to_owned(),
                key_id: self.issuer_key_id().to_owned(),
                policy_digest: self.policy_digest,
                authorization_digest: Digest::of_bytes(b"authorization"),
            },
            capability: CapabilityGrant {
                ticket_ref: "AW/TEST/ticket-1".to_owned(),
                action: Action::ReleaseResource,
                resource_class: ResourceClass::Food,
                unit: Unit::Ration,
                maximum_quantity,
            },
            constraints: CapabilityConstraints {
                not_before: ts(not_before),
                expires_at: ts(expires_at),
                maximum_offline_uses,
                minimum_witnesses: (minimum_witnesses > 0).then_some(minimum_witnesses),
                allow_pending_review: Some(allow_pending_review),
                time_policy: Some(TimePolicy::Strict),
            },
            signature: CapabilitySignature {
                algorithm: String::new(),
                value: String::new(),
            },
        };
        sign_capability(&mut envelope, &self.issuer).unwrap();
        envelope
    }

    fn capability_json(&self, envelope: &CapabilityEnvelope) -> Vec<u8> {
        serde_json::to_vec(envelope).unwrap()
    }
}

fn temp_device(fixture: &Fixture, clock: &FixedClock) -> (TempDir, Device) {
    let dir = tempfile::tempdir().unwrap();
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
    device
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![fixture.policy_digest.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    device
        .add_peer_key("witness-1", &public_key_hex(&fixture.witness1), "witness 1")
        .unwrap();
    device
        .add_peer_key("witness-2", &public_key_hex(&fixture.witness2), "witness 2")
        .unwrap();
    device.record_time_anchor("test-anchor", NOW, 0).unwrap();
    (dir, device)
}

fn admitted_capability(
    device: &mut Device,
    fixture: &Fixture,
    envelope: &CapabilityEnvelope,
) -> String {
    let report = device
        .import_capability(&fixture.capability_json(envelope))
        .unwrap();
    assert_eq!(
        report.outcome,
        AdmissionOutcome::Admitted,
        "{}",
        report.note
    );
    report.capability.canonical_digest
}

fn delivery_request(
    capability_digest: &str,
    quantity: u64,
    witness_key_ids: Vec<String>,
) -> DeliveryRequest {
    DeliveryRequest {
        capability_digest: capability_digest.to_owned(),
        item_id: "food-1".to_owned(),
        quantity,
        evidence_digest: Digest::of_bytes(b"evidence-photo"),
        evidence_kind: EvidenceKind::DeliveryAttestation,
        witness_key_ids,
    }
}

fn witness_signature(
    proposal: &kw_kernel::DeliveryProposalView,
    witness_index: usize,
    witness: &SigningKey,
) -> kw_contract::WitnessSignature {
    let mut receipt: kw_contract::ReceiptEnvelope =
        serde_json::from_value(proposal.receipt_draft.clone()).unwrap();
    sign_receipt_witness(&mut receipt, witness_index, witness).unwrap();
    receipt.witnesses[witness_index].clone()
}

fn commit_with_witness(
    device: &mut Device,
    fixture: &Fixture,
    proposal: &kw_kernel::DeliveryProposalView,
) -> kw_kernel::ReceiptView {
    let sig1 = witness_signature(proposal, 0, &fixture.witness1);
    device
        .commit_delivery(&proposal.proposal_id, vec![sig1])
        .unwrap()
}

#[test]
fn admitted_delivery_with_witness_bundle_and_replay() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let (_dir_a, mut station) = temp_device(&fixture, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 20)
        .unwrap();
    let envelope = fixture.capability(10, 2, 1, true, NOW - 3600, NOW + 604_800);
    let digest = admitted_capability(&mut station, &fixture, &envelope);

    let proposal = station
        .prepare_delivery(delivery_request(&digest, 2, vec!["witness-1".to_owned()]))
        .unwrap();
    assert_eq!(proposal.status, "PREPARED");
    assert_eq!(
        station.list_stock().unwrap()[0].reserved,
        2,
        "prepare must reserve stock"
    );
    let receipt = commit_with_witness(&mut station, &fixture, &proposal);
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
    let bundle_json = station.export_receipt_bundle_json().unwrap();
    let mut coordinator =
        Device::open_with_clock(tempfile::tempdir().unwrap().path(), Arc::new(clock.clone()))
            .unwrap();
    coordinator
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![fixture.policy_digest.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    coordinator
        .add_peer_key(
            station.device_key_id(),
            &station.device_public_key_hex(),
            "station",
        )
        .unwrap();
    coordinator
        .record_time_anchor("test-anchor", NOW, 0)
        .unwrap();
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
    let replay = coordinator.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn duplicate_bundle_import_is_idempotent() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = temp_device(&fixture, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = fixture.capability(10, 2, 0, true, NOW - 3600, NOW + 604_800);
    let digest = admitted_capability(&mut station, &fixture, &envelope);
    let proposal = station
        .prepare_delivery(delivery_request(&digest, 1, vec![]))
        .unwrap();
    station
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    let bundle_json = station.export_receipt_bundle_json().unwrap();

    let mut coordinator =
        Device::open_with_clock(tempfile::tempdir().unwrap().path(), Arc::new(clock.clone()))
            .unwrap();
    coordinator
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![fixture.policy_digest.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    coordinator
        .add_peer_key(
            station.device_key_id(),
            &station.device_public_key_hex(),
            "station",
        )
        .unwrap();
    coordinator
        .record_time_anchor("test-anchor", NOW, 0)
        .unwrap();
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
    let replay = coordinator.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn offline_double_spend_is_detected_at_reconciliation() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    // A single-use capability of 4 rations is copied to two isolated stations,
    // each of which delivers 3 offline. Neither can see the other.
    let envelope = fixture.capability(4, 1, 0, true, NOW - 3600, NOW + 604_800);
    let (_dir_1, mut station_one) = temp_device(&fixture, &clock);
    let (_dir_2, mut station_two) = temp_device(&fixture, &clock);
    station_one
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    station_two
        .register_stock("food-2", "FOOD", "RATION", 10)
        .unwrap();
    let digest_one = admitted_capability(&mut station_one, &fixture, &envelope);
    let digest_two = admitted_capability(&mut station_two, &fixture, &envelope);
    assert_eq!(
        digest_one, digest_two,
        "same capability bytes on both stations"
    );

    for (device, item) in [(&mut station_one, "food-1"), (&mut station_two, "food-2")] {
        let request = DeliveryRequest {
            item_id: item.to_owned(),
            ..delivery_request(&digest_one, 3, vec![])
        };
        let proposal = device.prepare_delivery(request).unwrap();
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

    let bundle_one = station_one.export_receipt_bundle_json().unwrap();
    let bundle_two = station_two.export_receipt_bundle_json().unwrap();
    let mut coordinator =
        Device::open_with_clock(tempfile::tempdir().unwrap().path(), Arc::new(clock.clone()))
            .unwrap();
    coordinator
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![fixture.policy_digest.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    for station in [&station_one, &station_two] {
        coordinator
            .add_peer_key(
                station.device_key_id(),
                &station.device_public_key_hex(),
                "station",
            )
            .unwrap();
    }
    coordinator
        .record_time_anchor("test-anchor", NOW, 0)
        .unwrap();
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
    let replay = coordinator.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn quarantine_until_time_anchor_then_reevaluate() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let dir = tempfile::tempdir().unwrap();
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
    device
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![fixture.policy_digest.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    let envelope = fixture.capability(5, 1, 0, true, NOW - 3600, NOW + 604_800);
    let report = device
        .import_capability(&fixture.capability_json(&envelope))
        .unwrap();
    assert_eq!(report.outcome, AdmissionOutcome::Quarantined);
    assert_eq!(report.capability.status, CapabilityStatus::Quarantined);
    // Quarantined capabilities cannot be used.
    let error = device
        .prepare_delivery(delivery_request(
            &report.capability.canonical_digest,
            1,
            vec![],
        ))
        .unwrap_err();
    assert_eq!(error.code(), "KW-6002");

    device.record_time_anchor("manual", NOW, 0).unwrap();
    let reports = device.reevaluate_quarantined().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].capability.status, CapabilityStatus::Admitted);
    let replay = device.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn expired_and_not_yet_valid_capabilities_are_rejected() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = temp_device(&fixture, &clock);
    let expired = fixture.capability(5, 1, 0, true, NOW - 7200, NOW - 3600);
    let error = device
        .import_capability(&fixture.capability_json(&expired))
        .unwrap_err();
    assert_eq!(error.code(), "KW-1102");
    let future = fixture.capability(5, 1, 0, true, NOW + 3600, NOW + 7200);
    let error = device
        .import_capability(&fixture.capability_json(&future))
        .unwrap_err();
    assert_eq!(error.code(), "KW-1101");
    // Rejected capabilities are not stored, but rejection events are recorded.
    assert!(device.list_capabilities().unwrap().is_empty());
    let replay = device.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn policy_digest_must_be_accepted() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let dir = tempfile::tempdir().unwrap();
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
    device
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![format!("sha256:{}", "b".repeat(64))],
            None,
            None,
        )
        .unwrap();
    device.record_time_anchor("anchor", NOW, 0).unwrap();
    let envelope = fixture.capability(5, 1, 0, true, NOW - 3600, NOW + 604_800);
    let error = device
        .import_capability(&fixture.capability_json(&envelope))
        .unwrap_err();
    assert_eq!(error.code(), "KW-1208");
}

#[test]
fn tampered_bundle_receipt_is_rejected() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = temp_device(&fixture, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let envelope = fixture.capability(10, 2, 0, true, NOW - 3600, NOW + 604_800);
    let digest = admitted_capability(&mut station, &fixture, &envelope);
    let proposal = station
        .prepare_delivery(delivery_request(&digest, 1, vec![]))
        .unwrap();
    station
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    let mut bundle: serde_json::Value =
        serde_json::from_str(&station.export_receipt_bundle_json().unwrap()).unwrap();
    bundle["receipts"][0]["resource"]["quantity"] = serde_json::json!(5);

    let mut coordinator =
        Device::open_with_clock(tempfile::tempdir().unwrap().path(), Arc::new(clock.clone()))
            .unwrap();
    coordinator
        .add_trusted_issuer(
            fixture.issuer_id(),
            fixture.issuer_key_id(),
            &public_key_hex(&fixture.issuer),
            vec![fixture.policy_digest.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    coordinator
        .add_peer_key(
            station.device_key_id(),
            &station.device_public_key_hex(),
            "station",
        )
        .unwrap();
    coordinator.record_time_anchor("anchor", NOW, 0).unwrap();
    let report = coordinator
        .import_receipt_bundle(serde_json::to_vec(&bundle).unwrap().as_slice())
        .unwrap();
    assert_eq!(report.receipts_imported, 0);
    assert_eq!(report.receipts_rejected, 1);
    assert_eq!(report.issues[0].code, "KW-1005");
}

#[test]
fn restart_preserves_state_and_replay_detects_projection_tamper() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let dir = tempfile::tempdir().unwrap();
    let envelope = fixture.capability(10, 1, 0, true, NOW - 3600, NOW + 604_800);
    let digest;
    let receipt_digest;
    {
        let mut device = Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap();
        device
            .add_trusted_issuer(
                fixture.issuer_id(),
                fixture.issuer_key_id(),
                &public_key_hex(&fixture.issuer),
                vec![fixture.policy_digest.to_prefixed_hex()],
                None,
                None,
            )
            .unwrap();
        device.record_time_anchor("anchor", NOW, 0).unwrap();
        device
            .register_stock("food-1", "FOOD", "RATION", 10)
            .unwrap();
        digest = admitted_capability(&mut device, &fixture, &envelope);
        let proposal = device
            .prepare_delivery(delivery_request(&digest, 2, vec![]))
            .unwrap();
        let receipt = device
            .commit_delivery(&proposal.proposal_id, vec![])
            .unwrap();
        receipt_digest = receipt.receipt_digest;
        let replay = device.verify_replay().unwrap();
        assert!(replay.projections_match);
    }
    let mutated_dir = dir.path().to_path_buf();
    {
        let device = Device::open_with_clock(&mutated_dir, Arc::new(clock.clone())).unwrap();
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
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = temp_device(&fixture, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    // Policy requires 2 witnesses but allows an under-witnessed review receipt.
    let envelope = fixture.capability(10, 1, 2, true, NOW - 3600, NOW + 604_800);
    let digest = admitted_capability(&mut station, &fixture, &envelope);
    let proposal = station
        .prepare_delivery(delivery_request(&digest, 1, vec!["witness-1".to_owned()]))
        .unwrap();
    let receipt = commit_with_witness(&mut station, &fixture, &proposal);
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
    let replay = station.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn insufficient_stock_does_not_leave_reservations() {
    let fixture = Fixture::new();
    let clock = FixedClock::new(NOW);
    let (_dir, mut station) = temp_device(&fixture, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 1)
        .unwrap();
    let envelope = fixture.capability(10, 1, 0, true, NOW - 3600, NOW + 604_800);
    let digest = admitted_capability(&mut station, &fixture, &envelope);
    let error = station
        .prepare_delivery(delivery_request(&digest, 2, vec![]))
        .unwrap_err();
    assert_eq!(error.code(), "KW-2002");
    assert!(station.list_proposals().unwrap().is_empty());
    assert_eq!(station.list_stock().unwrap()[0].reserved, 0);
    let replay = station.verify_replay().unwrap();
    assert!(
        replay.projections_match,
        "mismatches: {:?}",
        replay.mismatches
    );
}

#[test]
fn event_chain_tamper_is_detected_by_replay() {
    let clock = FixedClock::new(NOW);
    let dir = tempfile::tempdir().unwrap();
    let device = Device::open_with_clock(dir.path(), Arc::new(clock)).unwrap();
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

#[allow(dead_code)]
fn dump_dir(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}
