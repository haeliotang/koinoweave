// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regression for the confirmed A1 defect: an imported receipt must not reuse an
//! existing `receipt_id` with different canonical content. Identity is the
//! canonical receipt content; a collision is rejected atomically, leaving no
//! row, no event, and an unchanged replay digest.

use ed25519_dalek::SigningKey;
use kw_contract::{
    Action, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope, CapabilityGrant,
    CapabilitySignature, CapabilitySource, Causality, Digest, DisclosurePolicy, EvidenceKind,
    ExecutionRecord, ExecutionStatus, PrivacyRecord, ReceiptEnvelope, ReceiptResource,
    ReceiptSignature, ResourceClass, SourceSystem, TimeConfidence, TimePolicy, Timestamp, Unit,
    public_key_hex, sign_capability, sign_receipt_executor,
};
use kw_kernel::{Device, FixedClock};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;
const RECEIPT_ID: &str = "11111111-1111-4111-8111-111111111111";

fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

#[test]
fn same_receipt_id_with_different_content_is_rejected_atomically() {
    let issuer = SigningKey::from_bytes(&[41u8; 32]);
    let peer = SigningKey::from_bytes(&[42u8; 32]);
    let policy = Digest::of_bytes(b"a1-policy");
    let clock = FixedClock::new(NOW);
    let dir = tempfile::tempdir().unwrap();
    let mut device = Device::open_with_clock(dir.path(), Arc::new(clock)).unwrap();
    device
        .add_trusted_issuer(
            "issuer",
            "issuer-key",
            &public_key_hex(&issuer),
            vec![policy.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    device.record_time_anchor("a1", NOW, 0).unwrap();
    device
        .add_peer_key("peer", &public_key_hex(&peer), "peer")
        .unwrap();

    let mut capability = CapabilityEnvelope {
        protocol: "kw-capability".into(),
        version: "0.1.0".into(),
        envelope_id: Uuid::new_v4().to_string(),
        source: CapabilitySource {
            system: SourceSystem::Test,
            contract_version: "test".into(),
            record_digest: Digest::of_bytes(b"r"),
        },
        authority: CapabilityAuthority {
            issuer_id: "issuer".into(),
            key_id: "issuer-key".into(),
            policy_digest: policy,
            authorization_digest: Digest::of_bytes(b"a"),
        },
        capability: CapabilityGrant {
            ticket_ref: "AW/TEST/a1".into(),
            action: Action::ReleaseResource,
            resource_class: ResourceClass::Food,
            unit: Unit::Ration,
            maximum_quantity: 10,
        },
        constraints: CapabilityConstraints {
            not_before: ts(NOW - 3600),
            expires_at: ts(NOW + 86_400),
            maximum_offline_uses: 2,
            minimum_witnesses: None,
            allow_pending_review: Some(true),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: CapabilitySignature {
            algorithm: String::new(),
            value: String::new(),
        },
    };
    sign_capability(&mut capability, &issuer).unwrap();
    device
        .import_capability(&serde_json::to_vec(&capability).unwrap())
        .unwrap();
    let capability_digest = capability.digest().unwrap();

    let make_receipt = |operation: &str, quantity: u64| {
        let mut receipt = ReceiptEnvelope {
            protocol: "kw-execution-receipt".into(),
            version: "0.1.0".into(),
            receipt_id: RECEIPT_ID.into(),
            source_capability_digest: capability_digest,
            operation_id: operation.into(),
            resource: ReceiptResource {
                resource_class: ResourceClass::Food,
                quantity,
                unit: Unit::Ration,
            },
            execution: ExecutionRecord {
                status: ExecutionStatus::LocallyCompleted,
                evidence_digest: Digest::of_bytes(b"e"),
                evidence_kind: EvidenceKind::DeliveryAttestation,
                time_confidence: TimeConfidence::TrustedAnchor,
                executed_at: ts(NOW),
            },
            privacy: Some(PrivacyRecord {
                disclosure_policy: DisclosurePolicy::Minimal,
                nullifier_scope: None,
                nullifier_hash: None,
            }),
            causality: Causality {
                parent_event_digests: vec![],
            },
            witnesses: vec![],
            signature: ReceiptSignature {
                key_id: "peer".into(),
                algorithm: "Ed25519".into(),
                value: String::new(),
            },
        };
        sign_receipt_executor(&mut receipt, &peer).unwrap();
        receipt
    };
    let bundle = |receipt: &ReceiptEnvelope| {
        serde_json::json!({
            "format": "kw-receipt-bundle/1",
            "bundle_id": Uuid::new_v4().to_string(),
            "created_at_unix": NOW,
            "origin_device_id": "peer-device",
            "origin_device_key_id": "peer",
            "origin_public_key_hex": public_key_hex(&peer),
            "capabilities": [serde_json::to_value(&capability).unwrap()],
            "receipts": [serde_json::to_value(receipt).unwrap()],
        })
    };

    let first = make_receipt("22222222-2222-4222-8222-222222222222", 1);
    let collision = make_receipt("33333333-3333-4333-8333-333333333333", 2);
    let first_bundle = serde_json::to_vec(&bundle(&first)).unwrap();
    let collision_bundle = serde_json::to_vec(&bundle(&collision)).unwrap();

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
    // No event was appended for the rejected collision.
    let after_collision_replay = device.verify_replay().unwrap();
    assert_eq!(after_collision_replay.events, after_first_events);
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
    assert_eq!(final_replay.events, after_first_events);
    assert!(final_replay.projections_match);
    // Event log and projection equality is the invariant this regression pins.
    assert_ne!(final_replay.digest_live, baseline_digest);
    assert_eq!(final_replay.digest_live, final_replay.digest_replayed);
}
