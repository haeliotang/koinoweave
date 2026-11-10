// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gate G1/G2 software-path integration: a full offline handoff where the bundle
//! is carried over KW-003 frames (as a BLE/QR link would), reassembled on the
//! receiving device, verified, imported and reconciled. No network is used.

use ed25519_dalek::SigningKey;
use kw_contract::{
    Action, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope, CapabilityGrant,
    CapabilitySignature, CapabilitySource, Digest, EvidenceKind, ResourceClass, SourceSystem,
    TimePolicy, Timestamp, Unit, public_key_hex, sign_capability, sign_receipt_witness,
};
use kw_kernel::{DeliveryRequest, Device, FixedClock, ObservedSetStatus};
use kw_transport::{DEFAULT_MAX_MESSAGE_BYTES, Reassembler, decode_frame, encode_frame, fragment};
use serde_json::json;
use std::sync::Arc;
use tempfile::TempDir;
use time::OffsetDateTime;
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

fn capability(issuer: &SigningKey, policy: Digest) -> CapabilityEnvelope {
    let mut envelope = CapabilityEnvelope {
        protocol: "kw-capability".to_owned(),
        version: "0.1.0".to_owned(),
        envelope_id: Uuid::new_v4().to_string(),
        source: CapabilitySource {
            system: SourceSystem::Test,
            contract_version: "aw001-test".to_owned(),
            record_digest: Digest::of_bytes(b"upstream"),
        },
        authority: CapabilityAuthority {
            issuer_id: "test-issuer".to_owned(),
            key_id: "test-issuer-key".to_owned(),
            policy_digest: policy,
            authorization_digest: Digest::of_bytes(b"auth"),
        },
        capability: CapabilityGrant {
            ticket_ref: "AW/TEST/handoff-1".to_owned(),
            action: Action::ReleaseResource,
            resource_class: ResourceClass::Food,
            unit: Unit::Ration,
            maximum_quantity: 10,
        },
        constraints: CapabilityConstraints {
            not_before: ts(NOW - 3600),
            expires_at: ts(NOW + 604_800),
            maximum_offline_uses: 2,
            minimum_witnesses: Some(1),
            allow_pending_review: Some(true),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: CapabilitySignature {
            algorithm: String::new(),
            value: String::new(),
        },
    };
    sign_capability(&mut envelope, issuer).unwrap();
    envelope
}

fn configure(device: &mut Device, issuer: &SigningKey, policy: Digest, witness: &SigningKey) {
    device
        .add_trusted_issuer(
            "test-issuer",
            "test-issuer-key",
            &public_key_hex(issuer),
            vec![policy.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    device
        .add_peer_key("witness-1", &public_key_hex(witness), "witness")
        .unwrap();
    device.record_time_anchor("integration", NOW, 0).unwrap();
}

fn transport_bytes(bundle: &[u8]) -> Vec<u8> {
    // Sender fragments into KW-003 frames and serializes them for a byte channel.
    let frames = fragment(bundle, 220, DEFAULT_MAX_MESSAGE_BYTES).unwrap();
    let encoded: Vec<String> = frames
        .iter()
        .map(|frame| hex::encode(encode_frame(frame).unwrap()))
        .collect();
    serde_json::to_vec(&encoded).unwrap()
}

fn reassemble_bytes(wire: &[u8]) -> Vec<u8> {
    let encoded: Vec<String> = serde_json::from_slice(wire).unwrap();
    let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 16);
    let mut body = None;
    for frame_hex in encoded {
        let bytes = hex::decode(frame_hex).unwrap();
        let frame = decode_frame(&bytes, DEFAULT_MAX_MESSAGE_BYTES).unwrap();
        if let Some(reassembled) = reassembler.push(frame).unwrap() {
            body = Some(reassembled);
        }
    }
    assert_eq!(reassembler.pending_count(), 0);
    body.expect("message reassembled")
}

fn setup() -> (
    TempDir,
    Device,
    TempDir,
    Device,
    SigningKey,
    SigningKey,
    Digest,
) {
    let issuer = SigningKey::from_bytes(&[21u8; 32]);
    let witness = SigningKey::from_bytes(&[22u8; 32]);
    let policy = Digest::of_bytes(b"policy");
    let clock = FixedClock::new(NOW);
    let dir_station = tempfile::tempdir().unwrap();
    let mut station = Device::open_with_clock(dir_station.path(), Arc::new(clock.clone())).unwrap();
    configure(&mut station, &issuer, policy, &witness);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let dir_coordinator = tempfile::tempdir().unwrap();
    let mut coordinator = Device::open_with_clock(dir_coordinator.path(), Arc::new(clock)).unwrap();
    configure(&mut coordinator, &issuer, policy, &witness);
    (
        dir_station,
        station,
        dir_coordinator,
        coordinator,
        issuer,
        witness,
        policy,
    )
}

#[test]
fn bundle_travels_over_kw003_frames_and_reconciles() {
    let (_dir_station, mut station, _dir_coord, mut coordinator, issuer, witness, policy) = setup();
    let envelope = capability(&issuer, policy);
    let cap = station
        .import_capability(&serde_json::to_vec(&envelope).unwrap())
        .unwrap();
    assert_eq!(cap.outcome, kw_kernel::AdmissionOutcome::Admitted);

    let proposal = station
        .prepare_delivery(DeliveryRequest {
            capability_digest: cap.capability.canonical_digest.clone(),
            item_id: "food-1".to_owned(),
            quantity: 2,
            evidence_digest: Digest::of_bytes(b"photo"),
            evidence_kind: EvidenceKind::DeliveryAttestation,
            witness_key_ids: vec!["witness-1".to_owned()],
        })
        .unwrap();
    let mut draft: kw_contract::ReceiptEnvelope =
        serde_json::from_value(proposal.receipt_draft.clone()).unwrap();
    sign_receipt_witness(&mut draft, 0, &witness).unwrap();
    let receipt = station
        .commit_delivery(&proposal.proposal_id, vec![draft.witnesses[0].clone()])
        .unwrap();
    assert_eq!(receipt.quantity, 2);

    // Offline carrier: sender -> frames -> bytes -> receiver.
    let bundle = station.export_receipt_bundle_json().unwrap();
    let wire = transport_bytes(bundle.as_bytes());
    let received = reassemble_bytes(&wire);
    assert_eq!(received, bundle.as_bytes());
    assert_eq!(received.len(), bundle.len());
    // The bundle was much larger than one 220-byte frame, so fragmentation was
    // exercised.
    let frame_count: Vec<String> = serde_json::from_slice(&wire).unwrap();
    assert!(frame_count.len() > 1);

    coordinator
        .add_peer_key(
            station.device_key_id(),
            &station.device_public_key_hex(),
            "station",
        )
        .unwrap();
    let import = coordinator.import_receipt_bundle(&received).unwrap();
    assert_eq!(import.receipts_imported, 1);
    assert_eq!(import.receipts_rejected, 0);
    let summary = coordinator.reconcile().unwrap();
    assert_eq!(summary.report.conflicts_total, 0);
    assert_eq!(
        summary.report.capabilities[0].status,
        ObservedSetStatus::NoConflictDetected
    );
    assert!(station.verify_replay().unwrap().projections_match);
    assert!(coordinator.verify_replay().unwrap().projections_match);
}

#[test]
fn corrupted_frame_is_rejected_and_missing_frame_does_not_assemble() {
    let bundle = br#"{"format":"kw-receipt-bundle/1","large":"payload used to make frames"}"#;
    let frames = fragment(bundle, 32, DEFAULT_MAX_MESSAGE_BYTES).unwrap();
    assert!(frames.len() >= 2);

    // Corrupt one payload byte: CRC must fail (KW-5002).
    let mut encoded = encode_frame(&frames[0]).unwrap();
    let last = encoded.len() - 1;
    encoded[last] ^= 0xff;
    let error = decode_frame(&encoded, DEFAULT_MAX_MESSAGE_BYTES).unwrap_err();
    assert_eq!(error.code(), "KW-5002");

    // Drop the final chunk: reassembly reports pending work, never a partial body.
    let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 16);
    let mut assembled = false;
    for frame in &frames[..frames.len() - 1] {
        if reassembler.push(frame.clone()).unwrap().is_some() {
            assembled = true;
        }
    }
    assert!(!assembled);
    assert_eq!(reassembler.pending_count(), 1);

    // Complete the message: it reassembles and matches exactly.
    let last = frames.last().unwrap().clone();
    let body = reassembler.push(last).unwrap().expect("completed");
    assert_eq!(body, bundle);
    assert_eq!(reassembler.pending_count(), 0);
}

#[test]
fn frame_count_metadata_is_stable_for_any_chunking_field() {
    // Fragmentation only changes frame boundaries; the reassembled bytes and
    // message id are independent of the frame payload size.
    let body = json!({
        "format": "kw-receipt-bundle/1",
        "receipts": [{"receipt_id": "0d9f5b2a-1c3e-4f5a-9b7c-2e4d6f8a0b1c"}],
    })
    .to_string()
    .into_bytes();
    let ids: Vec<[u8; 16]> = [64usize, 128, 220]
        .iter()
        .map(|size| fragment(&body, *size, DEFAULT_MAX_MESSAGE_BYTES).unwrap()[0].message_id)
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] == pair[1]));
    for size in [64usize, 128, 220] {
        let frames = fragment(&body, size, DEFAULT_MAX_MESSAGE_BYTES).unwrap();
        let mut reassembler = Reassembler::new(DEFAULT_MAX_MESSAGE_BYTES, 16);
        let mut assembled = None;
        for frame in frames {
            if let Some(value) = reassembler.push(frame).unwrap() {
                assembled = Some(value);
            }
        }
        assert_eq!(assembled.unwrap(), body);
    }
}
