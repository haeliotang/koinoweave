// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gate G1/G2 software-path integration: a full offline handoff where the bundle
//! is carried over KW-003 frames (as a BLE/QR link would), reassembled on the
//! receiving device, verified, imported and reconciled. No network is used.

use ::time::OffsetDateTime;
use kw_contract::*;
use kw_crypto::{Policy, SecretKey, Suite};
use kw_kernel::{
    DeliveryRequest, Device, DeviceOptions, FixedClock, IssuerTerms, KernelError, KeyChange,
    ObservedSetStatus, PeerRole, RecoverySink, new_identity,
};
use kw_transport::{DEFAULT_MAX_MESSAGE_BYTES, Reassembler, decode_frame, encode_frame, fragment};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

const NOW: i64 = 1_800_000_000;
/// The smaller suite, because it is faster.
const SUITE: Suite = Suite::MlDsa65Ed25519;

fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

/// The recovery keys of these devices are never used.
struct NoRecovery;

impl RecoverySink for NoRecovery {
    fn check(&self, _: &Path) -> Result<(), KernelError> {
        Ok(())
    }
    fn store(&self, _: &IdentityChain, _: &SecretKey) -> Result<(), KernelError> {
        Ok(())
    }
}

/// An issuer or witness outside any device.
fn identity() -> KeyChange {
    new_identity(BindingRole::Device, SUITE, None, NOW, &Policy::builtin()).unwrap()
}

fn records(identity: &KeyChange) -> Vec<u8> {
    let records: Vec<_> = identity
        .chain
        .records()
        .iter()
        .map(|checked| checked.record().clone())
        .collect();
    IdentityRecordsFile::encode(identity.chain.identity_id(), &records).unwrap()
}

fn capability(issuer: &KeyChange, policy: Digest) -> CapabilityEnvelope {
    let mut envelope = CapabilityEnvelope {
        protocol: CAPABILITY_PROTOCOL.to_owned(),
        version: PROTOCOL_VERSION.to_owned(),
        envelope_id: new_uuid_v4().unwrap(),
        source: CapabilitySource {
            system: SourceSystem::Test,
            contract_version: "aw001-test".to_owned(),
            record_digest: Digest::of_bytes(b"upstream"),
            assurance: SourceAssurance::NotEstablished,
        },
        authority: CapabilityAuthority {
            issuer_id: issuer.chain.identity_id().clone(),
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
        signature: SignatureBlock::unsigned(issuer.signer().clone()),
    };
    sign_capability(&mut envelope, &issuer.signing, &Policy::builtin()).unwrap();
    envelope
}

fn device(dir: &Path, issuer: &KeyChange, policy: Digest, witness: &KeyChange) -> Device {
    let options = DeviceOptions {
        name: "koinod".to_owned(),
        suite: SUITE,
    };
    let clock = Arc::new(FixedClock::new(NOW));
    let mut device = Device::create(dir, &NoRecovery, clock, &options).unwrap();
    device
        .add_trusted_issuer(
            issuer.chain.identity_id().as_str(),
            &records(issuer),
            IssuerTerms {
                label: "issuer".to_owned(),
                accepted_policy_digests: vec![policy.to_prefixed_hex()],
                accept_classical_provenance: false,
                accept_unestablished_provenance: true,
                valid_from_unix: None,
                valid_until_unix: None,
            },
        )
        .unwrap();
    device
        .add_peer(
            witness.chain.identity_id().as_str(),
            &records(witness),
            "witness",
            &[PeerRole::Witness],
        )
        .unwrap();
    device.record_time_anchor("integration", NOW, 0).unwrap();
    device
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

#[test]
fn bundle_travels_over_kw003_frames_and_reconciles() {
    let dir = TempDir::new().unwrap();
    let (issuer, witness) = (identity(), identity());
    let policy = Digest::of_bytes(b"policy");
    let mut station = device(&dir.path().join("station"), &issuer, policy, &witness);
    station
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let mut coordinator = device(&dir.path().join("coordinator"), &issuer, policy, &witness);
    let envelope = capability(&issuer, policy);
    let cap = station
        .import_capability(&serde_json::to_vec(&envelope).unwrap())
        .unwrap();
    assert_eq!(cap.outcome, kw_kernel::AdmissionOutcome::Admitted);

    let proposal = station
        .prepare_delivery(DeliveryRequest {
            capability_digest: cap.capability.content_digest.clone(),
            item_id: "food-1".to_owned(),
            quantity: 2,
            evidence_digest: Digest::of_bytes(b"photo"),
            evidence_kind: EvidenceKind::DeliveryAttestation,
            witness_identity_ids: vec![witness.chain.identity_id().to_string()],
        })
        .unwrap();
    let draft = serde_json::to_vec(&proposal.receipt_draft).unwrap();
    let value = ReceiptDraft::parse(&draft)
        .unwrap()
        .sign_witness(
            witness.chain.identity_id(),
            &witness.signing,
            &Policy::builtin(),
        )
        .unwrap();
    let signature = SignatureBlock {
        signer: witness.signer().clone(),
        value,
    };
    let receipt = station
        .commit_delivery(&proposal.proposal_id, vec![signature])
        .unwrap();
    assert_eq!(receipt.verified_witness_count, 1);
    assert_eq!(receipt.quantity, 2);

    // Offline carrier: sender -> frames -> bytes -> receiver.
    let exported = station.export_receipt_bundle(None).unwrap();
    assert!(exported.identity_files.is_empty(), "all of it fits");
    let bundle = exported.bundle_json;
    let wire = transport_bytes(bundle.as_bytes());
    let received = reassemble_bytes(&wire);
    assert_eq!(received, bundle.as_bytes());
    assert_eq!(received.len(), bundle.len());
    // The bundle was much larger than one 220-byte frame, so fragmentation was
    // exercised.
    let frame_count: Vec<String> = serde_json::from_slice(&wire).unwrap();
    assert!(frame_count.len() > 1);

    coordinator
        .add_peer(
            station.identity_id(),
            &station.export_own_identity().unwrap()[0],
            "station",
            &[PeerRole::Executor],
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
