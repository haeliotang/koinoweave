// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! J1a round-trip and byte-fidelity tests for the weave-record/1 exporter.

use base64::Engine as _;
use ed25519_dalek::{Verifier as _, VerifyingKey};
use kw_bridge_weave::{ExportOptions, KIND_CAPABILITY, KIND_LEDGER_EVENT, KIND_RECEIPT};
use kw_contract::{
    Action, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope, CapabilityGrant,
    CapabilitySignature, CapabilitySource, Digest, EvidenceKind, ResourceClass, SourceSystem,
    TimePolicy, Timestamp, Unit, public_key_hex, sign_capability,
};
use kw_kernel::{DeliveryRequest, Device, FixedClock};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

fn setup_device(path: &Path) -> Device {
    let mut device = Device::open_with_clock(path, Arc::new(FixedClock::new(NOW))).unwrap();
    let issuer = ed25519_dalek::SigningKey::from_bytes(&[41u8; 32]);
    let policy = Digest::of_bytes(b"j1-policy");
    device
        .add_trusted_issuer(
            "j1-issuer",
            "j1-issuer-key",
            &public_key_hex(&issuer),
            vec![policy.to_prefixed_hex()],
            None,
            None,
        )
        .unwrap();
    device.record_time_anchor("j1", NOW, 0).unwrap();
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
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
            issuer_id: "j1-issuer".into(),
            key_id: "j1-issuer-key".into(),
            policy_digest: policy,
            authorization_digest: Digest::of_bytes(b"a"),
        },
        capability: CapabilityGrant {
            ticket_ref: "AW/TEST/j1".into(),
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
    let bytes = serde_json::to_vec(&capability).unwrap();
    device.import_capability(&bytes).unwrap();
    let digest = capability.digest().unwrap().to_prefixed_hex();
    let proposal = device
        .prepare_delivery(DeliveryRequest {
            capability_digest: digest,
            item_id: "food-1".into(),
            quantity: 2,
            evidence_digest: Digest::of_bytes(b"evidence"),
            evidence_kind: EvidenceKind::DeliveryAttestation,
            witness_key_ids: vec![],
        })
        .unwrap();
    device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    device
}

fn setup_owner(device: &Device, root: &Path) -> std::path::PathBuf {
    let owner = root.join("owner");
    let init = kw_bridge_weave::owner::init_owner(&owner, &kw_bridge_weave::wr::now_ts().unwrap())
        .unwrap();
    assert_eq!(init.owner_key_id, {
        let bytes = fs::read(&init.owner_key_path).unwrap();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        kw_bridge_weave::wr::key_id(&key.verifying_key().to_bytes())
    });
    kw_bridge_weave::owner::cosign_device(
        &owner,
        device.data_dir(),
        device,
        &kw_bridge_weave::wr::now_ts().unwrap(),
    )
    .unwrap();
    owner
}

fn record_values(container: &Path) -> Vec<(String, Value)> {
    let manifest: Value =
        serde_json::from_slice(&fs::read(container.join("manifest.json")).unwrap()).unwrap();
    manifest["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let digest = entry["digest"]
                .as_str()
                .unwrap()
                .strip_prefix("sha256:")
                .unwrap();
            let value: Value = serde_json::from_slice(
                &fs::read(container.join("records").join(format!("{digest}.json"))).unwrap(),
            )
            .unwrap();
            (entry["kind"].as_str().unwrap().to_owned(), value)
        })
        .collect()
}

#[test]
fn export_preserves_signed_bytes_and_event_chain() {
    let root = tempfile::tempdir().unwrap();
    let device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let out = root.path().join("container-1");
    let summary =
        kw_bridge_weave::export_container(&device, &out, &ExportOptions::default()).unwrap();
    assert!(summary.records >= 4);

    // Signed KW bodies must canonicalise to the exact stored KW-CJ bytes.
    let stored_receipts: Vec<String> = device
        .list_receipts()
        .unwrap()
        .into_iter()
        .map(|row| row.canonical_json)
        .collect();
    let stored_caps: Vec<String> = {
        let snapshot = device.audit_snapshot().unwrap();
        snapshot
            .capabilities
            .iter()
            .map(|value| kw_contract::canonicalize(value).unwrap())
            .collect()
    };
    let records = record_values(&out);
    let mut receipt_bodies = Vec::new();
    let mut capability_bodies = Vec::new();
    let mut events = Vec::new();
    for (kind, value) in &records {
        match kind.as_str() {
            KIND_RECEIPT => {
                let body = &value["body"];
                assert!(body.is_object(), "receipt body must be an object");
                receipt_bodies.push(kw_contract::canonicalize(body).unwrap());
            }
            KIND_CAPABILITY => {
                let body = &value["body"];
                assert!(body.is_object(), "capability body must be an object");
                capability_bodies.push(kw_contract::canonicalize(body).unwrap());
            }
            KIND_LEDGER_EVENT => {
                let body = &value["body"];
                assert!(body["payload_json"].is_string());
                events.push(kw_ledger::EventRecord {
                    seq: body["seq"].as_u64().unwrap(),
                    event_id: body["event_id"].as_str().unwrap().to_owned(),
                    prev_hash: body["prev_hash"].as_str().unwrap().to_owned(),
                    kind: body["ledger_kind"].as_str().unwrap().to_owned(),
                    payload_json: body["payload_json"].as_str().unwrap().to_owned(),
                    created_at_unix: body["created_at_unix"].as_i64().unwrap(),
                    hash: body["event_hash"].as_str().unwrap().to_owned(),
                });
            }
            _ => {}
        }
    }
    assert_eq!(receipt_bodies, stored_receipts);
    assert_eq!(capability_bodies, stored_caps);
    events.sort_by_key(|event| event.seq);
    kw_ledger::verify_chain(&events).expect("exported events must recompute the KW ledger chain");

    // Manifest signature verifies with the device key.
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let manifest_bytes = {
        let mut bytes = kw_contract::canonicalize(&manifest).unwrap().into_bytes();
        bytes.push(b'\n');
        bytes
    };
    let att: Value =
        serde_json::from_slice(&fs::read(out.join("signatures/manifest.sig.json")).unwrap())
            .unwrap();
    let digest = kw_bridge_weave::wr::manifest_digest(&manifest_bytes[..manifest_bytes.len() - 1]);
    assert_eq!(att["digest"], digest);
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(att["signatures"][0]["value"].as_str().unwrap())
        .unwrap();
    let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
    let device_key = VerifyingKey::from_bytes(&device.device_public_key_bytes()).unwrap();
    device_key
        .verify(&kw_bridge_weave::wr::manifest_sig_message(&digest), &sig)
        .unwrap();
}

#[test]
fn chained_exports_zip_and_local_only_refusal() {
    let root = tempfile::tempdir().unwrap();
    let device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("container-1");
    let second = root.path().join("container-2");
    let first_summary =
        kw_bridge_weave::export_container(&device, &first, &ExportOptions::default()).unwrap();
    let second_summary =
        kw_bridge_weave::export_container(&device, &second, &ExportOptions::default()).unwrap();
    assert_eq!(
        second_summary.previous_manifest_digest.as_deref(),
        Some(first_summary.manifest_digest.as_str())
    );
    let second_manifest: Value =
        serde_json::from_slice(&fs::read(second.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        second_manifest["previous_manifest"]["digest"],
        first_summary.manifest_digest
    );
    assert!(second.join("previous/manifest.json").exists());

    let zip = root.path().join("container.zip");
    let zip_summary =
        kw_bridge_weave::export_container(&device, &zip, &ExportOptions::default()).unwrap();
    assert!(zip_summary.path.extension().and_then(|v| v.to_str()) == Some("zip"));
    assert_eq!(&fs::read(&zip).unwrap()[..4], b"PK\x03\x04");

    let local = root.path().join("local-only");
    let error = kw_bridge_weave::export_container(
        &device,
        &local,
        &ExportOptions {
            test_local_only: true,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        kw_bridge_weave::WeaveError::LocalOnlyExported
    ));
    assert!(!local.exists(), "refusal must happen before writing output");
}

#[test]
fn owner_and_device_declarations_verify() {
    let root = tempfile::tempdir().unwrap();
    let device = setup_device(&root.path().join("device"));
    let owner = setup_owner(&device, root.path());
    let owner_decl: Value =
        serde_json::from_slice(&fs::read(owner.join("owner.declaration.json")).unwrap()).unwrap();
    let owner_public = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(owner_decl["body"]["public_key"].as_str().unwrap())
        .unwrap();
    let owner_key = VerifyingKey::from_bytes(&owner_public.try_into().unwrap()).unwrap();
    let owner_id = owner_decl["body"]["key"].as_str().unwrap();
    assert!(kw_bridge_weave::record::verify_signature(&owner_decl, owner_id, &owner_key).unwrap());

    let device_decl: Value = serde_json::from_slice(
        &fs::read(
            device
                .data_dir()
                .join(kw_bridge_weave::DEVICE_DECLARATION_PATH),
        )
        .unwrap(),
    )
    .unwrap();
    let device_id = device_decl["body"]["key"].as_str().unwrap();
    let device_key = VerifyingKey::from_bytes(&device.device_public_key_bytes()).unwrap();
    assert!(
        kw_bridge_weave::record::verify_signature(&device_decl, device_id, &device_key).unwrap()
    );
    assert!(
        kw_bridge_weave::record::verify_signature(&device_decl, owner_id, &owner_key).unwrap(),
        "device declaration must carry the owner co-signature"
    );
}
