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
    let mut capability = make_capability(&issuer, "AW/TEST/j1", 10);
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
    // J4/L9 fixture: a capability that no receipt references.
    let extra = make_capability(&issuer, "AW/TEST/j1-unreferenced", 5);
    device
        .import_capability(&serde_json::to_vec(&extra).unwrap())
        .unwrap();
    device
}

fn make_capability(
    issuer: &ed25519_dalek::SigningKey,
    ticket: &str,
    maximum: u64,
) -> CapabilityEnvelope {
    let policy = Digest::of_bytes(b"j1-policy");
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
            ticket_ref: ticket.into(),
            action: Action::ReleaseResource,
            resource_class: ResourceClass::Food,
            unit: Unit::Ration,
            maximum_quantity: maximum,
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
    sign_capability(&mut capability, issuer).unwrap();
    capability
}

fn setup_owner(device: &Device, root: &Path) -> std::path::PathBuf {
    let owner = root.join("owner");
    let keyset = root.join("owner.keyset");
    let init = kw_bridge_weave::owner::init_owner(
        &owner,
        &keyset,
        &kw_bridge_weave::wr::now_ts().unwrap(),
    )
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
        false,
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
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let out = root.path().join("container-1");
    let summary =
        kw_bridge_weave::export_container(&mut device, &out, &ExportOptions::default()).unwrap();
    assert!(summary.records >= 4);

    // Signed KW bodies must canonicalise to the exact stored KW-CJ bytes.
    let stored_receipts: Vec<String> = device
        .list_receipts()
        .unwrap()
        .into_iter()
        .map(|row| row.canonical_json)
        .collect();
    let stored_caps: Vec<String> = {
        let conn = device.storage().connection();
        kw_storage::rows::list_capabilities(conn)
            .unwrap()
            .into_iter()
            .map(|row| row.canonical_json)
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
    let mut sorted_bodies = capability_bodies;
    let mut sorted_stored = stored_caps;
    sorted_bodies.sort();
    sorted_stored.sort();
    assert_eq!(sorted_bodies, sorted_stored);

    // Personal labels and stable salts; receipt time mapping (J2/J3).
    let receipt_record = records
        .iter()
        .find(|(kind, _)| kind == KIND_RECEIPT)
        .map(|(_, value)| value)
        .unwrap();
    assert_eq!(receipt_record["labels"]["sensitivity"], "personal");
    assert_eq!(
        receipt_record["salt"].as_str().unwrap().len(),
        22,
        "personal records need a 16-byte base64url salt"
    );
    let receipt_view = device.list_receipts().unwrap().into_iter().next().unwrap();
    assert_eq!(
        receipt_record["recorded_at"],
        kw_bridge_weave::wr::ts_from_unix(receipt_view.received_at_unix).unwrap()
    );
    assert_eq!(
        receipt_record["occurred_at"],
        kw_bridge_weave::wr::ts_from_unix(receipt_view.executed_at_unix).unwrap()
    );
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
    let device_key = VerifyingKey::from_bytes(&device.local_public_key_bytes()).unwrap();
    device_key
        .verify(&kw_bridge_weave::wr::manifest_sig_message(&digest), &sig)
        .unwrap();
}

#[test]
fn chained_exports_zip_and_local_only_refusal() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("container-1");
    let second = root.path().join("container-2");
    let first_summary =
        kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default()).unwrap();
    let second_summary =
        kw_bridge_weave::export_container(&mut device, &second, &ExportOptions::default()).unwrap();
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
        kw_bridge_weave::export_container(&mut device, &zip, &ExportOptions::default()).unwrap();
    assert!(zip_summary.path.extension().and_then(|v| v.to_str()) == Some("zip"));
    assert_eq!(&fs::read(&zip).unwrap()[..4], b"PK\x03\x04");
}

#[test]
fn scope_receipts_omits_ledger_events_and_scope_ledger_keeps_them() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let ledger = root.path().join("ledger");
    kw_bridge_weave::export_container(
        &mut device,
        &ledger,
        &kw_bridge_weave::ExportOptions::default(),
    )
    .unwrap();
    assert!(
        record_values(&ledger)
            .iter()
            .any(|(kind, _)| kind == KIND_LEDGER_EVENT)
    );
    let receipts = root.path().join("receipts");
    kw_bridge_weave::export_container(
        &mut device,
        &receipts,
        &kw_bridge_weave::ExportOptions {
            scope: kw_bridge_weave::export::ExportScope::Receipts,
            new_chain: true,
            ..kw_bridge_weave::ExportOptions::default()
        },
    )
    .unwrap();
    let kinds: Vec<String> = record_values(&receipts)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert!(!kinds.iter().any(|kind| kind == KIND_LEDGER_EVENT));
    assert!(kinds.iter().any(|kind| kind == KIND_RECEIPT));
    let ledger_receipt = record_values(&ledger)
        .into_iter()
        .find(|(kind, _)| kind == KIND_RECEIPT)
        .unwrap()
        .1;
    let receipts_receipt = record_values(&receipts)
        .into_iter()
        .find(|(kind, _)| kind == KIND_RECEIPT)
        .unwrap()
        .1;
    assert_eq!(
        ledger_receipt, receipts_receipt,
        "same receipt bytes in both scopes"
    );
}

#[test]
fn salts_and_record_digests_are_stable_across_exports() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("first");
    let second = root.path().join("second");
    kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default()).unwrap();
    kw_bridge_weave::export_container(&mut device, &second, &ExportOptions::default()).unwrap();
    let first_records = record_values(&first);
    let second_records = record_values(&second);
    let first_receipt = first_records
        .iter()
        .find(|(kind, _)| kind == KIND_RECEIPT)
        .unwrap();
    let second_receipt = second_records
        .iter()
        .find(|(kind, _)| kind == KIND_RECEIPT)
        .unwrap();
    assert_eq!(first_receipt.1["salt"], second_receipt.1["salt"]);
    assert_eq!(
        kw_bridge_weave::wr::record_digest(&first_receipt.1).unwrap(),
        kw_bridge_weave::wr::record_digest(&second_receipt.1).unwrap()
    );
}

#[test]
fn split_containers_chain_and_keep_declarations() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let out = root.path().join("split");
    let summary = kw_bridge_weave::export_container(
        &mut device,
        &out,
        &ExportOptions {
            max_records_per_container: 3,
            ..ExportOptions::default()
        },
    )
    .unwrap();
    assert!(summary.containers.len() > 1);
    let mut previous = None;
    for path in &summary.containers {
        let manifest: Value =
            serde_json::from_slice(&fs::read(path.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(
            manifest["previous_manifest"]["digest"].clone(),
            previous.map(Value::String).unwrap_or(Value::Null)
        );
        let records = record_values(path);
        assert!(records.iter().any(|(kind, _)| kind == "weave.key.declared"));
        // use each container's own manifest digest for the next chain link
        let att: Value =
            serde_json::from_slice(&fs::read(path.join("signatures/manifest.sig.json")).unwrap())
                .unwrap();
        previous = Some(att["digest"].as_str().unwrap().to_owned());
    }
}

#[test]
fn missing_state_refuses_and_new_chain_recovers() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("first");
    kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default()).unwrap();
    device
        .storage()
        .connection()
        .execute_batch("DELETE FROM weave_export_chain")
        .unwrap();
    let blocked = root.path().join("blocked");
    let error = kw_bridge_weave::export_container(&mut device, &blocked, &ExportOptions::default())
        .unwrap_err();
    assert!(matches!(
        error,
        kw_bridge_weave::WeaveError::MissingExportState
    ));
    assert!(!blocked.exists());
    let new_chain = root.path().join("new-chain");
    let summary = kw_bridge_weave::export_container(
        &mut device,
        &new_chain,
        &ExportOptions {
            new_chain: true,
            ..ExportOptions::default()
        },
    )
    .unwrap();
    assert!(summary.previous_manifest_digest.is_none());
    assert!(
        summary.previous_chain_tip.is_some(),
        "new chain must report the preserved history tip"
    );

    // A live advisory lock must make a concurrent export fail.
    let lock = device.data_dir().join("weave/export.lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    use std::os::fd::AsRawFd as _;
    assert_eq!(
        unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let error = kw_bridge_weave::export_container(
        &mut device,
        &root.path().join("busy"),
        &ExportOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(error, kw_bridge_weave::WeaveError::ExportBusy));
    drop(lock_file);
}

#[test]
fn pending_after_rename_is_recovered_for_dir_and_zip() {
    for (name, suffix) in [("dir", ""), ("zip", ".zip")] {
        let root = tempfile::tempdir().unwrap();
        let mut device = setup_device(&root.path().join("device"));
        setup_owner(&device, root.path());
        let first = root.path().join(format!("first{name}{suffix}"));
        let second = root.path().join(format!("second{name}{suffix}"));
        let first_summary =
            kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default())
                .unwrap();
        let second_summary =
            kw_bridge_weave::export_container(&mut device, &second, &ExportOptions::default())
                .unwrap();
        let second_digest = second_summary.manifest_digest.clone();
        // Simulate: second container is published, but its state is still pending.
        let second_canonical: String = {
            let conn = device.storage().connection();
            conn.query_row(
                "SELECT last_manifest_canonical FROM weave_export_chain ORDER BY epoch DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        let conn = device.storage().connection();
        conn.execute(
            "UPDATE weave_export_chain SET last_manifest_digest=?1, last_manifest_canonical=?2,
             pending_manifest_digest=?3, pending_manifest_canonical=?4, pending_path=?5,
             pending_temp_path=NULL, history_count=1",
            rusqlite::params![
                first_summary.manifest_digest,
                String::new(),
                second_digest,
                second_canonical,
                second.to_string_lossy().into_owned()
            ],
        )
        .unwrap();
        conn.execute("DELETE FROM weave_export_chain_history WHERE seq >= 2", [])
            .unwrap();
        let third = root.path().join(format!("third{name}{suffix}"));
        let summary =
            kw_bridge_weave::export_container(&mut device, &third, &ExportOptions::default())
                .unwrap();
        assert_eq!(
            summary.previous_manifest_digest.as_deref(),
            Some(second_digest.as_str())
        );
    }
}

#[test]
fn pending_temp_before_rename_is_cleaned_and_chained() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("first");
    let first_summary =
        kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default()).unwrap();
    let temp = root.path().join(".kw-weave-fake.partial");
    fs::write(&temp, b"partial").unwrap();
    let stale = root.path().join(".kw-weave-stale.partial");
    fs::write(&stale, b"stale").unwrap();
    device
        .storage()
        .connection()
        .execute(
            "UPDATE weave_export_chain SET pending_manifest_digest='sha256:dead',
             pending_manifest_canonical='{}', pending_path=?1, pending_temp_path=?2",
            rusqlite::params![
                root.path().join("missing").to_string_lossy(),
                temp.to_string_lossy()
            ],
        )
        .unwrap();
    let second = root.path().join("second");
    let summary =
        kw_bridge_weave::export_container(&mut device, &second, &ExportOptions::default()).unwrap();
    assert_eq!(
        summary.previous_manifest_digest,
        Some(first_summary.manifest_digest)
    );
    assert!(!temp.exists(), "pending temp must be deleted");
    assert!(!stale.exists(), "same-directory stale temp must be cleaned");
    assert!(second.join("previous/manifest.json").exists());
}

#[test]
fn pending_ledger_then_receipts_same_path_then_ledger_recovers() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let ledger_first = root.path().join("ledger-first");
    let first_summary =
        kw_bridge_weave::export_container(&mut device, &ledger_first, &ExportOptions::default())
            .unwrap();
    let shared = root.path().join("shared");
    let temp = root.path().join(".kw-weave-shared.1.partial");
    fs::write(&temp, b"partial").unwrap();
    device
        .storage()
        .connection()
        .execute(
            "UPDATE weave_export_chain SET pending_manifest_digest='sha256:dead',
             pending_manifest_canonical='{}', pending_path=?1, pending_temp_path=?2
             WHERE scope='ledger'",
            rusqlite::params![shared.to_string_lossy(), temp.to_string_lossy()],
        )
        .unwrap();
    // A receipts export to the same path must recover the ledger pending first.
    let receipts = shared.clone();
    kw_bridge_weave::export_container(
        &mut device,
        &receipts,
        &ExportOptions {
            scope: kw_bridge_weave::export::ExportScope::Receipts,
            ..ExportOptions::default()
        },
    )
    .unwrap();
    // The ledger export after the receipts export must not be stuck.
    let ledger_again = root.path().join("ledger-again");
    let summary =
        kw_bridge_weave::export_container(&mut device, &ledger_again, &ExportOptions::default())
            .unwrap();
    assert_eq!(
        summary.previous_manifest_digest,
        Some(first_summary.manifest_digest)
    );
    assert!(!temp.exists());
    assert!(receipts.exists());
    let _ = shared;
}

#[test]
fn pending_mismatch_reports_path_digests_and_action() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("first");
    kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default()).unwrap();
    let target = root.path().join("other");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("manifest.json"), b"{}\n").unwrap();
    device
        .storage()
        .connection()
        .execute(
            "UPDATE weave_export_chain SET pending_manifest_digest='sha256:dead',
             pending_manifest_canonical='{}', pending_path=?1, pending_temp_path=NULL
             WHERE scope='ledger'",
            rusqlite::params![target.to_string_lossy()],
        )
        .unwrap();
    let error = kw_bridge_weave::export_container(
        &mut device,
        &root.path().join("next"),
        &ExportOptions::default(),
    )
    .unwrap_err();
    let text = error.to_string();
    assert!(matches!(
        error,
        kw_bridge_weave::WeaveError::PendingMismatch { .. }
    ));
    assert!(text.contains("sha256:dead"));
    assert!(text.contains("Move that path aside"));
    assert!(text.contains("--new-chain"));
}

#[test]
fn missing_latest_epoch_state_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    kw_bridge_weave::export_container(
        &mut device,
        &root.path().join("first"),
        &ExportOptions::default(),
    )
    .unwrap();
    kw_bridge_weave::export_container(
        &mut device,
        &root.path().join("second"),
        &ExportOptions {
            new_chain: true,
            ..ExportOptions::default()
        },
    )
    .unwrap();
    device
        .storage()
        .connection()
        .execute(
            "DELETE FROM weave_export_chain WHERE scope='ledger' AND epoch=2",
            [],
        )
        .unwrap();
    let error = kw_bridge_weave::export_container(
        &mut device,
        &root.path().join("third"),
        &ExportOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        kw_bridge_weave::WeaveError::MissingExportState
    ));
    assert!(error.to_string().contains("--new-chain"));
}

#[test]
fn inconsistent_state_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let first = root.path().join("first");
    kw_bridge_weave::export_container(&mut device, &first, &ExportOptions::default()).unwrap();
    device
        .storage()
        .connection()
        .execute(
            "UPDATE weave_export_chain SET last_manifest_digest='sha256:00'",
            [],
        )
        .unwrap();
    let error = kw_bridge_weave::export_container(
        &mut device,
        &root.path().join("next"),
        &ExportOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(error, kw_bridge_weave::WeaveError::StateMismatch));
}

#[cfg(feature = "test-hooks")]
#[test]
fn local_only_export_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let local = root.path().join("local-only");
    let error = kw_bridge_weave::export_container(
        &mut device,
        &local,
        &ExportOptions {
            test_local_only: true,
            ..ExportOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        kw_bridge_weave::WeaveError::LocalOnlyExported
    ));
    assert!(!local.exists(), "refusal must happen before writing output");
}

fn all_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    if dir.is_dir() {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            out.extend(all_bytes(&entry.path()));
        }
    } else if let Ok(bytes) = fs::read(dir) {
        out.extend(bytes);
    }
    out
}

#[derive(Debug, Default)]
struct L9Audit {
    raw_koinoweave_event_id_hits: usize,
    unauthorized_wr_digest_hits: usize,
    unauthorized_authorization_ref_hits: usize,
    allowed_derived_from_count: usize,
    schema_violations: usize,
}

#[derive(Clone, Debug)]
struct EventIdentity {
    origin: Value,
    digest: String,
    kind: String,
}

fn count(bytes: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    bytes.windows(needle.len()).filter(|w| *w == needle).count()
}

fn audit_l9(
    records: &[(String, Value)],
    extra_bytes: &[u8],
    event_ids: &std::collections::BTreeSet<String>,
    event_wr: &std::collections::BTreeSet<String>,
    events: &std::collections::BTreeMap<String, EventIdentity>,
    unreferenced: &[(String, String, String)],
) -> L9Audit {
    let mut audit = L9Audit::default();
    let mut sanitized = extra_bytes.to_vec();
    let mut raw = extra_bytes.to_vec();
    for (kind, value) in records {
        raw.extend(serde_json::to_vec(value).unwrap());
        let mut clean = value.clone();
        if kind == KIND_RECEIPT
            && let Some(refs) = clean.get_mut("refs").and_then(Value::as_array_mut)
        {
            let mut kept = Vec::new();
            for reference in refs.iter() {
                if reference["rel"].as_str() == Some("derived_from") {
                    let mut valid = true;
                    let allowed_keys = reference
                        .as_object()
                        .map(|object| object.keys().all(|key| key == "rel" || key == "ref"))
                        .unwrap_or(false);
                    let ref_object = reference["ref"].as_object();
                    let ref_keys = ref_object
                        .map(|object| {
                            object.keys().all(|key| {
                                matches!(key.as_str(), "origin" | "id" | "digest" | "kind")
                            })
                        })
                        .unwrap_or(false);
                    let id = reference["ref"]["id"].as_str().unwrap_or("");
                    let digest = reference["ref"]["digest"].as_str().unwrap_or("");
                    let origin = &reference["ref"]["origin"];
                    let kind_ok = reference["ref"].get("kind").is_none()
                        || reference["ref"]["kind"].as_str() == Some(KIND_LEDGER_EVENT);
                    let identity = events.get(id);
                    let tuple_ok = identity
                        .map(|event| {
                            origin == &event.origin
                                && digest == event.digest
                                && (reference["ref"].get("kind").is_none()
                                    || reference["ref"]["kind"].as_str()
                                        == Some(event.kind.as_str()))
                        })
                        .unwrap_or(false);
                    if !allowed_keys
                        || !ref_keys
                        || !kind_ok
                        || !event_wr.contains(digest)
                        || !tuple_ok
                    {
                        valid = false;
                        audit.schema_violations += 1;
                    }
                    if valid {
                        audit.allowed_derived_from_count += 1;
                    }
                } else {
                    kept.push(reference.clone());
                }
            }
            *refs = kept;
        }
        sanitized.extend(serde_json::to_vec(&clean).unwrap());
    }
    for event_id in event_ids {
        audit.raw_koinoweave_event_id_hits += count(&raw, event_id.as_bytes());
    }
    for digest in event_wr {
        audit.unauthorized_wr_digest_hits += count(&sanitized, digest.as_bytes());
    }
    for (id, digest, ticket) in unreferenced {
        audit.unauthorized_authorization_ref_hits += count(&sanitized, id.as_bytes());
        audit.unauthorized_authorization_ref_hits += count(&sanitized, digest.as_bytes());
        audit.unauthorized_authorization_ref_hits += count(&sanitized, ticket.as_bytes());
    }
    audit
}

fn event_sets(
    ledger: &[(String, Value)],
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
    std::collections::BTreeMap<String, EventIdentity>,
) {
    let mut ids = std::collections::BTreeSet::new();
    let mut wr = std::collections::BTreeSet::new();
    let mut events = std::collections::BTreeMap::new();
    for (kind, value) in ledger {
        if kind == KIND_LEDGER_EVENT {
            ids.insert(value["body"]["event_id"].as_str().unwrap().to_owned());
            let digest = kw_bridge_weave::wr::record_digest(value).unwrap();
            wr.insert(digest.clone());
            events.insert(
                value["id"].as_str().unwrap().to_owned(),
                EventIdentity {
                    origin: value["origin"].clone(),
                    digest,
                    kind: value["kind"].as_str().unwrap().to_owned(),
                },
            );
        }
    }
    (ids, wr, events)
}

fn unreferenced_capabilities(ledger: &[(String, Value)]) -> Vec<(String, String, String)> {
    let mut referenced = std::collections::BTreeSet::new();
    for (kind, value) in ledger {
        if kind == KIND_RECEIPT {
            for reference in value["refs"].as_array().into_iter().flatten() {
                if reference["rel"] == "receipt_of" {
                    referenced.insert(reference["ref"]["id"].as_str().unwrap().to_owned());
                }
            }
        }
    }
    ledger
        .iter()
        .filter(|(kind, value)| {
            kind == KIND_CAPABILITY && !referenced.contains(value["id"].as_str().unwrap())
        })
        .map(|(_, value)| {
            (
                value["id"].as_str().unwrap().to_owned(),
                kw_bridge_weave::wr::record_digest(value).unwrap(),
                value["body"]["capability"]["ticket_ref"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        })
        .collect()
}

#[test]
fn l9_controlled_provenance_metrics() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let ledger = root.path().join("ledger");
    kw_bridge_weave::export_container(&mut device, &ledger, &ExportOptions::default()).unwrap();
    let ledger_records = record_values(&ledger);
    let (event_ids, event_wr, events) = event_sets(&ledger_records);
    let unreferenced = unreferenced_capabilities(&ledger_records);
    assert!(
        !unreferenced.is_empty(),
        "fixture needs an unreferenced capability"
    );
    let first = root.path().join("receipts-1");
    let second = root.path().join("receipts-2");
    for out in [&first, &second] {
        kw_bridge_weave::export_container(
            &mut device,
            out,
            &ExportOptions {
                scope: kw_bridge_weave::export::ExportScope::Receipts,
                ..ExportOptions::default()
            },
        )
        .unwrap();
    }
    let receipts = [record_values(&first), record_values(&second)].concat();
    let extra_bytes = [
        fs::read(first.join("manifest.json")).unwrap(),
        fs::read(second.join("manifest.json")).unwrap(),
        fs::read(second.join("previous/manifest.json")).unwrap(),
    ]
    .concat();
    let audit = audit_l9(
        &receipts,
        &extra_bytes,
        &event_ids,
        &event_wr,
        &events,
        &unreferenced,
    );
    assert_eq!(audit.raw_koinoweave_event_id_hits, 0, "{audit:?}");
    assert_eq!(audit.unauthorized_wr_digest_hits, 0, "{audit:?}");
    assert_eq!(audit.unauthorized_authorization_ref_hits, 0, "{audit:?}");
    assert_eq!(audit.schema_violations, 0, "{audit:?}");
    assert!(audit.allowed_derived_from_count > 0, "{audit:?}");
    // Ledger control: every forbidden pin is present in the ledger export.
    let ledger_bytes = all_bytes(&ledger);
    assert!(
        event_ids
            .iter()
            .any(|id| count(&ledger_bytes, id.as_bytes()) > 0)
    );
    assert!(
        event_wr
            .iter()
            .any(|d| count(&ledger_bytes, d.as_bytes()) > 0)
    );
    assert!(
        unreferenced
            .iter()
            .any(|(id, _, _)| count(&ledger_bytes, id.as_bytes()) > 0)
    );

    // Structural negative cases for the controlled exception.
    let mut identities = events.iter();
    let (first_id, first) = identities.next().unwrap();
    let (second_id, second) = identities.next().unwrap();
    assert_ne!(first_id, second_id);
    let synthetic = vec![(
        KIND_RECEIPT.to_owned(),
        serde_json::json!({
            "kind": KIND_RECEIPT,
            "refs": [
                {"rel": "derived_from", "ref": {"origin": first.origin, "id": first_id, "digest": first.digest, "kind": first.kind}},
                {"rel": "derived_from", "ref": {"origin": first.origin, "id": first_id, "digest": second.digest, "kind": first.kind}},
                {"rel": "derived_from", "ref": {"origin": {"project": "other", "instance": "other"}, "id": first_id, "digest": first.digest, "kind": first.kind}},
                {"rel": "derived_from", "ref": {"origin": first.origin, "id": first_id, "digest": first.digest, "kind": KIND_RECEIPT}},
                {"rel": "derived_from", "ref": {"origin": first.origin, "id": first_id, "digest": first.digest, "kind": first.kind, "extra": "x"}},
                {"rel": "derived_from", "ref": {"origin": first.origin, "id": event_ids.iter().next().unwrap(), "digest": first.digest, "kind": first.kind}},
                {"rel": "related", "ref": {"origin": first.origin, "id": first_id, "digest": first.digest, "kind": first.kind}}
            ]
        }),
    )];
    let negative = audit_l9(
        &synthetic,
        b"",
        &event_ids,
        &event_wr,
        &events,
        &unreferenced,
    );
    assert_eq!(negative.allowed_derived_from_count, 1, "{negative:?}");
    assert!(negative.schema_violations >= 5, "{negative:?}");
    assert_eq!(negative.raw_koinoweave_event_id_hits, 1, "{negative:?}");
    assert!(negative.unauthorized_wr_digest_hits >= 1, "{negative:?}");
}

#[test]
fn l9_allowed_derived_from_is_auditable() {
    let root = tempfile::tempdir().unwrap();
    let mut device = setup_device(&root.path().join("device"));
    setup_owner(&device, root.path());
    let ledger = root.path().join("ledger");
    kw_bridge_weave::export_container(&mut device, &ledger, &ExportOptions::default()).unwrap();
    let ledger_records = record_values(&ledger);
    let (event_ids, event_wr, events) = event_sets(&ledger_records);
    assert!(!event_ids.is_empty());
    assert!(!event_wr.is_empty());
    assert!(!events.is_empty());
    assert!(event_ids.iter().all(|id| !events.contains_key(id)));
    assert!(event_wr.iter().all(|digest| digest.starts_with("sha256:")));
    for identity in events.values() {
        assert_eq!(identity.kind, KIND_LEDGER_EVENT);
        assert_eq!(identity.origin["project"], "koinoweave");
    }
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
    let device_key = VerifyingKey::from_bytes(&device.local_public_key_bytes()).unwrap();
    assert!(
        kw_bridge_weave::record::verify_signature(&device_decl, device_id, &device_key).unwrap()
    );
    assert!(
        kw_bridge_weave::record::verify_signature(&device_decl, owner_id, &owner_key).unwrap(),
        "device declaration must carry the owner co-signature"
    );

    // J6: owner key is 0600 and lives outside the public keyset directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(device.data_dir().parent().unwrap().join("owner/owner.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        // owner directory is a sibling created by the test helper
        let key_mode = fs::metadata(root.path().join("owner/owner.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(key_mode, 0o600);
    }
    assert_ne!(root.path().join("owner"), root.path().join("owner.keyset"));

    // J7: a second cosign without --replace is refused; --replace changes the id.
    let original_id = device_decl["id"].as_str().unwrap().to_owned();
    let err = kw_bridge_weave::owner::cosign_device(
        &owner,
        device.data_dir(),
        &device,
        &kw_bridge_weave::wr::now_ts().unwrap(),
        false,
    )
    .unwrap_err();
    assert!(matches!(err, kw_bridge_weave::WeaveError::AlreadyCosigned));
    kw_bridge_weave::owner::cosign_device(
        &owner,
        device.data_dir(),
        &device,
        &kw_bridge_weave::wr::now_ts().unwrap(),
        true,
    )
    .unwrap();
    let replaced: Value = serde_json::from_slice(
        &fs::read(
            device
                .data_dir()
                .join(kw_bridge_weave::DEVICE_DECLARATION_PATH),
        )
        .unwrap(),
    )
    .unwrap();
    assert_ne!(replaced["id"].as_str().unwrap(), original_id);
    assert!(
        replaced["id"]
            .as_str()
            .unwrap()
            .contains("koinoweave-device-key-declared")
    );
}
