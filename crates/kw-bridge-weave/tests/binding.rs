// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device's own weave-record key: its binding sidecar, what key changes do to exports, and
//! containers split by size.

mod common;

use common::*;
use kw_bridge_weave::sidecar::{self, BindingStatus};
use kw_bridge_weave::{ExportOptions, WeaveError, export_container, record};
use kw_contract::{BindingRole, BindingSidecar, InteropKeyBinding, RecoverReason, RevokeReason};
use kw_crypto::weave::{WrPublicKey, WrSecretKey};
use kw_crypto::{Status, Suite, Tightening};
use kw_kernel::{Device, RecoverOptions, RotateOptions};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Place {
    root: TempDir,
    device: Device,
    owner: PathBuf,
}

impl Place {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let device = setup_device(&root.path().join("device"));
        let owner = setup_owner(&device, root.path());
        Self {
            root,
            device,
            owner,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn export(&mut self, name: &str) -> Result<PathBuf, WeaveError> {
        let out = self.path(name);
        export_container(&mut self.device, &out, &ExportOptions::default()).map(|s| s.path)
    }

    fn rotate(&mut self) {
        let options = RotateOptions {
            suite: None,
            accept_until_unix: NOW + 86_400,
            newer_records: vec![],
        };
        self.device.rotate_identity(&options, &[]).unwrap();
    }

    fn recover(&mut self, reason: RecoverReason) -> bool {
        let failed = reason == RecoverReason::AlgorithmFailure;
        let options = RecoverOptions {
            reason,
            suite: failed.then_some(Suite::MlDsa87EcdsaP384),
            compromised_epochs: vec![],
            new_recovery_key: false,
            newer_records: vec![],
        };
        self.device
            .recover_identity(
                &opened_recovery(),
                &options,
                &MemoryRecovery::default(),
                &[],
            )
            .unwrap()
            .wr_key_changed
    }

    fn status(&self, container: &Path) -> BindingStatus {
        let conn = self.device.storage().connection();
        sidecar::key_status(conn, container, &self.device.wr_key_id())
    }
}

fn origin(container: &Path) -> String {
    let manifest: Value =
        serde_json::from_slice(&fs::read(container.join("manifest.json")).unwrap()).unwrap();
    manifest["origin"]["instance"].as_str().unwrap().to_owned()
}

fn bindings(container: &Path) -> Vec<InteropKeyBinding> {
    let bytes = fs::read(sidecar::path_of(container)).unwrap();
    BindingSidecar::parse(&bytes)
        .unwrap()
        .bindings
        .iter()
        .map(|value| {
            InteropKeyBinding::parse(kw_contract::canonicalize(value).unwrap().as_bytes()).unwrap()
        })
        .collect()
}

#[test]
fn every_part_has_its_sidecar() {
    let mut place = Place::new();
    for name in ["plain", "container.zip"] {
        let out = place.export(name).unwrap();
        let path = sidecar::path_of(&out);
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            format!("{name}.koinoweave-interop-binding.json")
        );
        let bytes = fs::read(&path).unwrap();
        // KW-CJ, one array, no newline at the end.
        assert_eq!((bytes[0], bytes[bytes.len() - 1]), (b'[', b']'));
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(kw_contract::canonicalize(&value).unwrap().as_bytes(), bytes);
        assert_eq!(value[0]["role"], "device");
        assert_eq!(value[0]["wr_key_id"], place.device.wr_key_id());
        // The stored statement, not a new one.
        let stored = place
            .device
            .interop_bindings(place.device.identity_id())
            .unwrap();
        assert_eq!(kw_contract::canonicalize(&value[0]).unwrap(), stored[0]);
        assert_eq!(value[1]["protocol"], "kw-identity-record");
        assert_eq!(
            place.status(&out),
            BindingStatus::Established {
                identity_id: place.device.identity_id().to_owned(),
                role: BindingRole::Device,
                pinned: true,
            }
        );
    }
    let out = place.path("split");
    let options = ExportOptions {
        max_records_per_container: 3,
        ..ExportOptions::default()
    };
    let summary = export_container(&mut place.device, &out, &options).unwrap();
    assert!(summary.containers.len() > 1);
    let first = fs::read(sidecar::path_of(&summary.containers[0])).unwrap();
    for part in &summary.containers {
        assert_eq!(fs::read(sidecar::path_of(part)).unwrap(), first);
    }
    // Nothing temporary stays behind.
    for entry in fs::read_dir(place.root.path()).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.to_str().unwrap().ends_with(".partial"), "{name:?}");
    }
}

#[test]
fn an_existing_sidecar_must_be_identical() {
    let mut place = Place::new();
    let first = place.export("first").unwrap();
    let bytes = fs::read(sidecar::path_of(&first)).unwrap();

    fs::write(sidecar::path_of(&place.path("second")), &bytes).unwrap();
    place.export("second").unwrap();

    let foreign = sidecar::path_of(&place.path("third"));
    let mut changed = bytes.clone();
    changed[40] ^= 1;
    for content in [&changed[..], b"", b"[]"] {
        fs::write(&foreign, content).unwrap();
        let error = place.export("third").unwrap_err();
        assert_eq!(error.code(), "KWW-1003");
        assert!(matches!(error, WeaveError::OutputExists(path) if path == foreign));
        assert!(!place.path("third").exists());
        assert_eq!(fs::read(&foreign).unwrap(), content);
    }
    // Found before any part is written.
    fs::remove_file(&foreign).unwrap();
    fs::write(sidecar::path_of(&place.path("parts-2")), b"x").unwrap();
    let options = ExportOptions {
        max_records_per_container: 3,
        ..ExportOptions::default()
    };
    let out = place.path("parts");
    let error = export_container(&mut place.device, &out, &options).unwrap_err();
    assert_eq!(error.code(), "KWW-1003");
    assert!(!place.path("parts-1").exists());
}

#[test]
fn a_sidecar_that_fails_establishes_nothing() {
    let mut place = Place::new();
    let out = place.export("out").unwrap();
    let path = sidecar::path_of(&out);
    let bytes = fs::read(&path).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let state = |place: &Place| place.status(&out).as_str();
    assert_eq!(state(&place), "ESTABLISHED");

    let write = |value: &Value| {
        fs::write(&path, kw_contract::canonicalize(value).unwrap()).unwrap();
    };
    let mut proof = value.clone();
    proof[0]["wr_proof"] = value[0]["wr_public_key"].clone();
    let mut signature = value.clone();
    signature[0]["issued_at"] = json!("2020-01-01T00:00:00Z");
    let no_binding = json!([value[1]]);
    let foreign = json!([value[0], {"protocol": "other"}]);
    for broken in [proof, signature, no_binding, foreign, json!({})] {
        write(&broken);
        assert_eq!(state(&place), "NOT_ESTABLISHED", "{broken}");
    }
    fs::remove_file(&path).unwrap();
    assert_eq!(state(&place), "NOT_ESTABLISHED");

    // Another device knows neither identity, but the statement proves itself with its records.
    fs::write(&path, &bytes).unwrap();
    let other = kw_storage::Storage::open_in_memory().unwrap();
    let id = place.device.wr_key_id();
    let status = |id: &str| sidecar::key_status(other.connection(), &out, id);
    assert!(matches!(
        status(&id),
        BindingStatus::Established { pinned: false, .. }
    ));
    assert_eq!(status("ed25519:00").as_str(), "NOT_ESTABLISHED");
    write(&json!([value[0]]));
    assert_eq!(status(&id).as_str(), "NOT_ESTABLISHED");
    assert!(
        kw_storage::list_identities(other.connection())
            .unwrap()
            .is_empty()
    );
}

/// Every statement once and in the order the exporter writes. Otherwise a sender could make the
/// receiver verify the same signatures thousands of times.
#[test]
fn a_sidecar_with_repeated_or_unsorted_elements_establishes_nothing() {
    let mut place = Place::new();
    place.rotate();
    let out = place.export("out").unwrap();
    let path = sidecar::path_of(&out);
    let value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let elements = value.as_array().unwrap();
    // Two bindings, then the inception and the rotation.
    assert_eq!(elements.len(), 4);
    let state = |order: &[usize]| {
        let value: Vec<&Value> = order.iter().map(|index| &elements[*index]).collect();
        let text = kw_contract::canonicalize(&json!(value)).unwrap();
        fs::write(&path, text).unwrap();
        place.status(&out).as_str()
    };
    assert_eq!(state(&[0, 1, 2, 3]), "ESTABLISHED");
    for order in [[0, 0, 1, 2, 3], [0, 1, 1, 2, 3], [0, 1, 2, 2, 3]] {
        assert_eq!(state(&order), "NOT_ESTABLISHED", "{order:?}");
    }
    for order in [[1, 0, 2, 3], [0, 1, 3, 2]] {
        assert_eq!(state(&order), "NOT_ESTABLISHED", "{order:?}");
    }
}

/// The question about a container is who signed it, not whose name it has.
#[test]
fn the_binding_of_a_container_is_the_one_of_its_signer() {
    let mut place = Place::new();
    let out = place.export("out").unwrap();
    let manifest = fs::read(out.join("manifest.json")).unwrap();
    let signatures = fs::read(out.join("signatures/manifest.sig.json")).unwrap();
    let conn = place.device.storage().connection();
    let status = |manifest: &[u8], signatures: &[u8]| {
        sidecar::signer_status(conn, &out, manifest, signatures).as_str()
    };
    assert_eq!(status(&manifest, &signatures), "ESTABLISHED");
    // Another manifest under this name, with the signature of the real one or of another key.
    let mut other: Value = serde_json::from_slice(&manifest).unwrap();
    other["created_at"] = json!("2020-01-01T00:00:00.000Z");
    let other = kw_bridge_weave::wr::canonical(&other).unwrap().into_bytes();
    let digest = kw_bridge_weave::wr::manifest_digest(&other);
    let raw: [u8; 32] = hex::decode(&digest[7..]).unwrap().try_into().unwrap();
    let key = WrSecretKey::generate().unwrap();
    let value = kw_bridge_weave::wr::b64_encode(&key.sign_manifest(&raw).unwrap());
    let mut forged: Value = serde_json::from_slice(&signatures).unwrap();
    forged["digest"] = json!(digest);
    let digest_only = serde_json::to_vec(&forged).unwrap();
    forged["signatures"][0]["value"] = json!(value);
    let same_key_id = serde_json::to_vec(&forged).unwrap();
    forged["signatures"][0]["key"] = json!(key.public_key().key_id().to_string());
    let own_key_id = serde_json::to_vec(&forged).unwrap();
    for signatures in [&signatures, &digest_only, &same_key_id, &own_key_id] {
        assert_eq!(status(&other, signatures), "NOT_ESTABLISHED");
    }
    assert_eq!(status(&manifest, b"{}"), "NOT_ESTABLISHED");
    assert_eq!(status(b"{}", &signatures), "NOT_ESTABLISHED");
}

/// `rotate` keeps the WR key: origin, chain and co-signature go on, with one more binding.
#[test]
fn a_rotation_continues_the_export_chain() {
    let mut place = Place::new();
    let first = place.export("first").unwrap();
    place.rotate();
    let second = place.export("second").unwrap();
    assert_eq!(origin(&first), origin(&second));
    assert!(second.join("previous/manifest.json").exists());
    let epochs = |path: &Path| -> Vec<u32> {
        bindings(path)
            .iter()
            .map(|binding| binding.signature.signer.key_epoch)
            .collect()
    };
    assert_eq!(epochs(&first), [0]);
    assert_eq!(epochs(&second), [0, 1]);
    assert_eq!(place.status(&second).as_str(), "ESTABLISHED");
    assert_eq!(place.status(&first).as_str(), "ESTABLISHED");
}

/// After a compromise the WR key is new, and the owner has to vouch for it first.
#[test]
fn a_new_wr_key_needs_a_new_cosignature() {
    for reason in [RecoverReason::KeyCompromise, RecoverReason::DeviceLoss] {
        let mut place = Place::new();
        let first = place.export("first").unwrap();
        let old_key = place.device.wr_key_id();
        assert!(place.recover(reason));
        assert_ne!(place.device.wr_key_id(), old_key);
        let error = place.export("second").unwrap_err();
        assert_eq!(error.code(), "KWW-1002");
        assert!(error.to_string().contains("--replace"));
        assert!(!place.path("second").exists());
        assert!(!sidecar::path_of(&place.path("second")).exists());
        assert!(matches!(
            cosign(&place.device, &place.owner, false),
            Err(WeaveError::AlreadyCosigned)
        ));
        cosign(&place.device, &place.owner, true).unwrap();
        let second = place.export("second").unwrap();
        assert_eq!(origin(&second), place.device.wr_key_id());
        assert!(
            !second.join("previous").exists(),
            "a new origin, a new chain"
        );
        // The binding by the compromised key is not exported any more, and this device does not
        // believe the one in the old container.
        let bound = bindings(&second);
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].wr_key_id, place.device.wr_key_id());
        let conn = place.device.storage().connection();
        assert_eq!(
            sidecar::key_status(conn, &first, &old_key).as_str(),
            "NOT_ESTABLISHED"
        );
        assert_eq!(place.status(&second).as_str(), "ESTABLISHED");
    }
}

/// A broken signature suite says nothing against the Ed25519 key.
#[test]
fn an_algorithm_failure_keeps_the_wr_key() {
    let mut place = Place::new();
    let first = place.export("first").unwrap();
    assert!(!place.recover(RecoverReason::AlgorithmFailure));
    let second = place.export("second").unwrap();
    assert_eq!(origin(&first), origin(&second));
    let bound = bindings(&second);
    assert_eq!(bound.len(), 1);
    assert_eq!(
        bound[0].signature.signer.key_id,
        place.device.key_ref().key_id
    );
}

#[test]
fn containers_are_split_by_size_too() {
    let mut place = Place::new();
    let whole = place.export("whole").unwrap();
    let record_bytes = |container: &Path| -> usize {
        fs::read_dir(container.join("records"))
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len() as usize)
            .sum()
    };
    let limit = record_bytes(&whole) / 2;
    let options = ExportOptions {
        max_record_bytes_per_container: limit,
        ..ExportOptions::default()
    };
    let out = place.path("split");
    let summary = export_container(&mut place.device, &out, &options).unwrap();
    assert!(summary.containers.len() > 1);
    let mut names = std::collections::BTreeSet::new();
    for part in &summary.containers {
        assert!(record_bytes(part) <= limit);
        for entry in fs::read_dir(part.join("records")).unwrap() {
            names.insert(entry.unwrap().file_name());
        }
    }
    // Every record is in one of the parts.
    for entry in fs::read_dir(whole.join("records")).unwrap() {
        assert!(names.contains(&entry.unwrap().file_name()));
    }
    // A record that fits in no part.
    let options = ExportOptions {
        max_record_bytes_per_container: 4096,
        ..ExportOptions::default()
    };
    let out = place.path("small");
    let error = export_container(&mut place.device, &out, &options).unwrap_err();
    assert!(matches!(error, WeaveError::Limit(_)));
    assert!(!out.exists() && !place.path("small-1").exists());
}

/// S-13: only the exact algorithm name makes an entry a signature.
#[test]
fn a_signature_must_name_its_algorithm() {
    let key = WrSecretKey::generate().unwrap();
    let mut value = json!({"kind": "x", "body": {}});
    record::sign(&mut value, &key).unwrap();
    let verify = |value: &Value| record::verify_signature(value, key.public_key()).unwrap();
    assert!(verify(&value));
    for alg in [
        json!("Ed25519"),
        json!("none"),
        json!("ml-dsa-65"),
        json!(null),
    ] {
        let mut other = value.clone();
        other["sigs"][0]["alg"] = alg;
        assert!(!verify(&other));
    }
    let mut missing = value.clone();
    missing["sigs"][0].as_object_mut().unwrap().remove("alg");
    assert!(!verify(&missing));
    let mut malformed = value.clone();
    malformed["sigs"][0]["value"] = json!("not base64!");
    assert!(!verify(&malformed));
    let other =
        WrPublicKey::from_bytes(WrSecretKey::generate().unwrap().public_key().as_bytes()).unwrap();
    assert!(!record::verify_signature(&value, &other).unwrap());
}

/// S-13 where it matters: the exporter checks the stored declarations with it.
#[test]
fn a_declaration_with_another_algorithm_name_is_refused() {
    let mut place = Place::new();
    let path = place
        .device
        .data_dir()
        .join(kw_bridge_weave::DEVICE_DECLARATION_PATH);
    let mut declaration: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    declaration["sigs"][0]["alg"] = json!("Ed25519");
    fs::write(&path, record::file_bytes(&declaration).unwrap()).unwrap();
    assert_eq!(place.export("out").unwrap_err().code(), "KWW-1002");
}

#[cfg(feature = "test-hooks")]
mod crash {
    use super::*;
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    /// Runs in a process of its own, which is killed at the point that `KWHOOK` names.
    #[test]
    fn export_child() {
        let Some(root) = std::env::var_os("KW_EXPORT_CHILD") else {
            return;
        };
        let root = PathBuf::from(root);
        let mut device = open(&root.join("device"));
        let out = root.join(std::env::var("KW_EXPORT_NAME").unwrap());
        export_container(&mut device, &out, &ExportOptions::default()).unwrap();
    }

    fn kill_at(root: &Path, name: &str, point: &str) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash::export_child", "--nocapture"])
            .env("KW_EXPORT_CHILD", root)
            .env("KW_EXPORT_NAME", name)
            .env("KWHOOK", point)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let reached = BufReader::new(child.stderr.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .any(|line| line == format!("HOOK {point}"));
        assert!(reached, "{point} was not reached");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// At every point: no container without its sidecar, and the export can be repeated.
    #[test]
    fn a_crash_leaves_no_container_without_its_sidecar() {
        for name in ["out", "out.zip"] {
            for point in ["HL", "H0", "HT", "HP", "HS", "HF", "HC"] {
                let mut place = Place::new();
                kill_at(place.root.path(), name, point);
                let (out, sidecar) = (place.path(name), sidecar::path_of(&place.path(name)));
                let published = ["HF", "HC"].contains(&point);
                assert_eq!(out.exists(), published, "{point}");
                assert_eq!(sidecar.exists(), published || point == "HS", "{point}");
                if published {
                    assert_eq!(place.status(&out).as_str(), "ESTABLISHED", "{point}");
                    assert_eq!(place.export(name).unwrap_err().code(), "KWW-1003");
                    let next = place.export("next").unwrap();
                    assert!(next.join("previous/manifest.json").exists(), "{point}");
                } else {
                    let out = place.export(name).unwrap();
                    assert_eq!(place.status(&out).as_str(), "ESTABLISHED", "{point}");
                }
                for entry in fs::read_dir(place.root.path()).unwrap() {
                    let name = entry.unwrap().file_name();
                    assert!(!name.to_str().unwrap().ends_with(".partial"), "{point}");
                }
            }
        }
    }

    /// The new sidecar has one more binding than the one that a crash left. It is not replaced
    /// silently; once the operator removed it the export works.
    #[test]
    fn a_rotation_after_a_crash_does_not_replace_the_sidecar() {
        let mut place = Place::new();
        kill_at(place.root.path(), "out", "HS");
        let left = sidecar::path_of(&place.path("out"));
        let before = fs::read(&left).unwrap();
        // The child wrote to the database of this device.
        place.device = open(&place.path("device"));
        place.rotate();
        let error = place.export("out").unwrap_err();
        assert_eq!(error.code(), "KWW-1003");
        assert_eq!(fs::read(&left).unwrap(), before);
        assert!(!place.path("out").exists());
        fs::remove_file(&left).unwrap();
        let out = place.export("out").unwrap();
        assert_eq!(bindings(&out).len(), 2);
    }
}

/// The binding is judged like something new: an identity that ended or a suite that is only good
/// for history establishes nothing.
#[test]
fn an_ended_identity_or_a_retired_suite_establishes_nothing() {
    type End = fn(&mut Place);
    let ends: [(&str, End); 3] = [
        ("stopped", |place| {
            place
                .device
                .stop_identity(RevokeReason::KeyCompromise)
                .unwrap();
        }),
        ("revoked", |place| {
            let files = kw_kernel::revoke_identity(
                &opened_recovery(),
                RevokeReason::Ceased,
                NOW,
                &kw_crypto::Policy::builtin(),
            )
            .unwrap();
            for file in files {
                place.device.import_identity_records(&file).unwrap();
            }
        }),
        ("history only", |place| {
            let retired = Tightening {
                suite: place.device.key_ref().suite().unwrap(),
                purpose: None,
                status: Status::HistoryOnly,
            };
            assert!(place.device.tighten_crypto_policy(&retired).unwrap());
        }),
    ];
    for (what, end) in ends {
        let mut place = Place::new();
        let out = place.export("out").unwrap();
        assert_eq!(place.status(&out).as_str(), "ESTABLISHED", "{what}");
        end(&mut place);
        assert_eq!(place.status(&out).as_str(), "NOT_ESTABLISHED", "{what}");
    }
}

fn reason(status: BindingStatus) -> String {
    match status {
        BindingStatus::NotEstablished { reason } => reason,
        other => panic!("{other:?}"),
    }
}

/// One refused record spoils the sidecar, also if the device knows the identity without it.
#[test]
fn a_sidecar_with_a_refused_record_establishes_nothing() {
    let mut place = Place::new();
    let out = place.export("out").unwrap();
    // The same identity elsewhere: its rotation, with a changed signature.
    let mut ahead = Place::new();
    ahead.rotate();
    let rotated = ahead.export("out").unwrap();
    let elements = |path: &Path| -> Vec<Value> {
        serde_json::from_slice(&fs::read(sidecar::path_of(path)).unwrap()).unwrap()
    };
    let rotation = elements(&rotated).pop().unwrap();
    assert_eq!(rotation["seq"], 1);
    let write = |rotation: &Value| {
        let mut all = elements(&out);
        all.truncate(2);
        all.push(rotation.clone());
        let text = kw_contract::canonicalize(&json!(all)).unwrap();
        fs::write(sidecar::path_of(&out), text).unwrap();
    };
    write(&rotation);
    assert_eq!(place.status(&out).as_str(), "ESTABLISHED");
    let mut broken = rotation.clone();
    let (first, second) = (
        rotation["signatures"][0]["value"].clone(),
        rotation["signatures"][1]["value"].clone(),
    );
    assert!(first.is_string() && second.is_string());
    broken["signatures"][0]["value"] = second;
    broken["signatures"][1]["value"] = first;
    write(&broken);
    let reason = reason(place.status(&out));
    assert!(reason.contains("identity record is refused"), "{reason}");
}

#[test]
fn a_key_that_is_bound_to_another_identity_here_is_not_established() {
    let mut place = Place::new();
    let out = place.export("out").unwrap();
    let id = place.device.wr_key_id();
    let other = kw_storage::Storage::open_in_memory().unwrap();
    let conn = other.connection();
    assert_eq!(sidecar::key_status(conn, &out, &id).as_str(), "ESTABLISHED");
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    let row = kw_storage::InteropBindingRow {
        identity_id: format!("kwi2-{}", "ab".repeat(32)),
        role: "device".to_owned(),
        wr_key_id: id.clone(),
        key_epoch: 0,
        canonical_json: "{}".to_owned(),
        stored_at_unix: NOW,
    };
    kw_storage::insert_interop_binding(conn, &row).unwrap();
    let reason = reason(sidecar::key_status(conn, &out, &id));
    assert!(reason.contains("another identity"), "{reason}");
}

#[test]
fn a_sidecar_that_is_no_regular_file_is_not_read() {
    let mut place = Place::new();
    let out = place.export("out").unwrap();
    let path = sidecar::path_of(&out);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let reason = reason(place.status(&out));
    assert!(reason.contains("not a regular file"), "{reason}");
}

/// IDS-18: the owner key is a key file like the others. It is not used if others can read it, if it
/// is a link or if it has another size.
#[test]
fn an_owner_key_that_is_not_private_is_not_used() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    let place = Place::new();
    let path = place.owner.join("owner.key");
    let load = || kw_bridge_weave::owner::load_owner(&place.owner).map(|(_, id, _)| id);
    let id = load().unwrap();
    for mode in [0o644, 0o640, 0o604, 0o660] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let reason = load().unwrap_err().to_string();
        assert!(reason.contains("owner.key"), "{mode:o}: {reason}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(load().unwrap(), id);

    let elsewhere = place.owner.join("moved");
    fs::rename(&path, &elsewhere).unwrap();
    symlink(&elsewhere, &path).unwrap();
    let reason = load().unwrap_err().to_string();
    assert!(reason.contains("symbolic link"), "{reason}");
    fs::remove_file(&path).unwrap();
    fs::rename(&elsewhere, &path).unwrap();
    assert_eq!(load().unwrap(), id);

    let long = [fs::read(&path).unwrap(), vec![0; 64]].concat();
    fs::write(&path, long).unwrap();
    assert!(load().is_err());
}

/// `cosign_program` signs only what the declared key said about itself, for this owner.
#[test]
fn only_a_self_signed_program_declaration_of_this_owner_is_cosigned() {
    let place = Place::new();
    let program = WrSecretKey::generate().unwrap();
    let id = program.public_key().key_id().to_string();
    let owner_id = {
        let bytes = fs::read(place.owner.join("owner.key")).unwrap();
        let key = WrSecretKey::from_secret_bytes(&bytes).unwrap();
        key.public_key().key_id().to_string()
    };
    let declaration = record::build(&record::RecordSpec {
        kind: kw_bridge_weave::KIND_KEY_DECLARED.to_owned(),
        id: "koinoweave-issuer-key-declared-test".to_owned(),
        origin_instance: id.clone(),
        actor_type: "program".to_owned(),
        actor_key: id.clone(),
        stage: "accepted".to_owned(),
        recorded_at: "2026-12-01T00:00:00.000Z".to_owned(),
        occurred_at: None,
        body: json!({
            "algorithm": "ed25519",
            "key": id,
            "key_type": "program",
            "owner": owner_id,
            "public_key": kw_bridge_weave::wr::b64_encode(program.public_key().as_bytes()),
        }),
        refs: Vec::new(),
        labels: Some(json!({"sensitivity": "public"})),
        salt: None,
    })
    .unwrap();
    let cosign = |value: &Value| {
        let bytes = record::file_bytes(value).unwrap();
        kw_bridge_weave::owner::cosign_program(&place.owner, &bytes)
    };
    let signed = |change: &dyn Fn(&mut Value), keys: &[&WrSecretKey]| {
        let mut value = declaration.clone();
        change(&mut value);
        for key in keys {
            record::sign(&mut value, key).unwrap();
        }
        value
    };
    let right = cosign(&signed(&|_| (), &[&program])).unwrap();
    assert_eq!((right.program_key_id, right.owner_key_id), (id, owner_id));

    let other = WrSecretKey::generate().unwrap();
    let other_id = other.public_key().key_id().to_string();
    let set = |pointer: &'static str, to: String| {
        move |value: &mut Value| *value.pointer_mut(pointer).unwrap() = json!(to)
    };
    let own: &[&WrSecretKey] = &[&program];
    let mut wrong_signature = signed(&|_| (), own);
    wrong_signature["sigs"][0]["value"] =
        signed(&set("/id", "another".to_owned()), own)["sigs"][0]["value"].clone();
    for (what, value) in [
        ("kind", signed(&set("/kind", "weave.grant".to_owned()), own)),
        (
            "key_type",
            signed(&set("/body/key_type", "device".to_owned()), own),
        ),
        (
            "actor type",
            signed(&set("/actor/type", "human".to_owned()), own),
        ),
        (
            "actor key",
            signed(&set("/actor/key", other_id.clone()), own),
        ),
        ("owner", signed(&set("/body/owner", other_id), own)),
        (
            "public key",
            signed(
                &set(
                    "/body/public_key",
                    kw_bridge_weave::wr::b64_encode(other.public_key().as_bytes()),
                ),
                own,
            ),
        ),
        ("no signature", signed(&|_| (), &[])),
        ("two signatures", signed(&|_| (), &[&program, &other])),
        ("signature of another key", signed(&|_| (), &[&other])),
        ("signature of other content", wrong_signature),
    ] {
        let error = cosign(&value).expect_err(what);
        assert_eq!(error.code(), "KWW-3017", "{what}: {error}");
    }
}
