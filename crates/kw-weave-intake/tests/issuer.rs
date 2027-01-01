// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The issuer directory: init, adopt, rotate and recover, and a crash at every step of them
//! (ADR 0011).

mod common;
mod support;

use common::*;
use kw_contract::RecoverReason;
use kw_crypto::Suite;
use kw_kernel::{Device, RecoverOptions, RecoveryFile, RotateOptions};
use kw_weave_intake::error::codes;
use kw_weave_intake::issuer::{self, IssuerDir, IssuerReport, Registration};
use kw_weave_intake::{Result, derive};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use support::*;

/// The epoch of the key of a first recovery (KW-004).
const RECOVERED: u32 = 65_536;

fn rotate_options() -> RotateOptions {
    RotateOptions {
        suite: None,
        accept_until_unix: NOW + 86_400,
        newer_records: vec![],
    }
}

fn rotate(device: &mut Device, root: &Path) -> Result<IssuerReport> {
    issuer::rotate(device, &root.join("issuer"), &rotate_options(), NOW)
}

fn recover_options(reason: RecoverReason) -> RecoverOptions {
    let failed = reason == RecoverReason::AlgorithmFailure;
    RecoverOptions {
        reason,
        suite: failed.then_some(Suite::MlDsa87EcdsaP384),
        compromised_epochs: vec![],
        new_recovery_key: false,
        newer_records: vec![],
    }
}

fn recover(device: &mut Device, root: &Path, reason: RecoverReason) -> Result<IssuerReport> {
    issuer::recover(
        device,
        &root.join("issuer"),
        &issuer_recovery(),
        &recover_options(reason),
        &MemoryRecovery::default(),
        Some(&root.join("recovered.declaration.json")),
        NOW,
    )
}

fn derive_it(device: &mut Device, root: &Path, digest: &str) -> Result<derive::Derived> {
    let out = root.join(format!("{}.json", &digest[7..19]));
    derive::derive(
        device,
        digest,
        &issuer_dir(root),
        &out,
        NOW,
        support::accepted(),
    )
}

/// A grant to the WR key `grantee`, imported.
fn grant_to(device: &Device, root: &Path, id: &str, grantee: &str) -> String {
    let mut value = grant(id, id, "7");
    value["body"]["grant"]["grantee"]["key"] = json!(grantee);
    resign(&mut value, &[&key(AW_ADMIN1_LABEL)]);
    import_crafted(device, root, id, std::slice::from_ref(&value));
    digest_of(&value)
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn epoch_here(device: &Device, id: &str) -> Option<u32> {
    let issuers = device.list_trusted_issuers().unwrap();
    issuers.iter().find(|t| t.identity_id == id)?.key_epoch
}

#[test]
fn init_makes_a_private_directory_and_a_trust_record_without_bounds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (device, dir) = derive_device(root);
    let path = root.join("issuer");
    assert_eq!(names(&path), ["current", "gen-1"]);
    assert_eq!(
        names(&path.join("current")),
        ["binding.json", "identity.json", "kw.key", "wr.key"]
    );
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&path), mode(&path.join("gen-1"))), (0o700, 0o700));
    for name in names(&path.join("current")) {
        assert_eq!(mode(&path.join("current").join(name)), 0o600);
    }
    assert_eq!(dir.wr_key_id(), ISSUER_KEY_ID);
    assert_eq!(dir.signer().key_epoch, 0);

    let trust = &device.list_trusted_issuers().unwrap()[0];
    assert_eq!(trust.identity_id, dir.identity_id());
    assert_eq!(trust.label, ISSUER_LABEL);
    assert_eq!(
        (trust.valid_from_unix, trust.valid_until_unix),
        (None, None)
    );
    assert_eq!(trust.accepted_policy_digests, [issuer::policy().1]);
    assert_eq!(trust.accepted_assurance, ["POST_QUANTUM", "CLASSICAL_ONLY"]);
    let bindings = device.interop_bindings(dir.identity_id()).unwrap();
    let stored = fs::read(path.join("current/binding.json")).unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].as_bytes(), stored);
    let binding: Value = serde_json::from_str(&bindings[0]).unwrap();
    assert_eq!(binding["role"], "issuer");
    assert_eq!(binding["wr_key_id"], ISSUER_KEY_ID);
}

/// Without the operator's acceptance nothing happens at all.
#[test]
fn classical_provenance_must_be_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    owner_ready(&mut device, root);
    let before = names(root);
    let declaration = root.join("declaration.json");
    let not_accepted = Registration {
        accept_classical_provenance: false,
        weave_2: false,
        ..registration(&declaration)
    };
    let recovery = MemoryRecovery::default();
    let path = root.join("issuer");
    let error = issuer::init(
        &mut device,
        &path,
        SUITE,
        None,
        &recovery,
        &not_accepted,
        NOW,
    )
    .unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED);
    assert!(error.message.contains("--accept-classical-provenance"));
    assert_eq!(names(root), before);

    // Nor does the directory of another device get around it.
    copy_issuer(root);
    let error = issuer::adopt(&mut device, &path, &not_accepted, NOW).unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED);
    assert!(device.list_trusted_issuers().unwrap().is_empty());
}

/// One WR key, one identity: refused before any key is made.
#[test]
fn a_wr_key_in_use_is_not_adopted_again() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let declaration = root.join("second.json");
    let error = issuer::init(
        &mut device,
        &root.join("second"),
        SUITE,
        Some(&root.join("issuer.key")),
        &MemoryRecovery::default(),
        &registration(&declaration),
        NOW,
    )
    .unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED);
    assert!(error.message.contains("belongs to an identity already"));
    assert!(!root.join("second").exists() && !declaration.exists());
}

#[test]
fn a_damaged_or_open_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    copy_issuer(root);
    let path = root.join("issuer");
    let files = path.join("gen-1");
    let refused = || {
        let error = IssuerDir::open(&path).err().expect("refused");
        assert_eq!(error.code, codes::ISSUER_KEY_FILE, "{error}");
        error.message
    };
    let chmod = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for dir in [&path, &files] {
        chmod(dir, 0o755);
        assert!(refused().contains("too open"));
        chmod(dir, 0o700);
    }
    for name in names(&files) {
        let file = files.join(&name);
        chmod(&file, 0o640);
        refused();
        chmod(&file, 0o600);
        // A link, even to the same bytes.
        fs::rename(&file, root.join("moved")).unwrap();
        refused();
        std::os::unix::fs::symlink(root.join("moved"), &file).unwrap();
        refused();
        fs::remove_file(&file).unwrap();
        fs::rename(root.join("moved"), &file).unwrap();
    }
    IssuerDir::open(&path).unwrap();

    // Well-formed keys that are not the ones of this identity.
    let other = kw_crypto::SecretKey::generate(SUITE).unwrap();
    for (name, bytes) in [
        ("kw.key", other.to_secret_bytes().to_vec()),
        ("wr.key", seed(KW_OWNER_LABEL).to_vec()),
        ("kw.key", vec![7; 5]),
    ] {
        let file = files.join(name);
        let right = fs::read(&file).unwrap();
        fs::write(&file, &bytes).unwrap();
        let message = refused();
        assert!(!message.contains(&hex::encode(&bytes)), "{message}");
        fs::write(&file, right).unwrap();
    }
    fs::remove_file(path.join("current")).unwrap();
    std::os::unix::fs::symlink("../issuer/gen-1", path.join("current")).unwrap();
    refused();
}

#[test]
fn a_rotation_keeps_the_wr_key_and_its_declaration() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, before) = derive_device(root);
    copy_dir(&root.join("issuer"), &root.join("old"));
    let report = rotate(&mut device, root).unwrap();
    assert_eq!(report.identity_id, before.identity_id());
    assert_eq!((report.key_epoch, report.registered), (1, true));
    assert_ne!(report.key_id, before.signer().key_id.to_string());
    assert_eq!(report.wr_key_id, ISSUER_KEY_ID);
    assert_eq!(report.declaration_path, None, "it is ingested already");
    assert!(!report.finished_interrupted);
    assert_eq!(names(&root.join("issuer")), ["current", "gen-2"]);
    assert_eq!(epoch_here(&device, &report.identity_id), Some(1));
    assert_eq!(
        device.interop_bindings(&report.identity_id).unwrap().len(),
        2
    );

    // A copy of the directory from before must not be used: neither to sign nor to rotate, which
    // would split the identity.
    let old = IssuerDir::open(&root.join("old")).unwrap();
    let out = root.join("old.json");
    let error =
        derive::derive(&mut device, GRANT2, &old, &out, NOW, support::accepted()).unwrap_err();
    assert_eq!(error.code, codes::DERIVE_GRANTEE, "{error}");
    assert!(!out.exists());
    let error = issuer::rotate(&mut device, &root.join("old"), &rotate_options(), NOW).unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED, "{error}");
    assert_eq!(epoch_here(&device, &report.identity_id), Some(1));

    let derived = derive_it(&mut device, root, GRANT2).unwrap();
    let written: Value = serde_json::from_slice(&fs::read(derived.out).unwrap()).unwrap();
    assert_eq!(written["signature"]["key_epoch"], 1);
}

#[test]
fn a_recovery_after_a_compromise_replaces_the_wr_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, before) = derive_device(root);
    let id = before.identity_id().to_owned();
    let derived = derive_it(&mut device, root, GRANT2).unwrap();
    let report = recover(&mut device, root, RecoverReason::KeyCompromise).unwrap();
    assert_eq!(
        (report.identity_id.as_str(), report.key_epoch),
        (&*id, RECOVERED)
    );
    assert_ne!(report.wr_key_id, ISSUER_KEY_ID);
    assert_eq!(names(&root.join("issuer")), ["current", "gen-2"]);
    let stored = kw_storage::get_capability_by_envelope_id(
        device.storage().connection(),
        &id,
        &derived.envelope_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(stored.authority_state.as_str(), "REVOKED");

    // The old key is bound no more, the new one is not declared yet.
    let digest = grant_to(&device, root, "g-old", ISSUER_KEY_ID);
    assert_eq!(
        code_of(derive_it(&mut device, root, &digest)),
        codes::DERIVE_GRANTEE
    );
    assert_eq!(
        code_of(derive::check(&device, &digest, ISSUER_KEY_ID, NOW)),
        codes::DERIVE_GRANTEE
    );
    let digest = grant_to(&device, root, "g-new", &report.wr_key_id);
    assert_eq!(
        code_of(derive_it(&mut device, root, &digest)),
        codes::DERIVE_GRANTEE
    );
    ingest(&device, root, &report.declaration_path.unwrap());
    derive_it(&mut device, root, &digest).unwrap();
}

/// `algorithm-failure` says nothing against the WR key. The new suite is required.
#[test]
fn a_recovery_after_an_algorithm_failure_keeps_the_wr_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let report = recover(&mut device, root, RecoverReason::AlgorithmFailure).unwrap();
    assert_eq!(report.wr_key_id, ISSUER_KEY_ID);
    assert_eq!(report.suite, Suite::MlDsa87EcdsaP384.id());
    assert_eq!(report.declaration_path, None);
    derive_it(&mut device, root, GRANT2).unwrap();
}

/// The machine with the directory is lost. The device that knows the issuer still has its newest
/// records, so the recovery follows the rotation that the recovery file does not know.
#[test]
fn a_lost_directory_is_made_again_from_the_recovery_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let id = rotate(&mut device, root).unwrap().identity_id;
    fs::remove_dir_all(root.join("issuer")).unwrap();
    let report = recover(&mut device, root, RecoverReason::DeviceLoss).unwrap();
    assert_eq!(
        (report.identity_id.as_str(), report.key_epoch),
        (&*id, RECOVERED)
    );
    assert!(report.registered && report.declaration_path.is_some());
    assert_eq!(names(&root.join("issuer")), ["current", "gen-1"]);
    assert_eq!(epoch_here(&device, &id), Some(RECOVERED));
}

/// On a device that never knew the issuer the recovery makes the directory; `--adopt` registers.
#[test]
fn a_recovery_on_another_device_is_registered_with_adopt() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    owner_ready(&mut device, root);
    let report = recover(&mut device, root, RecoverReason::DeviceLoss).unwrap();
    assert!(!report.registered);
    assert!(device.list_trusted_issuers().unwrap().is_empty());
    assert_eq!(
        code_of(rotate(&mut device, root)),
        codes::ISSUER_REFUSED,
        "not registered"
    );
    let declaration = root.join("declaration.json");
    let adopted = issuer::adopt(
        &mut device,
        &root.join("issuer"),
        &registration(&declaration),
        NOW,
    )
    .unwrap();
    assert!(adopted.registered && declaration.exists());
    assert_eq!(adopted.wr_key_id, report.wr_key_id);
}

/// Nobody names a place for the declaration: the one of `init` is still there and must not be in
/// the way, whether a new one is written or not. The name of the directory may end with a slash.
#[test]
fn the_default_declaration_never_meets_an_older_one() {
    let recover_default = |device: &mut Device, root: &Path, from: &_, reason, sink: &_| {
        let options = recover_options(reason);
        issuer::recover(
            device,
            &root.join("issuer/"),
            from,
            &options,
            sink,
            None,
            NOW,
        )
        .unwrap()
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let first = root.join("issuer.declaration.json");
    let before = fs::read(&first).unwrap();
    let sink = MemoryRecovery::default();
    let from = issuer_recovery();
    let reason = RecoverReason::AlgorithmFailure;
    let report = recover_default(&mut device, root, &from, reason, &sink);
    assert_eq!(report.declaration_path, None);

    let reason = RecoverReason::KeyCompromise;
    let next = MemoryRecovery::default();
    let report = recover_default(&mut device, root, &sink.open(), reason, &next);
    let second = root.join("issuer.declaration-131072.json");
    assert_eq!(report.key_epoch, 2 * RECOVERED);
    assert_eq!(report.declaration_path.as_deref(), Some(second.as_path()));
    assert_eq!(fs::read(&first).unwrap(), before);
    // Finished again by adopt, also after a rotation: the same file.
    rotate(&mut device, root).unwrap();
    let terms = Registration {
        declaration_out: None,
        ..registration(&first)
    };
    let adopted = issuer::adopt(&mut device, &root.join("issuer/"), &terms, NOW).unwrap();
    assert_eq!(adopted.declaration_path.as_deref(), Some(second.as_path()));
    ingest(&device, root, &second);

    // One that is in the way is found before anything has changed.
    fs::write(root.join("issuer.declaration-196608.json"), b"mine").unwrap();
    let files = tree(&root.join("issuer"));
    let error = issuer::recover(
        &mut device,
        &root.join("issuer"),
        &next.open(),
        &recover_options(reason),
        &sink,
        None,
        NOW,
    )
    .unwrap_err();
    assert!(error.message.contains("already exists"), "{error}");
    assert_eq!(tree(&root.join("issuer")), files);
    assert_eq!(
        sink.open().chain.current_signer().unwrap().key_epoch,
        RECOVERED
    );
}

/// The identity records outgrow one file (1 MiB). Every command goes on with several.
#[test]
fn a_long_history_does_not_stop_the_issuer() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let path = root.join("issuer");
    let mut opened = issuer_recovery();
    let mut options = rotate_options();
    options.suite = Some(Suite::MlDsa87EcdsaP384);
    let mut recovered = 0;
    let mut files = 1;
    // 31 rotations are allowed between two recoveries (KW-004).
    while files == 1 {
        assert!(recovered < 4, "the limit was not reached");
        for _ in 0..31 {
            issuer::rotate(&mut device, &path, &options, NOW).unwrap();
            files = issuer_dir(root).identity_files().unwrap().len();
            if files > 1 {
                break;
            }
        }
        let sink = MemoryRecovery::default();
        let mut options = recover_options(RecoverReason::AlgorithmFailure);
        options.suite = Some(SUITE);
        issuer::recover(&mut device, &path, &opened, &options, &sink, None, NOW).unwrap();
        opened = sink.open();
        recovered += 1;
    }
    let dir = issuer_dir(root);
    assert!(path.join("current/identity-2.json").exists());
    let report = rotate(&mut device, root).unwrap();
    assert_eq!(report.identity_id, dir.identity_id());
    derive_it(&mut device, root, GRANT2).unwrap();

    // Another device takes all of it at once. The files must belong together.
    let mut other = support::device(&root.join("other"));
    let ts = kw_bridge_weave::wr::ts_from_unix(NOW).unwrap();
    let owner = root.join("owner");
    kw_bridge_weave::owner::cosign_device(&owner, other.data_dir(), &other, &ts, false).unwrap();
    let declaration = root.join("other.json");
    issuer::adopt(&mut other, &path, &registration(&declaration), NOW).unwrap();
    assert_eq!(
        epoch_here(&other, dir.identity_id()),
        Some(report.key_epoch)
    );
    fs::remove_file(path.join("current/identity-2.json")).unwrap();
    assert_eq!(code_of(IssuerDir::open(&path)), codes::ISSUER_KEY_FILE);
}

/// With the real recovery file: a new one for each recovery, and the old one is outdated then.
#[test]
fn recovery_files_follow_the_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    owner_ready(&mut device, root);
    let file =
        |name: &str| RecoveryFile::new(root.join(name), "correct horse battery".to_owned().into());
    let declaration = root.join("declaration.json");
    let path = root.join("issuer");
    let first = file("first.recovery");
    let registration = registration(&declaration);
    let made = issuer::init(&mut device, &path, SUITE, None, &first, &registration, NOW).unwrap();
    let mut options = recover_options(RecoverReason::KeyCompromise);
    options.new_recovery_key = true;
    let mut recover = |from: &RecoveryFile, to: &RecoveryFile, out: &str| {
        issuer::recover(
            &mut device,
            &path,
            &from.open().unwrap(),
            &options,
            to,
            Some(&root.join(out)),
            NOW,
        )
    };
    // The target exists already: refused before anything changed.
    assert_eq!(code_of(recover(&first, &first, "a")), codes::ISSUER_REFUSED);
    // Nor is it kept beside the keys.
    let inside = file("issuer/inside.recovery");
    assert_eq!(
        code_of(recover(&first, &inside, "a")),
        codes::ISSUER_REFUSED
    );
    let second = file("second.recovery");
    let report = recover(&first, &second, "b").unwrap();
    assert_eq!(
        (report.identity_id, report.key_epoch),
        (made.identity_id, RECOVERED)
    );
    let error = recover(&first, &file("third.recovery"), "c").unwrap_err();
    assert!(error.message.contains("outdated"), "{error}");
    assert!(!root.join("third.recovery").exists());
    assert_eq!(
        recover(&second, &file("third.recovery"), "d")
            .unwrap()
            .key_epoch,
        2 * RECOVERED
    );
}

#[cfg(feature = "test-hooks")]
mod crash {
    use super::*;

    fn init(device: &mut Device, root: &Path) -> Result<IssuerReport> {
        issuer::init(
            device,
            &root.join("issuer"),
            SUITE,
            Some(&root.join("issuer.key")),
            &MemoryRecovery::default(),
            &registration(&root.join("declaration.json")),
            NOW,
        )
    }

    /// Runs in a process of its own; see `support::crash`.
    #[test]
    fn child() {
        let Some(root) = std::env::var_os("KW_CHILD_ROOT") else {
            return;
        };
        let root = Path::new(&root);
        let device = &mut open(&root.join("dev"));
        match std::env::var("KW_CHILD").unwrap().as_str() {
            "init" => init(device, root),
            "adopt" => {
                let declaration = root.join("declaration.json");
                let registration = registration(&declaration);
                issuer::adopt(device, &root.join("issuer"), &registration, NOW)
            }
            "rotate" => rotate(device, root),
            // The parent put the recovery key there: this process has another template.
            "recover" => {
                let opened = RecoveryFile::new(
                    root.join("recovery"),
                    "correct horse battery".to_owned().into(),
                )
                .open()
                .unwrap();
                issuer::recover(
                    device,
                    &root.join("issuer"),
                    &opened,
                    &recover_options(RecoverReason::KeyCompromise),
                    &MemoryRecovery::default(),
                    Some(&root.join("recovered.declaration.json")),
                    NOW,
                )
            }
            other => panic!("{other}"),
        }
        .unwrap();
    }

    fn write_recovery(root: &Path) {
        let opened = issuer_recovery();
        let file = RecoveryFile::new(
            root.join("recovery"),
            "correct horse battery".to_owned().into(),
        );
        kw_kernel::RecoverySink::store(&file, &opened.chain, &opened.recovery_key).unwrap();
    }

    /// Without the directory there is no older generation to tell; the device tells.
    #[test]
    fn an_interrupted_recovery_of_a_lost_directory_is_finished() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        drop(derive_device(root));
        write_recovery(root);
        fs::remove_dir_all(root.join("issuer")).unwrap();
        crash(root, "recover", "N-dir-renamed");
        let wr_key = issuer_dir(root).wr_key_id();
        let mut device = open(&root.join("dev"));
        let report = recover(&mut device, root, RecoverReason::KeyCompromise).unwrap();
        assert!(report.finished_interrupted && report.declaration_path.is_some());
        assert_eq!((report.wr_key_id, report.key_epoch), (wr_key, RECOVERED));
        assert_eq!(epoch_here(&device, &report.identity_id), Some(RECOVERED));
    }

    fn capabilities(device: &Device) -> i64 {
        let conn = device.storage().connection();
        conn.query_row("SELECT count(*) FROM capabilities", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn an_interrupted_init_starts_again_or_is_adopted() {
        // Before the directory has its name nothing was used.
        for point in ["N-recovery-stored", "N-dir-written"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let mut device = device(&root.join("dev"));
            owner_ready(&mut device, root);
            write_issuer_key(&root.join("issuer.key"));
            crash(root, "init", point);
            assert!(!root.join("issuer").exists(), "{point}");
            assert!(device.list_trusted_issuers().unwrap().is_empty());
            init(&mut open(&root.join("dev")), root).unwrap();
            assert!(!root.join(".issuer.partial").exists(), "{point}");
        }
        // Afterwards its identity is the one to finish with, whatever the device knows of it.
        for point in [
            "N-dir-renamed",
            "N-after-register",
            "N-after-records",
            "N-after-binding",
            "N-after-row",
            "N-after-declaration",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let mut device = device(&root.join("dev"));
            owner_ready(&mut device, root);
            write_issuer_key(&root.join("issuer.key"));
            crash(root, "init", point);
            let files = tree(&root.join("issuer"));
            assert_eq!(
                code_of(init(&mut device, root)),
                codes::ISSUER_REFUSED,
                "{point}"
            );
            let declaration = root.join("declaration.json");
            // Interrupted once more at the end.
            crash(root, "adopt", "N-after-declaration");
            let written = fs::read(&declaration).unwrap();
            let report = issuer::adopt(
                &mut open(&root.join("dev")),
                &root.join("issuer"),
                &registration(&declaration),
                NOW + 60,
            )
            .unwrap();
            assert_eq!(tree(&root.join("issuer")), files, "{point}: nothing signed");
            assert_eq!(fs::read(&declaration).unwrap(), written, "{point}");
            let device = open(&root.join("dev"));
            assert_eq!(epoch_here(&device, &report.identity_id), Some(0));
            assert_eq!(device.list_trusted_issuers().unwrap().len(), 1);
            assert_eq!(
                device.interop_bindings(&report.identity_id).unwrap().len(),
                1
            );
            ingest(&device, root, &declaration);
        }
    }

    #[test]
    fn an_interrupted_rotation_is_finished_and_not_repeated() {
        for (point, switched) in [
            ("G-written", false),
            ("G-switched", true),
            ("N-after-records", true),
            ("N-after-binding", true),
            ("N-after-row", true),
            ("G-published", true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            drop(derive_device(root));
            if switched {
                // `rotate` publishes before and after the change; let the second one crash.
                crash(root, "rotate", "G-switched");
                if point != "G-switched" {
                    crash(root, "rotate", point);
                }
            } else {
                crash(root, "rotate", point);
            }
            let epoch = u32::from(switched);
            assert_eq!(issuer_dir(root).signer().key_epoch, epoch, "{point}");
            let mut device = open(&root.join("dev"));
            let report = rotate(&mut device, root).unwrap();
            assert_eq!(
                (report.key_epoch, report.finished_interrupted),
                (1, switched),
                "{point}"
            );
            assert_eq!(names(&root.join("issuer")), ["current", "gen-2"]);
            assert_eq!(epoch_here(&device, &report.identity_id), Some(1));
            derive_it(&mut device, root, GRANT2).unwrap();
            assert_eq!(capabilities(&device), 1);
            // The next call is a rotation again.
            let report = rotate(&mut device, root).unwrap();
            assert_eq!((report.key_epoch, report.finished_interrupted), (2, false));
        }
    }

    /// `--adopt` finishes a rotation as well.
    #[test]
    fn adopt_finishes_an_interrupted_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        drop(derive_device(root));
        crash(root, "rotate", "G-switched");
        let mut device = open(&root.join("dev"));
        assert_eq!(names(&root.join("issuer")), ["current", "gen-1", "gen-2"]);
        // The device does not know the new key yet.
        assert_eq!(
            code_of(derive_it(&mut device, root, GRANT2)),
            codes::DERIVE_GRANTEE
        );
        let declaration = root.join("declaration.json");
        let path = root.join("issuer");
        issuer::adopt(&mut device, &path, &registration(&declaration), NOW).unwrap();
        assert_eq!(names(&path), ["current", "gen-2"]);
        derive_it(&mut device, root, GRANT2).unwrap();
    }

    #[test]
    fn an_interrupted_recovery_is_finished_and_not_repeated() {
        for (point, switched) in [
            ("G-recovery-stored", false),
            ("G-written", false),
            ("G-switched", true),
            ("N-after-records", true),
            ("N-after-binding", true),
            ("N-after-row", true),
            ("N-after-declaration", true),
            ("G-published", true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            drop(derive_device(root));
            write_recovery(root);
            crash(root, "recover", point);
            let epoch = if switched { RECOVERED } else { 0 };
            assert_eq!(issuer_dir(root).signer().key_epoch, epoch, "{point}");
            let wr_key = switched.then(|| issuer_dir(root).wr_key_id());
            let mut device = open(&root.join("dev"));
            let report = recover(&mut device, root, RecoverReason::KeyCompromise).unwrap();
            assert_eq!(
                (report.key_epoch, report.finished_interrupted),
                (RECOVERED, switched),
                "{point}"
            );
            if let Some(wr_key) = wr_key {
                assert_eq!(report.wr_key_id, wr_key, "{point}");
            }
            assert_eq!(names(&root.join("issuer")), ["current", "gen-2"]);
            assert_eq!(epoch_here(&device, &report.identity_id), Some(RECOVERED));
            ingest(&device, root, &report.declaration_path.unwrap());
            let digest = grant_to(&device, root, "g-new", &report.wr_key_id);
            derive_it(&mut device, root, &digest).unwrap();
        }
    }
}

/// `ingest` enables a key only with exactly the declaration that its registration asked for.
#[test]
fn only_the_cosigned_declaration_of_the_registered_key_is_ingested() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    owner_ready(&mut device, root);
    write_issuer_key(&root.join("issuer.key"));
    let path = root.join("issuer.declaration.json");
    issuer::init(
        &mut device,
        &root.join("issuer"),
        SUITE,
        Some(&root.join("issuer.key")),
        &MemoryRecovery::default(),
        &registration(&path),
        NOW,
    )
    .unwrap();
    let declaration: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let (own, owner, other) = (
        &key(KW_ISSUER_LABEL),
        &key(KW_OWNER_LABEL),
        &key(AW_ADMIN1_LABEL),
    );
    let signed = |pointer: &str, to: &str, keys: &[&kw_crypto::weave::WrSecretKey]| {
        let mut value = declaration.clone();
        if !pointer.is_empty() {
            *value.pointer_mut(pointer).unwrap() = json!(to);
        }
        resign(&mut value, keys);
        value
    };
    // The signature of `own` or `owner` replaced by one of the same key over another record.
    let foreign = |index: usize| {
        let mut value = signed("", "", &[own, owner]);
        value["sigs"][index]["value"] =
            signed("/id", "another", &[own, owner])["sigs"][index]["value"].clone();
        value
    };
    let both = &[own, owner];
    let other_id = key_id(other);
    for (what, value) in [
        ("kind", signed("/kind", "weave.grant", both)),
        ("key_type", signed("/body/key_type", "device", both)),
        ("actor type", signed("/actor/type", "human", both)),
        ("actor key", signed("/actor/key", &other_id, both)),
        ("owner", signed("/body/owner", &other_id, both)),
        (
            "public key",
            signed("/body/public_key", &public_key(other), both),
        ),
        ("one signature", signed("", "", &[own])),
        ("three signatures", signed("", "", &[own, owner, other])),
        ("no own signature", signed("", "", &[other, owner])),
        ("no owner signature", signed("", "", &[own, other])),
        ("own signature of another record", foreign(0)),
        ("owner signature of another record", foreign(1)),
    ] {
        let bytes = kw_bridge_weave::record::file_bytes(&value).unwrap();
        let error = issuer::ingest(&device, &bytes, NOW).expect_err(what);
        assert_eq!(error.code, codes::ISSUER_REFUSED, "{what}: {error}");
        assert!(
            issuer::list_ingested(device.storage().connection())
                .unwrap()
                .is_empty(),
            "{what}"
        );
    }
    let right = kw_bridge_weave::record::file_bytes(&signed("", "", both)).unwrap();
    issuer::ingest(&device, &right, NOW).unwrap();
}

/// The binding in the directory has to be the issuer's own one, by the key in force.
#[test]
fn a_binding_of_another_role_or_generation_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, dir) = derive_device(root);
    let path = root.join("issuer/current/binding.json");
    let old = fs::read(&path).unwrap();
    let refused = |bytes: &[u8]| {
        let right = fs::read(&path).unwrap();
        fs::write(&path, bytes).unwrap();
        let error = IssuerDir::open(&root.join("issuer"))
            .err()
            .expect("refused");
        assert_eq!(error.code, codes::ISSUER_KEY_FILE, "{error}");
        assert!(error.message.contains("does not bind"), "{error}");
        fs::write(&path, right).unwrap();
    };
    let mut other_role: Value = serde_json::from_slice(&old).unwrap();
    other_role["role"] = json!("device");
    refused(kw_contract::canonicalize(&other_role).unwrap().as_bytes());
    drop(dir);
    rotate(&mut device, root).unwrap();
    refused(&old);
    issuer_dir(root);
}

/// A copy of the directory from before a rotation does not come back by `init --adopt`.
#[test]
fn an_old_copy_of_the_directory_is_not_adopted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, dir) = derive_device(root);
    copy_dir(&root.join("issuer"), &root.join("old"));
    rotate(&mut device, root).unwrap();
    let declaration = root.join("issuer.declaration.json");
    let error = issuer::adopt(
        &mut device,
        &root.join("old"),
        &registration(&declaration),
        NOW,
    )
    .unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED, "{error}");
    assert!(error.message.contains("is not the one in force"), "{error}");
    assert_eq!(epoch_here(&device, dir.identity_id()), Some(1));
}

/// A new recovery key does not go into the data directory of the device that uses the issuer.
#[test]
fn a_recovery_file_inside_the_data_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, dir) = derive_device(root);
    let target = root.join("dev/issuer.recovery");
    let file = RecoveryFile::new(&target, "correct horse battery".to_owned().into());
    let error = issuer::recover(
        &mut device,
        &root.join("issuer"),
        &issuer_recovery(),
        &recover_options(RecoverReason::KeyCompromise),
        &file,
        Some(&root.join("recovered.declaration.json")),
        NOW,
    )
    .unwrap_err();
    assert!(error.message.contains("recovery file"), "{error}");
    assert!(!target.exists());
    assert_eq!(epoch_here(&device, dir.identity_id()), Some(0));
    assert_eq!(names(&root.join("issuer")), ["current", "gen-1"]);
}
