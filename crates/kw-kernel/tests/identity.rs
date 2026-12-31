// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device's own identity: creation, the recovery key, opening, and what happens when somebody
//! else has used it.

mod common;

use common::*;
use kw_contract::{IdentityChain, open_recovery_file};
use kw_crypto::SecretKey;
use kw_kernel::{Device, FixedClock, KernelError, PeerRole, RecoveryFile, RecoverySink};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn create(dir: &Path, sink: &dyn RecoverySink) -> Result<Device, KernelError> {
    Device::create(dir, sink, Arc::new(FixedClock::new(NOW)), &options())
}

fn file(path: &Path, passphrase: &str) -> RecoveryFile {
    RecoveryFile::new(path, Zeroizing::new(passphrase.to_owned()))
}

fn kek_file(dir: &Path) -> std::path::PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|e| e == "key"))
        .unwrap()
}

/// IDS-01: one identity for one directory, whoever asks at the same time.
#[test]
fn concurrent_creation_has_one_winner() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("device");
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    create(&dir, &MemoryRecovery::default())
                        .map(|device| device.identity_id().to_owned())
                        .map_err(|error| error.code())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let winners: Vec<_> = results.iter().flatten().collect();
    assert_eq!(winners.len(), 1, "{results:?}");
    assert!(
        results
            .iter()
            .flat_map(|r| r.as_ref().err())
            .all(|c| *c == "KW-6001")
    );
    assert_eq!(Device::open(&dir).unwrap().identity_id(), winners[0]);
    // An existing device is left alone.
    assert_eq!(code(create(&dir, &MemoryRecovery::default())), "KW-6001");
    assert_eq!(Device::open(&dir).unwrap().identity_id(), winners[0]);
}

/// IDS-01: opening creates nothing.
#[test]
fn opening_never_creates_a_device() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    assert_eq!(code(Device::open(&missing)), "KW-6004");
    assert_eq!(code(Device::open_existing_readonly(&missing)), "KW-6004");
    assert!(!missing.exists());
    let empty = root.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_eq!(code(Device::open(&empty)), "KW-6004");
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
}

/// Without a kept recovery key there is no device, and the next attempt starts afresh.
#[test]
fn no_device_without_a_recovery_key() {
    struct Failing;
    impl RecoverySink for Failing {
        fn check(&self, _: &Path) -> Result<(), KernelError> {
            Ok(())
        }
        fn store(&self, _: &IdentityChain, _: &SecretKey) -> Result<(), KernelError> {
            Err(KernelError::invalid_state("the disk is gone"))
        }
    }
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("device");
    assert_eq!(code(create(&dir, &Failing)), "KW-6001");
    assert_eq!(code(Device::open(&dir)), "KW-6004");

    let path = root.path().join("recovery.json");
    let passphrase = "correct horse battery staple";
    let device = create(&dir, &file(&path, passphrase)).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let opened = open_recovery_file(&bytes, passphrase).unwrap();
    assert_eq!(opened.chain.identity_id().as_str(), device.identity_id());
    assert_eq!(
        code(
            open_recovery_file(&bytes, "another passphrase here")
                .map_err(KernelError::from)
                .map(|_| ())
        ),
        "KW-4004"
    );
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // The recovery key is only there: neither it nor its passphrase is in the data directory.
    let secret = opened.recovery_key.to_secret_bytes();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let content = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!content.windows(32).any(|part| part == &secret[..32]));
    }
}

/// A recovery file that cannot be used is refused before anything is created.
#[test]
fn an_unusable_recovery_file_is_refused_first() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("device");
    let good = "correct horse battery staple";
    let existing = root.path().join("existing");
    std::fs::write(&existing, "keep me").unwrap();
    let cases = [
        (root.path().join("new"), "short", "KW-1001"),
        (existing.clone(), good, "KW-6001"),
        (root.path().join("no/such/dir/new"), good, "KW-6001"),
    ];
    for (path, passphrase, expected) in cases {
        assert_eq!(code(create(&dir, &file(&path, passphrase))), expected);
        assert!(!dir.exists());
    }
    std::fs::create_dir(&dir).unwrap();
    assert_eq!(
        code(create(&dir, &file(&dir.join("recovery"), good))),
        "KW-6001"
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep me");
}

/// IDS-06: secrets belong to one identity, epoch, key and name. Any other is refused, not used.
#[test]
fn changed_or_foreign_secrets_are_refused() {
    let clock = FixedClock::new(NOW);
    let refused = |dir: &tempfile::TempDir| {
        let result = Device::open_with_clock(dir.path(), Arc::new(clock.clone()));
        let code = code(result);
        assert!(["KW-4004", "KW-8004"].contains(&code), "{code}");
    };
    for statement in [
        "UPDATE secrets SET key_epoch = 2 WHERE name = 'device-key'",
        "UPDATE secrets SET purposes = '[]' WHERE name = 'device-key'",
        "UPDATE secrets SET sealed = (SELECT sealed FROM secrets WHERE name = 'wr-interop')
         WHERE name = 'device-key'",
        "UPDATE secrets SET sealed = (SELECT sealed FROM secrets WHERE name = 'device-key')
         WHERE name = 'wr-interop'",
    ] {
        let (dir, device) = bare_device(0, &clock);
        sql(&device, statement);
        drop(device);
        refused(&dir);
    }

    // Another key encryption key under the right name and id.
    let (dir, device) = bare_device(0, &clock);
    drop(device);
    let path = kek_file(dir.path());
    let read = |path: &Path| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    };
    let mut file = read(&path);
    file["key"] = read(&kek_file(device_dir(1).path()))["key"].clone();
    std::fs::write(&path, json(&file)).unwrap();
    refused(&dir);
}

/// A missing keystore is an error. It is never made again.
#[test]
fn a_missing_keystore_is_not_replaced() {
    let clock = FixedClock::new(NOW);
    let (dir, device) = bare_device(0, &clock);
    drop(device);
    let key = kek_file(dir.path());
    std::fs::remove_file(&key).unwrap();
    let result = Device::open_with_clock(dir.path(), Arc::new(clock.clone()));
    assert!(code(result).starts_with("KW-4"));
    assert!(!key.exists());

    // Reading needs no secrets, and signing without them is refused.
    let mut device = Device::open_existing_readonly(dir.path()).unwrap();
    assert!(device.verify_replay().unwrap().projections_match);
    assert_eq!(code(device.sign_weave_record_digest(DIGEST)), "KW-6001");
    assert_eq!(code(device.record_time_anchor("anchor", NOW, 0)), "KW-6001");
    assert_eq!(
        code(device.import_receipt_bundle(&bundle(&[], &[], &[]))),
        "KW-6001"
    );
}

/// KW-8012: a record that this device did not make stops its signatures, also after a restart.
#[test]
fn a_foreign_record_stops_the_device() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    device.sign_weave_record_digest(DIGEST).unwrap();
    assert!(!device.status().unwrap().identity_diverged);

    let (recovered, _) = recover(&template(0).chain, &template(0).recovery, &[]);
    // In a bundle as well as in a file.
    let report = device
        .import_receipt_bundle(&bundle(&[&recovered], &[], &[]))
        .unwrap();
    assert_eq!(report.identity_records_imported, 1);
    assert_eq!(events(&device, "local_identity_diverged").len(), 1);

    let stopped = |device: &mut Device| {
        assert!(device.status().unwrap().identity_diverged);
        assert_eq!(code(device.sign_weave_record_digest(DIGEST)), "KW-8012");
        assert_eq!(code(device.sign_weave_manifest_digest(DIGEST)), "KW-8012");
        assert_eq!(
            code(device.prepare_delivery(request(&digest, 1, &[]))),
            "KW-8012"
        );
        assert_eq!(
            code(device.commit_delivery(&proposal.proposal_id, vec![])),
            "KW-8012"
        );
        assert!(device.list_receipts().unwrap().is_empty());
        assert_replays(device);
    };
    stopped(&mut device);
    drop(device);
    stopped(&mut open(&dir, &clock));
}

/// S-04, IDS-11: the local identity is nobody's peer.
#[test]
fn the_own_identity_is_not_a_peer() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let id = device.identity_id().to_owned();
    let file = device.export_own_identity().unwrap().remove(0);
    assert_eq!(
        code(device.add_peer(&id, &file, "me", &[PeerRole::Executor, PeerRole::Witness])),
        "KW-6001"
    );
    assert!(device.list_peers().unwrap().is_empty());
    let report = device.import_identity_records(&file).unwrap();
    assert_eq!((report.records_added, report.records_known), (0, 1));
    assert!(!device.status().unwrap().identity_diverged);
}

/// No secret in what the device shows of itself.
#[test]
fn debug_output_and_events_hold_no_secrets() {
    let clock = FixedClock::new(NOW);
    let (_dir, device) = bare_device(0, &clock);
    let debug = format!("{device:?}");
    assert!(debug.contains(device.identity_id()));
    assert!(!debug.to_lowercase().contains("secret"));
    let sink = file(Path::new("/nowhere/x"), "a very private passphrase");
    let error = create(Path::new("/nowhere/device"), &sink).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("private passphrase"));
}

/// The other tests use the smaller suite. This is the one that devices get.
#[test]
fn a_device_with_the_default_suite_works() {
    let clock = FixedClock::new(NOW);
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("device");
    let options = kw_kernel::DeviceOptions::default();
    let clock = Arc::new(clock);
    drop(Device::create(&dir, &MemoryRecovery::default(), clock.clone(), &options).unwrap());
    let mut device = Device::open_with_clock(&dir, clock).unwrap();
    assert_eq!(device.key_ref().suite, "id-MLDSA87-ECDSA-P384-SHA512");
    trust_issuer(&mut device);
    device.record_time_anchor("anchor", NOW, 0).unwrap();
    device
        .register_stock("food-1", "FOOD", "RATION", 5)
        .unwrap();
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 1, &[]);
    assert_replays(&device);
}

/// R4-6: the data directory is recognised by what it is, not by how its path is written.
#[test]
fn a_recovery_file_in_the_data_directory_is_refused_under_any_path() {
    let dir = device_dir(0);
    let real = dir.path().canonicalize().unwrap();
    let nested = real.join("nested");
    std::fs::create_dir(&nested).unwrap();
    let mut paths = vec![real.clone(), nested];
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    paths.push(link);
    // On macOS the same directory has a second real path.
    let firmlink = Path::new("/System/Volumes/Data").join(real.strip_prefix("/").unwrap());
    if cfg!(target_os = "macos") {
        assert!(firmlink.exists());
        paths.push(firmlink);
    }
    for path in paths {
        let sink = file(&path.join("r.json"), "correct horse battery staple");
        assert_eq!(code(sink.check(dir.path())), "KW-6001", "{path:?}");
    }
    let outside = file(&links.path().join("r.json"), "correct horse battery staple");
    outside.check(dir.path()).unwrap();
}

/// R4-5, R4-7: a forgotten copy, and a place that cannot hold a private file, are found before
/// any key is made, and the check itself leaves nothing.
#[test]
fn a_recovery_file_is_refused_beside_a_copy_and_where_it_cannot_be_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("device");
    let target = root.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let sink = file(&target.join("r.json"), "correct horse battery staple");
    let left = target.join(".r.json.0123456789abcdef.tmp");
    std::fs::write(&left, "a complete copy").unwrap();
    let error = create(&dir, &sink).unwrap_err();
    assert_eq!(error.code(), "KW-6001");
    assert!(
        error.detail().contains(left.to_str().unwrap()),
        "{}",
        error.detail()
    );
    std::fs::remove_file(&left).unwrap();

    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o500)).unwrap();
    let result = create(&dir, &sink);
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.code(), "KW-6001");
    assert!(error.detail().contains("exFAT"), "{}", error.detail());
    assert!(!dir.exists());

    sink.check(&dir).unwrap();
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
}
