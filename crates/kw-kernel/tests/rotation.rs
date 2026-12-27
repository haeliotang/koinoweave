// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device replaces its own key: by itself, by the authority of the recovery key, and into a
//! new directory.

mod common;

use common::*;
use kw_contract::{
    IdentityChain, InteropKeyBinding, LedgerCheckpoint, RecoverReason, RevokeReason,
};
use kw_crypto::{SecretKey, Suite, Tightening};
use kw_kernel::{
    Device, FixedClock, KernelError, KeyChangeReport, PeerRole, RecoverOptions, RecoverySink,
};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn sealed(device: &Device, name: &str) -> Vec<u8> {
    let conn = device.storage().connection();
    let query = "SELECT sealed FROM secrets WHERE name = ?1";
    conn.query_row(query, [name], |row| row.get(0)).unwrap()
}

/// Is `needle` in any file of the data directory?
fn on_disk(dir: &Path, needle: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let content = std::fs::read(entry.unwrap().path()).unwrap();
        content.windows(needle.len()).any(|part| part == needle)
    })
}

fn state(device: &Device) -> String {
    device.status().unwrap().identity_state
}

/// The new key is in force, bound, stored and used; the ledger says so.
fn assert_changed(device: &Device, report: &KeyChangeReport, event: &str) {
    let status = device.status().unwrap();
    assert_eq!(status.identity_state, "ACTIVE");
    assert!(!status.identity_diverged);
    assert_eq!(
        (&status.key_id, status.key_epoch),
        (&report.key_id, report.key_epoch)
    );
    assert_eq!(status.public_key, report.public_key);
    assert_eq!(status.suite, report.suite);
    assert_eq!(status.wr_key_id, report.wr_key_id);
    assert_eq!(device.key_ref().key_id.as_str(), report.key_id);
    let bindings = device.interop_bindings(device.identity_id()).unwrap();
    assert!(bindings.iter().any(|text| {
        let binding = InteropKeyBinding::parse(text.as_bytes()).unwrap();
        binding.wr_key_id == report.wr_key_id
            && binding.signature.signer.key_id.as_str() == report.key_id
    }));
    let changed = events(device, event).pop().unwrap();
    assert_eq!(changed["key_id"], report.key_id.as_str());
    // The checkpoint is by the new key and covers the change.
    let checkpoint = LedgerCheckpoint::parse(report.checkpoint.as_bytes()).unwrap();
    assert_eq!(
        checkpoint.signature.signer.key_id.as_str(),
        report.key_id.as_str()
    );
    assert_eq!(checkpoint.seq + 1, status.event_count);
    device.sign_weave_record_digest(DIGEST).unwrap();
    assert_replays(device);
}

fn recover_with(
    device: &mut Device,
    n: usize,
    options: &RecoverOptions,
) -> Result<KeyChangeReport, KernelError> {
    let sink = MemoryRecovery::default();
    device.recover_identity(&recovery_file(n), options, &sink, &[])
}

#[test]
fn a_rotation_replaces_the_key_and_destroys_the_old_one() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 1, &[]);
    let prepared = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    let before = device.status().unwrap();
    let old_secret = sealed(&device, "device-key");
    let weave_secret = sealed(&device, "wr-interop");
    assert!(on_disk(dir.path(), &old_secret));

    let report = device.rotate_identity(&rotation(), &[]).unwrap();
    assert_eq!((before.key_epoch, report.key_epoch), (0, 1));
    assert_ne!(before.key_id, report.key_id);
    assert_eq!(before.suite, report.suite);
    assert!(report.compromised_key_ids.is_empty());
    assert_changed(&device, &report, "identity_rotated");
    // The WR key is another secret and stays.
    assert!(!report.wr_key_changed);
    assert_eq!(before.wr_key_id, report.wr_key_id);
    assert_eq!(sealed(&device, "wr-interop"), weave_secret);
    let id = device.identity_id().to_owned();
    assert_eq!(device.interop_bindings(&id).unwrap().len(), 2);
    // Neither in the database nor in its log.
    assert!(report.old_secret_erased);
    assert!(!on_disk(dir.path(), &old_secret));

    // A draft that names the old key cannot be signed any more; its stock is not lost.
    assert_eq!(
        code(device.commit_delivery(&prepared.proposal_id, vec![])),
        "KW-8004"
    );
    device.cancel_delivery(&prepared.proposal_id).unwrap();
    let receipt = deliver(&mut device, &digest, 1, &[]);
    assert_eq!(receipt.executor_key_epoch, 1);
    assert_replays(&device);
    drop(device);
    let device = open(&dir, &clock);
    assert_eq!(device.key_ref().key_epoch, 1);
    assert_eq!(device.list_receipts().unwrap().len(), 2);
    assert_replays(&device);
}

/// Others follow with the exported records, and need no new decision.
#[test]
fn peers_follow_a_rotation() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut executor) = station(0, &clock);
    let (_dir2, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &executor);
    let envelope = capability(|e| e.constraints.maximum_offline_uses = 5);
    let digest = admit(&mut executor, &envelope);
    deliver(&mut executor, &digest, 1, &[]);
    let options = kw_kernel::RotateOptions {
        suite: Some(Suite::MlDsa87EcdsaP384),
        ..rotation()
    };
    let report = executor.rotate_identity(&options, &[]).unwrap();
    assert_eq!(report.suite, "id-MLDSA87-ECDSA-P384-SHA512");
    deliver(&mut executor, &digest, 1, &[]);
    let import = coordinator
        .import_receipt_bundle(exported(&executor).as_bytes())
        .unwrap();
    assert_eq!((import.receipts_imported, import.issues.len()), (2, 0));
    let peer = coordinator.list_peers().unwrap().remove(0);
    assert_eq!(
        (peer.key_epoch, peer.key_id),
        (Some(1), Some(report.key_id))
    );
    assert_replays(&coordinator);
    assert_replays(&executor);
}

#[test]
fn a_handle_from_before_the_rotation_is_refused() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = bare_device(0, &clock);
    let mut stale = open(&dir, &clock);
    device.rotate_identity(&rotation(), &[]).unwrap();
    assert_eq!(code(stale.record_time_anchor("a", NOW, 0)), "KW-6001");
    assert_eq!(code(stale.sign_weave_record_digest(DIGEST)), "KW-6001");
    assert_eq!(code(stale.rotate_identity(&rotation(), &[])), "KW-6001");
    assert_eq!(code(stale.create_checkpoint()), "KW-6001");
    // What it shows is what is stored.
    assert_eq!(stale.status().unwrap().key_epoch, 1);
    assert_eq!(stale.audit_snapshot().unwrap().key_epoch, 1);
    assert_eq!(event_count(&device), 3);
    assert_replays(&stale);
}

/// The old sealed key can stay in the write-ahead log while somebody reads. It is said, and the
/// next open removes it.
#[test]
fn a_blocked_log_is_emptied_at_the_next_open() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = bare_device(0, &clock);
    let old_secret = sealed(&device, "device-key");
    let reader = open(&dir, &clock);
    let snapshot = reader
        .storage()
        .connection()
        .unchecked_transaction()
        .unwrap();
    assert_eq!(kw_storage::event_count(&snapshot).unwrap(), 1);
    let report = device.rotate_identity(&rotation(), &[]).unwrap();
    assert!(!report.old_secret_erased);
    drop(snapshot);
    drop(reader);
    drop(device);
    let device = open(&dir, &clock);
    assert!(!on_disk(dir.path(), &old_secret));
    assert_replays(&device);
}

/// `accept_until` cannot lie in the past, which would be a hidden claim of compromise.
#[test]
fn a_rotation_with_an_end_in_the_past_is_refused() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let options = kw_kernel::RotateOptions {
        accept_until_unix: NOW - 1,
        ..rotation()
    };
    assert_eq!(code(device.rotate_identity(&options, &[])), "KW-1001");
    assert_eq!(event_count(&device), 1);
    assert_eq!(device.key_ref().key_epoch, 0);
}

/// An old copy of the database must not rotate: that would fork the identity.
#[test]
fn a_restored_copy_is_recognised() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = bare_device(0, &clock);
    let old_copy = copy_dir(dir.path());
    device.create_checkpoint().unwrap();
    // It covers the first one, which the copy does not have.
    let before_rotation = [device.create_checkpoint().unwrap().into_bytes()];
    let report = device.rotate_identity(&rotation(), &[]).unwrap();
    let newer = device.export_own_identity().unwrap();
    let checkpoint = report.checkpoint.into_bytes();

    let mut restored = open(&old_copy, &clock);
    let options = kw_kernel::RotateOptions {
        newer_records: newer.clone(),
        ..rotation()
    };
    assert_eq!(code(restored.rotate_identity(&options, &[])), "KW-8012");
    let refused = restored.rotate_identity(&rotation(), &before_rotation);
    assert_eq!(code(refused), "KW-4006");
    // Signed by a key that the copy does not know, so by ruling R6 it proves nothing here. The
    // rotation is refused all the same, and the reason still says what the hashes show.
    let shown = [checkpoint.clone()];
    let refused = restored.rotate_identity(&rotation(), &shown).unwrap_err();
    assert_eq!(refused.code(), "KW-1006");
    let detail = refused.detail();
    assert!(detail.contains("an old copy was restored"), "{detail}");
    assert_eq!(event_count(&restored), 1);
    // The device itself passes both checks.
    device.rotate_identity(&options, &shown).unwrap();

    // Records of another identity are a mistake, not an answer.
    let options = kw_kernel::RotateOptions {
        newer_records: vec![issuer().file()],
        ..rotation()
    };
    assert_eq!(code(device.rotate_identity(&options, &[])), "KW-8007");

    // The way back is a recovery that knows the newer records.
    let options = RecoverOptions {
        newer_records: device.export_own_identity().unwrap(),
        ..recovery(RecoverReason::DeviceLoss)
    };
    let sink = MemoryRecovery::default();
    for (checkpoints, expected) in [(&before_rotation, "KW-4006"), (&shown, "KW-1006")] {
        let refused = restored.recover_identity(&recovery_file(0), &options, &sink, checkpoints);
        assert_eq!(code(refused), expected);
    }
    assert!(sink.0.lock().unwrap().is_none());
    let report = restored
        .recover_identity(&recovery_file(0), &options, &sink, &[])
        .unwrap();
    assert_changed(&restored, &report, "identity_recovered");
    device
        .import_identity_records(&restored.export_own_identity().unwrap()[0])
        .unwrap();
    assert!(device.status().unwrap().identity_diverged);
}

#[test]
fn a_recovery_after_a_compromise_replaces_every_key() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    device.rotate_identity(&rotation(), &[]).unwrap();
    let before = device.status().unwrap();
    let secrets = [sealed(&device, "device-key"), sealed(&device, "wr-interop")];
    let options = RecoverOptions {
        compromised_epochs: vec![0],
        new_recovery_key: true,
        ..recovery(RecoverReason::KeyCompromise)
    };
    let sink = MemoryRecovery::default();
    let report = device
        .recover_identity(&recovery_file(0), &options, &sink, &[])
        .unwrap();
    assert_eq!(report.key_epoch, 65536);
    assert!(report.wr_key_changed);
    assert_ne!(report.wr_key_id, before.wr_key_id);
    assert_eq!(report.compromised_key_ids.len(), 2);
    assert!(report.compromised_key_ids.contains(&before.key_id));
    assert_changed(&device, &report, "identity_recovered");
    for secret in secrets {
        assert!(!on_disk(dir.path(), &secret));
    }

    // The first recovery file is of no use any more, the new one is.
    let options = recovery(RecoverReason::KeyCompromise);
    assert_eq!(code(recover_with(&mut device, 0, &options)), "KW-8004");
    let report = device
        .recover_identity(&sink.opened(), &options, &MemoryRecovery::default(), &[])
        .unwrap();
    assert_eq!(report.key_epoch, 2 * 65536);
    assert_changed(&device, &report, "identity_recovered");
    drop(device);
    assert_replays(&open(&dir, &clock));
}

/// Nothing changes unless the recovery key is safe.
#[test]
fn a_recovery_file_that_cannot_be_written_stops_the_recovery() {
    struct Failing(bool);
    impl RecoverySink for Failing {
        fn check(&self, _: &Path) -> Result<(), KernelError> {
            match self.0 {
                true => Err(KernelError::invalid_state("refused")),
                false => Ok(()),
            }
        }
        fn store(&self, _: &IdentityChain, _: &SecretKey) -> Result<(), KernelError> {
            Err(KernelError::invalid_state("the disk is gone"))
        }
    }
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let options = recovery(RecoverReason::KeyCompromise);
    for sink in [Failing(true), Failing(false)] {
        let result = device.recover_identity(&recovery_file(0), &options, &sink, &[]);
        assert_eq!(code(result), "KW-6001");
        assert_eq!(event_count(&device), 1);
        device.sign_weave_record_digest(DIGEST).unwrap();
        assert_replays(&device);
    }
    let root = tempfile::tempdir().unwrap();
    let new = root.path().join("new");
    let clock = Arc::new(clock);
    let result = Device::recover_new(
        &new,
        &recovery_file(0),
        &options,
        &Failing(false),
        clock.clone(),
        "x",
    );
    assert_eq!(code(result), "KW-6001");
    assert_eq!(code(Device::open(&new)), "KW-6004");
}

/// The recovery key of another identity, and a suite that did not fail.
#[test]
fn a_recovery_that_cannot_help_is_refused() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let options = recovery(RecoverReason::KeyCompromise);
    assert_eq!(code(recover_with(&mut device, 1, &options)), "KW-8004");
    let options = recovery(RecoverReason::AlgorithmFailure);
    assert_eq!(code(recover_with(&mut device, 0, &options)), "KW-8007");
    let options = RecoverOptions {
        compromised_epochs: vec![9],
        ..recovery(RecoverReason::KeyCompromise)
    };
    assert_eq!(code(recover_with(&mut device, 0, &options)), "KW-8007");
    assert_eq!(event_count(&device), 1);

    let final_revocation = {
        let chain = &template(0).chain;
        let head = chain.state().unwrap().head.unwrap();
        let reason = kw_contract::RevokeReason::Ceased;
        let policy = kw_crypto::Policy::builtin();
        let record = chain
            .revoke_final(&template(0).recovery, &head, reason, ts(NOW), &policy)
            .unwrap();
        records_file(&with(chain, &record))
    };
    device.import_identity_records(&final_revocation).unwrap();
    assert_eq!(state(&device), "REVOKED");
    let options = recovery(RecoverReason::KeyCompromise);
    assert_eq!(code(recover_with(&mut device, 0, &options)), "KW-8010");
    assert_eq!(code(device.rotate_identity(&rotation(), &[])), "KW-8012");
    assert_replays(&device);
}

/// STOPPED and CONFLICT end with a recovery.
#[test]
fn a_recovery_ends_a_stop_and_a_conflict() {
    let clock = FixedClock::new(NOW);
    let options = recovery(RecoverReason::KeyCompromise);

    // The thief's copy of the device rotates first, then the owner does.
    let (dir, mut device) = bare_device(0, &clock);
    let copy = copy_dir(dir.path());
    let mut thief = open(&copy, &clock);
    thief.rotate_identity(&rotation(), &[]).unwrap();
    device.rotate_identity(&rotation(), &[]).unwrap();
    device
        .import_identity_records(&thief.export_own_identity().unwrap()[0])
        .unwrap();
    assert_eq!(state(&device), "CONFLICT");
    assert_eq!(code(device.sign_weave_record_digest(DIGEST)), "KW-8012");
    assert_eq!(code(device.rotate_identity(&rotation(), &[])), "KW-8012");
    let report = recover_with(&mut device, 0, &options).unwrap();
    assert_eq!(report.compromised_key_ids.len(), 2, "both branches");
    assert_changed(&device, &report, "identity_recovered");

    // Somebody with the key stopped the identity.
    let (dir, device) = bare_device(1, &clock);
    let conn = device.storage().connection();
    let keystore = kw_storage::open_device(dir.path()).unwrap().1;
    let purposes = kw_contract::OPERATIONAL_PURPOSES;
    let signer = device.key_ref().clone();
    let key =
        kw_storage::open_signing_secret(conn, &keystore, "device-key", &signer, &purposes).unwrap();
    let chain = &template(1).chain;
    let policy = kw_crypto::Policy::builtin();
    let reason = kw_contract::RevokeReason::KeyCompromise;
    let stop = chain
        .revoke_operational(&key, reason, ts(NOW), &policy)
        .unwrap();
    let mut device = device;
    device
        .import_identity_records(&records_file(&with(chain, &stop)))
        .unwrap();
    assert_eq!(state(&device), "STOPPED");
    let report = recover_with(&mut device, 1, &options).unwrap();
    assert_changed(&device, &report, "identity_recovered");
}

/// The operator stops the identity with its own key, and ends it with the recovery file alone.
#[test]
fn the_operator_stops_and_ends_an_identity() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let (_dir2, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &device);
    let digest = admit(&mut device, &capability(|_| ()));
    deliver(&mut device, &digest, 1, &[]);

    device.stop_identity(RevokeReason::Ceased).unwrap();
    assert_eq!(state(&device), "STOPPED");
    assert_eq!(events(&device, "local_identity_diverged").len(), 1);
    assert_eq!(code(device.create_checkpoint()), "KW-8012");
    assert_eq!(code(device.stop_identity(RevokeReason::Ceased)), "KW-8012");
    assert_replays(&device);
    let stopped = device.export_own_identity().unwrap();
    let report = coordinator.import_identity_records(&stopped[0]).unwrap();
    assert_eq!(report.state, "STOPPED");

    // A recovery is still possible; the file from before it can end the identity all the same.
    let options = recovery(RecoverReason::DeviceLoss);
    recover_with(&mut device, 0, &options).unwrap();
    assert_eq!(state(&device), "ACTIVE");
    let policy = kw_crypto::Policy::builtin();
    let files =
        kw_kernel::revoke_identity(&recovery_file(0), RevokeReason::Ceased, NOW, &policy).unwrap();
    assert_eq!(files.len(), 1);
    for holder in [&mut device, &mut coordinator] {
        let report = holder.import_identity_records(&files[0]).unwrap();
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert_eq!(report.state, "REVOKED");
        assert_replays(holder);
    }
    assert_eq!(code(recover_with(&mut device, 0, &options)), "KW-8010");
}

fn recover_new(
    sink: &MemoryRecovery,
    opened: &kw_kernel::OpenedRecovery,
    options: &RecoverOptions,
) -> Result<(TempDir, Device, KeyChangeReport), KernelError> {
    let root = tempfile::tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(NOW));
    let dir = root.path().join("device");
    let (device, report) = Device::recover_new(dir, opened, options, sink, clock, "new")?;
    Ok((root, device, report))
}

/// The laptop is gone; there is only the recovery file.
#[test]
fn an_identity_is_recovered_into_a_new_directory() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut lost) = station(0, &clock);
    let (_dir2, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &lost);
    lost.rotate_identity(&rotation(), &[]).unwrap();
    let newest = lost.export_own_identity().unwrap();
    coordinator.import_identity_records(&newest[0]).unwrap();

    let options = RecoverOptions {
        newer_records: newest,
        ..recovery(RecoverReason::DeviceLoss)
    };
    let sink = MemoryRecovery::default();
    let (root, mut device, report) = recover_new(&sink, &recovery_file(0), &options).unwrap();
    assert_eq!(device.identity_id(), lost.identity_id());
    assert_eq!(report.key_epoch, 65536);
    assert!(report.wr_key_changed);
    assert_eq!(report.compromised_key_ids, [lost.key_ref().key_id.as_str()]);
    let status = device.status().unwrap();
    assert_eq!((status.event_count, status.identity_diverged), (2, false));
    assert_eq!(status.wr_key_id, report.wr_key_id);
    assert_ne!(status.wr_key_id, lost.wr_key_id());
    assert_eq!(device.list_checkpoints().unwrap(), [report.checkpoint]);
    assert_replays(&device);

    // The coordinator goes on with it and not with the lost one.
    let file = device.export_own_identity().unwrap();
    coordinator.import_identity_records(&file[0]).unwrap();
    trust_issuer(&mut device);
    device.record_time_anchor("a", NOW, 0).unwrap();
    device
        .register_stock("food-1", "FOOD", "RATION", 5)
        .unwrap();
    let envelope = capability(|_| {});
    let digest = admit(&mut device, &envelope);
    deliver(&mut device, &digest, 1, &[]);
    let digest = admit(&mut lost, &envelope);
    deliver(&mut lost, &digest, 1, &[]);
    let import = |coordinator: &mut Device, from: &Device| {
        coordinator
            .import_receipt_bundle(exported(from).as_bytes())
            .unwrap()
    };
    assert_eq!(import(&mut coordinator, &device).receipts_imported, 1);
    let refused = import(&mut coordinator, &lost);
    assert_eq!(
        (refused.receipts_imported, refused.receipts_rejected),
        (0, 1)
    );
    assert_replays(&coordinator);

    // An existing device is never replaced.
    let clock = Arc::new(clock);
    let dir = root.path().join("device");
    let again = Device::recover_new(&dir, &sink.opened(), &options, &sink, clock, "new");
    assert_eq!(code(again), "KW-6001");
    drop(device);
    assert_replays(&Device::open(&dir).unwrap());
}

/// What the warning is about: two recoveries that do not know of each other.
#[test]
fn an_outdated_recovery_file_ends_in_conflict() {
    let options = RecoverOptions {
        new_recovery_key: true,
        ..recovery(RecoverReason::DeviceLoss)
    };
    let sink = MemoryRecovery::default();
    let (_a, first, _) = recover_new(&sink, &recovery_file(0), &options).unwrap();
    let (_b, second, _) = recover_new(&sink, &recovery_file(0), &options).unwrap();
    let clock = FixedClock::new(NOW);
    let (_dir, mut coordinator) = bare_device(1, &clock);
    add_station(&mut coordinator, &first);
    coordinator
        .import_identity_records(&second.export_own_identity().unwrap()[0])
        .unwrap();
    assert_eq!(coordinator.list_peers().unwrap()[0].state, "CONFLICT");

    // With the newer record at hand the outdated file is refused instead.
    let options = RecoverOptions {
        newer_records: first.export_own_identity().unwrap(),
        ..options
    };
    assert_eq!(
        code(recover_new(&sink, &recovery_file(0), &options).map(|_| ())),
        "KW-8004"
    );
    let options = RecoverOptions {
        newer_records: coordinator.export_identity(first.identity_id()).unwrap(),
        ..options
    };
    assert_eq!(
        code(recover_new(&sink, &recovery_file(0), &options).map(|_| ())),
        "KW-8008"
    );
}

/// Drill: the suite of everybody's keys falls. Device and issuer move to the other suite, and
/// what they did before stays readable.
#[test]
fn algorithm_failure_drill() {
    let clock = FixedClock::new(NOW);
    let (dir, mut executor) = station(0, &clock);
    let (_dir2, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &executor);
    let envelope = capability(|_| {});
    let digest = admit(&mut executor, &envelope);
    deliver(&mut executor, &digest, 1, &[]);
    coordinator
        .import_receipt_bundle(exported(&executor).as_bytes())
        .unwrap();

    let ban = Tightening::forbid(SUITE, None);
    for device in [&mut executor, &mut coordinator] {
        assert!(device.tighten_crypto_policy(&ban).unwrap());
        assert_replays(device);
    }
    assert_ne!(authority(&executor, &digest), "ACTIVE");
    assert!(executor.create_checkpoint().is_err());
    assert!(executor.rotate_identity(&rotation(), &[]).is_err());

    let other = Suite::MlDsa87EcdsaP384;
    let options = RecoverOptions {
        suite: Some(other),
        ..recovery(RecoverReason::AlgorithmFailure)
    };
    let wr_key_id = executor.wr_key_id();
    let report = recover_with(&mut executor, 0, &options).unwrap();
    assert_eq!(report.suite, other.id());
    // Ed25519 inside the composite key failed, not this key.
    assert!(!report.wr_key_changed);
    assert_eq!(report.wr_key_id, wr_key_id);
    assert_changed(&executor, &report, "identity_recovered");

    // The issuer does the same without a device.
    let opened = kw_kernel::OpenedRecovery {
        recovery_key: SecretKey::from_secret_bytes(
            Suite::SlhDsaSha2_192s,
            &issuer().recovery.to_secret_bytes(),
        )
        .unwrap(),
        chain: issuer().chain.clone(),
    };
    let role = kw_contract::BindingRole::Issuer;
    let policy = executor.crypto_policy().unwrap();
    let change = kw_kernel::recover_identity(&opened, None, role, &options, NOW, &policy).unwrap();
    let issuer_file = records_file(&change.chain);
    let station_file = executor.export_own_identity().unwrap().remove(0);
    for device in [&mut executor, &mut coordinator] {
        device.import_identity_records(&issuer_file).unwrap();
    }
    coordinator.import_identity_records(&station_file).unwrap();
    let peer = coordinator.list_peers().unwrap().remove(0);
    assert_eq!(peer.key_epoch, Some(65536));
    assert_eq!(peer.suite.as_deref(), Some(other.id()));

    let envelope = capability_by(change.signer().clone(), &change.signing, |_| {});
    let new_digest = admit(&mut executor, &envelope);
    deliver(&mut executor, &new_digest, 1, &[]);
    let import = coordinator
        .import_receipt_bundle(exported(&executor).as_bytes())
        .unwrap();
    assert_eq!(import.receipts_imported, 1, "{:?}", import.issues);
    // The old capability is not usable, but its receipt is still there.
    assert_eq!(authority(&executor, &digest), "REVOKED");
    assert_eq!(coordinator.list_receipts().unwrap().len(), 2);
    for device in [&executor, &coordinator] {
        assert_replays(device);
    }
    drop(executor);
    let executor = open(&dir, &clock);
    assert_eq!(executor.key_ref().suite, other.id());
    assert_replays(&executor);
}

/// Drill: somebody has a copy of the device and uses it.
#[test]
fn stolen_key_drill() {
    let clock = FixedClock::new(NOW);
    let (dir, mut owner) = station(0, &clock);
    let (_dir2, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &owner);
    let copy = copy_dir(dir.path());
    let mut thief = open(&copy, &clock);
    let envelope = capability(|e| e.constraints.maximum_offline_uses = 9);

    // The thief replaces the key, and the coordinator follows: it cannot know better.
    thief.rotate_identity(&rotation(), &[]).unwrap();
    let digest = admit(&mut thief, &envelope);
    deliver(&mut thief, &digest, 1, &[]);
    let import = |coordinator: &mut Device, from: &Device| {
        coordinator
            .import_receipt_bundle(exported(from).as_bytes())
            .unwrap()
    };
    assert_eq!(import(&mut coordinator, &thief).receipts_imported, 1);
    // The owner sees it as soon as the records arrive.
    let theirs = coordinator.export_identity(owner.identity_id()).unwrap();
    owner.import_identity_records(&theirs[0]).unwrap();
    assert_eq!(code(owner.sign_weave_record_digest(DIGEST)), "KW-8012");

    let report = recover_with(&mut owner, 0, &recovery(RecoverReason::KeyCompromise)).unwrap();
    assert_changed(&owner, &report, "identity_recovered");
    assert!(report.wr_key_changed);
    assert!(
        report
            .compromised_key_ids
            .contains(&thief.key_ref().key_id.to_string())
    );
    let file = owner.export_own_identity().unwrap().remove(0);
    coordinator.import_identity_records(&file).unwrap();
    // Nothing new by the thief counts, whatever they do.
    deliver(&mut thief, &digest, 1, &[]);
    assert_eq!(import(&mut coordinator, &thief).receipts_imported, 0);
    thief.rotate_identity(&rotation(), &[]).unwrap();
    deliver(&mut thief, &digest, 1, &[]);
    assert_eq!(import(&mut coordinator, &thief).receipts_imported, 0);
    let peer = coordinator.list_peers().unwrap().remove(0);
    assert_eq!(peer.key_id.as_deref(), Some(report.key_id.as_str()));
    assert_eq!(peer.state, "ACTIVE");
    // Not even by themselves, once they learn of the recovery.
    thief.import_identity_records(&file).unwrap();
    assert_eq!(code(thief.sign_weave_record_digest(DIGEST)), "KW-8012");

    let digest = admit(&mut owner, &envelope);
    deliver(&mut owner, &digest, 2, &[]);
    assert_eq!(import(&mut coordinator, &owner).receipts_imported, 1);
    for device in [&owner, &coordinator, &thief] {
        assert_replays(device);
    }
}

/// S-07: replay judges each event with what was known then.
#[test]
fn history_replays_after_every_kind_of_change() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    device
        .add_peer(peer().id(), &peer().file(), "p", &[PeerRole::Executor])
        .unwrap();
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 1, &[witness1()]);
    let foreign = foreign_receipt(
        &peer().signer(),
        &peer().key,
        &kw_kernel::Digest::parse_prefixed(&digest).unwrap(),
        &[witness2()],
        NOW,
        |_| {},
    );
    device
        .import_receipt_bundle(&bundle(&[], &[], &[&foreign]))
        .unwrap();
    device.rotate_identity(&rotation(), &[]).unwrap();
    assert_replays(&device);
    device.reconcile().unwrap();
    device.create_checkpoint().unwrap();
    for chain in [
        issuer().rotated(NOW + DAY).0,
        peer().revoked(),
        witness1().recovered().0,
        witness2().stopped(),
    ] {
        device
            .import_identity_records(&records_file(&chain))
            .unwrap();
        assert_replays(&device);
    }
    device.reconcile().unwrap();
    device
        .tighten_crypto_policy(&Tightening::forbid(Suite::MlDsa87EcdsaP384, None))
        .unwrap();
    device.revoke_trusted_issuer(issuer().id(), "done").unwrap();
    device.revoke_peer(peer().id(), None, "done").unwrap();
    recover_with(&mut device, 0, &recovery(RecoverReason::DeviceLoss)).unwrap();
    device.rotate_identity(&rotation(), &[]).unwrap();
    device.rotate_kek().unwrap();
    device
        .tighten_crypto_policy(&Tightening::forbid(SUITE, None))
        .unwrap();
    assert_replays(&device);
    drop(device);
    assert_replays(&open(&dir, &clock));
    assert_replays(&Device::open_existing_readonly(dir.path()).unwrap());
}

/// Making and changing an identity without a device, as an issuer directory does.
#[test]
fn an_issuer_binding_is_stored_once() {
    let clock = FixedClock::new(NOW);
    let policy = kw_crypto::Policy::builtin();
    let role = kw_contract::BindingRole::Issuer;
    let made = kw_kernel::new_identity(role, SUITE, None, NOW, &policy).unwrap();
    let weave = made.new_weave.as_ref().unwrap();
    let (_dir, mut device) = bare_device(0, &clock);
    let text = made.binding.to_canonical().unwrap();
    assert_eq!(
        code(device.store_issuer_binding(text.as_bytes())),
        "KW-1006"
    );
    let id = made.chain.identity_id().to_string();
    device
        .add_trusted_issuer(&id, &records_file(&made.chain), terms())
        .unwrap();
    device.store_issuer_binding(text.as_bytes()).unwrap();
    let count = event_count(&device);
    device.store_issuer_binding(text.as_bytes()).unwrap();
    assert_eq!(event_count(&device), count);
    assert_eq!(device.interop_bindings(&id).unwrap(), [text]);
    let bind = |signer, weave, role, key| {
        let binding =
            InteropKeyBinding::create(signer, role, ts(NOW), weave, key, &policy).unwrap();
        binding.to_canonical().unwrap().into_bytes()
    };
    // The signature is hedged, so a second binding has other bytes.
    let second = bind(made.signer().clone(), weave, role, &made.signing);
    assert_eq!(code(device.store_issuer_binding(&second)), "KW-6001");
    let device_role = kw_contract::BindingRole::Device;
    let wrong = bind(made.signer().clone(), weave, device_role, &made.signing);
    assert_eq!(code(device.store_issuer_binding(&wrong)), "KW-1001");
    // One WR key does not serve two identities.
    trust_issuer(&mut device);
    let foreign = bind(issuer().signer(), weave, role, &issuer().key);
    assert_eq!(code(device.store_issuer_binding(&foreign)), "KW-8004");

    let rotated = kw_kernel::rotate_identity(
        &made.chain,
        &made.signing,
        weave,
        role,
        &rotation(),
        NOW,
        &policy,
    )
    .unwrap();
    assert!(rotated.new_weave.is_none());
    let text = rotated.binding.to_canonical().unwrap();
    // The binding needs the records of its key.
    assert_eq!(
        code(device.store_issuer_binding(text.as_bytes())),
        "KW-1006"
    );
    device
        .import_identity_records(&records_file(&rotated.chain))
        .unwrap();
    device.store_issuer_binding(text.as_bytes()).unwrap();
    assert_replays(&device);
}

/// A handle that holds a replaced KEK seals nothing under it, and finds the new one by itself.
#[test]
fn a_replaced_kek_is_noticed() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = bare_device(0, &clock);
    let mut other = open(&dir, &clock);
    device.rotate_kek().unwrap();
    assert!(other.rotate_identity(&rotation(), &[]).is_err());
    assert_eq!(event_count(&other), 1);
    assert!(other.rotate_kek().is_err());
    // The error opened it again.
    other.rotate_identity(&rotation(), &[]).unwrap();
    other.rotate_kek().unwrap();
    drop((device, other));
    let device = open(&dir, &clock);
    assert_eq!(device.key_ref().key_epoch, 1);
    assert_replays(&device);

    let mut reader = Device::open_existing_readonly(dir.path()).unwrap();
    assert_eq!(code(reader.rotate_kek()), "KW-6001");
    assert_eq!(code(reader.rotate_identity(&rotation(), &[])), "KW-6001");
    let options = recovery(RecoverReason::DeviceLoss);
    assert_eq!(code(recover_with(&mut reader, 0, &options)), "KW-6001");
}

/// The parts of a key change that an issuer directory uses without a device.
#[test]
fn an_identity_outside_a_device_keeps_or_replaces_its_wr_key() {
    use kw_crypto::weave::WrSecretKey;
    let policy = kw_crypto::Policy::builtin();
    let role = kw_contract::BindingRole::Issuer;
    let adopted = WrSecretKey::generate().unwrap();
    let made = kw_kernel::new_identity(role, SUITE, Some(&adopted), NOW, &policy).unwrap();
    assert!(made.new_weave.is_none());
    let wr_key_id = adopted.public_key().key_id().to_string();
    assert_eq!(made.binding.wr_key_id, wr_key_id);
    let secret = made.new_recovery_key.as_ref().unwrap().to_secret_bytes();
    let opened = kw_kernel::OpenedRecovery {
        recovery_key: SecretKey::from_secret_bytes(Suite::SlhDsaSha2_192s, &secret).unwrap(),
        chain: made.chain.clone(),
    };
    let recover = |reason, suite| {
        let held = kw_kernel::Held {
            chain: &made.chain,
            signer: made.signer(),
            weave: &adopted,
        };
        let options = RecoverOptions {
            suite,
            ..recovery(reason)
        };
        kw_kernel::recover_identity(&opened, Some(held), role, &options, NOW, &policy).unwrap()
    };
    let kept = recover(
        RecoverReason::AlgorithmFailure,
        Some(Suite::MlDsa87EcdsaP384),
    );
    assert!(kept.new_weave.is_none());
    assert_eq!(kept.binding.wr_key_id, wr_key_id);
    let replaced = recover(RecoverReason::KeyCompromise, None);
    assert!(replaced.new_weave.is_some());
    assert_ne!(replaced.binding.wr_key_id, wr_key_id);
    for change in [&kept, &replaced] {
        assert_eq!(change.signer().key_epoch, 65536);
        assert_eq!(&change.chain.current_signer().unwrap(), change.signer());
        let context =
            kw_contract::VerifyContext::new(&change.chain, &policy, kw_crypto::Usage::New);
        change.binding.verify(&context).unwrap();
    }
}

/// R3-5: a compromised key, or one of an identity that is not ACTIVE, binds no WR key, and what
/// it bound before is not exported any more.
#[test]
fn only_an_accepted_key_binds_a_wr_key() {
    let clock = FixedClock::new(NOW);
    let policy = kw_crypto::Policy::builtin();
    let role = kw_contract::BindingRole::Issuer;
    let weave = kw_crypto::weave::WrSecretKey::generate().unwrap();
    let binding = InteropKeyBinding::create(
        issuer().signer(),
        role,
        ts(NOW),
        &weave,
        &issuer().key,
        &policy,
    )
    .unwrap()
    .to_canonical()
    .unwrap();
    for (chain, refused) in [
        (issuer().recovered().0, "KW-8009"),
        (issuer().stopped(), "KW-8010"),
        (issuer().revoked(), "KW-8010"),
    ] {
        let (_dir, mut device) = ready_device(0, &clock);
        let records = records_file(&chain);
        device.import_identity_records(&records).unwrap();
        assert_eq!(
            code(device.store_issuer_binding(binding.as_bytes())),
            refused
        );

        let (_dir, mut device) = ready_device(0, &clock);
        device.store_issuer_binding(binding.as_bytes()).unwrap();
        assert_eq!(
            device.interop_bindings(issuer().id()).unwrap(),
            std::slice::from_ref(&binding)
        );
        device.import_identity_records(&records).unwrap();
        assert!(device.interop_bindings(issuer().id()).unwrap().is_empty());
        assert_replays(&device);
    }
    // A key that only retired still counts.
    let (_dir, mut device) = ready_device(0, &clock);
    let (chain, _) = issuer().rotated(NOW + DAY);
    device
        .import_identity_records(&records_file(&chain))
        .unwrap();
    device.store_issuer_binding(binding.as_bytes()).unwrap();
    assert_eq!(device.interop_bindings(issuer().id()).unwrap(), [binding]);
}

/// R3-8: an identity recovered into a new directory cannot count what it delivered before, so it
/// says so, and does not deliver again under a capability that a bundle shows as used.
#[test]
fn a_recovered_identity_does_not_deliver_twice() {
    let clock = FixedClock::new(NOW);
    let (_a, mut lost) = station(0, &clock);
    let (_b, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &lost);
    let envelope = capability(|e| e.constraints.maximum_offline_uses = 1);
    let digest = admit(&mut lost, &envelope);
    deliver(&mut lost, &digest, 10, &[]);
    coordinator
        .import_receipt_bundle(exported(&lost).as_bytes())
        .unwrap();
    drop(lost);

    let root = tempfile::tempdir().unwrap();
    let (mut device, report) = Device::recover_new(
        root.path().join("device"),
        &recovery_file(0),
        &recovery(RecoverReason::DeviceLoss),
        &MemoryRecovery::default(),
        std::sync::Arc::new(clock.clone()),
        "new",
    )
    .unwrap();
    assert_eq!(
        report.warning.as_deref(),
        Some(kw_kernel::UNKNOWN_USE_WARNING)
    );
    trust_issuer(&mut device);
    device.record_time_anchor("anchor", NOW, 0).unwrap();
    device
        .register_stock("food-1", "FOOD", "RATION", 20)
        .unwrap();
    let report = device
        .import_receipt_bundle(exported(&coordinator).as_bytes())
        .unwrap();
    assert_eq!(
        (report.capabilities_imported, report.receipts_imported),
        (1, 0)
    );
    assert_eq!(report.issues.last().unwrap().code, "KW-8009");
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-6001"
    );
    // A capability issued afterwards is not affected.
    let fresh = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &fresh, 1, &[]);
    assert_replays(&device);
}

/// A receipt that nobody has yet when its key is declared compromised is lost to the others. The
/// one who recovers and the one who exports are told which.
#[test]
fn receipts_of_a_compromised_key_are_named() {
    let clock = FixedClock::new(NOW);
    let (_a, mut device) = station(0, &clock);
    let (_b, mut coordinator) = ready_device(1, &clock);
    add_station(&mut coordinator, &device);
    let digest = admit(&mut device, &capability(|_| ()));
    deliver(&mut device, &digest, 1, &[]);
    let old = device.list_receipts().unwrap()[0].receipt_digest.clone();
    let export = |device: &Device| device.export_receipt_bundle(None).unwrap();
    assert!(export(&device).compromised_receipts.is_empty());
    // A retired key is no compromised one.
    let report = device.rotate_identity(&rotation(), &[]).unwrap();
    assert!(report.compromised_receipts.is_empty());
    assert!(export(&device).compromised_receipts.is_empty());

    let options = RecoverOptions {
        compromised_epochs: vec![0],
        ..recovery(RecoverReason::KeyCompromise)
    };
    let report = device
        .recover_identity(&recovery_file(0), &options, &MemoryRecovery::default(), &[])
        .unwrap();
    assert_eq!(report.compromised_receipts, [old.as_str()]);
    // A receipt by the new key is not among them, and only the others are refused.
    deliver(&mut device, &digest, 1, &[]);
    let bundle = export(&device);
    assert_eq!(bundle.compromised_receipts, [old]);
    let report = coordinator
        .import_receipt_bundle(bundle.bundle_json.as_bytes())
        .unwrap();
    assert_eq!((report.receipts_imported, report.receipts_rejected), (1, 1));
    assert_eq!(report.issues.last().unwrap().code, "KW-8009");
}

/// The recovery made elsewhere put the key of this device off the line of recoveries, so the new
/// recovery follows that one and not the own key.
#[test]
fn a_recovery_follows_one_that_was_made_elsewhere() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    device.rotate_identity(&rotation(), &[]).unwrap();
    let (elsewhere, _) = recover(&template(0).chain, &template(0).recovery, &[]);
    device
        .import_identity_records(&records_file(&elsewhere))
        .unwrap();
    let report = device
        .recover_identity(
            &recovery_file(0),
            &recovery(RecoverReason::KeyCompromise),
            &MemoryRecovery::default(),
            &[],
        )
        .unwrap();
    assert_eq!(report.key_epoch, 2 * 65536);
    assert_eq!(state(&device), "ACTIVE");
    device.create_checkpoint().unwrap();
    assert_replays(&device);
}

/// A stop is the head then, and nothing can follow it: the recovery follows the record before.
#[test]
fn a_stopped_identity_is_recovered_into_a_new_directory() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut lost) = bare_device(0, &clock);
    lost.rotate_identity(&rotation(), &[]).unwrap();
    lost.stop_identity(RevokeReason::KeyCompromise).unwrap();
    let options = RecoverOptions {
        newer_records: lost.export_own_identity().unwrap(),
        ..recovery(RecoverReason::DeviceLoss)
    };
    let sink = MemoryRecovery::default();
    let (_root, mut device, report) = recover_new(&sink, &recovery_file(0), &options).unwrap();
    assert_eq!(state(&device), "ACTIVE");
    assert_eq!(report.compromised_key_ids, [lost.key_ref().key_id.as_str()]);
    device.create_checkpoint().unwrap();
    assert_replays(&device);
}
