// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The process ends at every step of creating, rotating, recovering and replacing the KEK, and
//! several users of one data directory do such things at once.

mod common;

use common::*;
use kw_contract::RecoverReason;
use kw_kernel::{Device, FixedClock, KeyStep, RecoverOptions, RecoveryFile};
use kw_storage::device::RotationStep;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PASSPHRASE: &str = "correct horse battery staple";
const CRASHED: i32 = 42;
const KEY_STEPS: [KeyStep; 4] = [
    KeyStep::Made,
    KeyStep::RecoveryStored,
    KeyStep::Written,
    KeyStep::Committed,
];

fn recovery_at(path: &Path) -> RecoveryFile {
    RecoveryFile::new(path, Zeroizing::new(PASSPHRASE.to_owned()))
}

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::new(NOW))
}

/// The files of one attempt, all in one directory.
struct Place(PathBuf);

impl Place {
    fn device(&self) -> PathBuf {
        self.0.join("device")
    }
    fn old_file(&self) -> RecoveryFile {
        recovery_at(&self.0.join("old.json"))
    }
    fn new_file(&self) -> RecoveryFile {
        recovery_at(&self.0.join("new.json"))
    }
    fn open(&self) -> Device {
        Device::open_with_clock(self.device(), clock()).unwrap()
    }
}

fn recover_options() -> RecoverOptions {
    RecoverOptions {
        new_recovery_key: true,
        ..recovery(RecoverReason::KeyCompromise)
    }
}

/// Runs in a process of its own and ends inside the operation.
#[test]
fn crash_child() {
    let Ok(place) = std::env::var("KW_CRASH_PLACE") else {
        return;
    };
    let place = Place(place.into());
    let operation = std::env::var("KW_CRASH_OPERATION").unwrap();
    let step = std::env::var("KW_CRASH_STEP").unwrap();
    let at = |now: KeyStep| {
        if format!("{now:?}") == step {
            std::process::exit(CRASHED);
        }
    };
    match operation.as_str() {
        "create" => {
            let file = place.new_file();
            Device::create_observed(&place.device(), &file, clock(), &options(), &at)
                .map(drop)
                .unwrap();
        }
        "rotate" => {
            let mut device = place.open();
            device
                .rotate_identity_observed(&rotation(), &[], &at)
                .unwrap();
        }
        "recover" => {
            let opened = place.old_file().open().unwrap();
            let mut device = place.open();
            device
                .recover_identity_observed(&opened, &recover_options(), &place.new_file(), &[], &at)
                .unwrap();
        }
        "recover_new" => {
            let opened = place.old_file().open().unwrap();
            let (dir, sink) = (place.device(), place.new_file());
            let options = recover_options();
            Device::recover_new_observed(&dir, &opened, &options, &sink, clock(), "new", &at)
                .map(drop)
                .unwrap();
        }
        "kek" => {
            let at = |now: RotationStep| {
                if format!("{now:?}") == step {
                    std::process::exit(CRASHED);
                }
            };
            place.open().rotate_kek_observed(&at).unwrap();
        }
        other => panic!("{other}"),
    }
}

fn crash(place: &Place, operation: &str, step: impl std::fmt::Debug) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child"])
        .env("KW_CRASH_PLACE", &place.0)
        .env("KW_CRASH_OPERATION", operation)
        .env("KW_CRASH_STEP", format!("{step:?}"))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(CRASHED), "{operation} at {step:?}");
}

/// A device with a delivery behind it, and its recovery file.
fn used_device() -> (TempDir, Place) {
    use kw_kernel::RecoverySink as _;
    let root = tempfile::tempdir().unwrap();
    let place = Place(root.path().to_owned());
    let (dir, mut device) = station(0, &FixedClock::new(NOW));
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 1, &[]);
    drop(device);
    std::fs::rename(copy_dir(dir.path()).keep(), place.device()).unwrap();
    place
        .old_file()
        .store(&template(0).chain, &template(0).recovery)
        .unwrap();
    (root, place)
}

/// The device works with whatever key it has: one key, the ledger consistent.
fn assert_works(device: &mut Device) {
    let status = device.status().unwrap();
    assert!(!status.identity_diverged);
    assert_eq!(status.key_id, device.key_ref().key_id.as_str());
    device.create_checkpoint().unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    device.sign_weave_record_digest(&digest).unwrap();
    assert_eq!(device.list_receipts().unwrap().len(), 1);
    assert_replays(device);
}

#[test]
fn a_crash_while_creating_leaves_no_device_or_a_whole_one() {
    for step in KEY_STEPS {
        let root = tempfile::tempdir().unwrap();
        let place = Place(root.path().to_owned());
        crash(&place, "create", step);
        let stored = place.new_file().open();
        assert_eq!(stored.is_ok(), step != KeyStep::Made, "{step:?}");
        if step == KeyStep::Committed {
            let device = place.open();
            assert_eq!(
                stored.unwrap().chain.identity_id().as_str(),
                device.identity_id()
            );
            assert_replays(&device);
            continue;
        }
        let refused = Device::open_with_clock(place.device(), clock());
        assert_eq!(code(refused), "KW-6004", "{step:?}");
        // The next attempt works, with a new recovery file; the abandoned one stays untouched.
        let sink = place.old_file();
        drop(Device::create(place.device(), &sink, clock(), &options()).unwrap());
        assert_replays(&place.open());
    }
}

#[test]
fn a_crash_while_rotating_leaves_the_old_key_or_the_new_one() {
    let (_root, place) = used_device();
    for (step, epoch) in [
        (KeyStep::Made, 0),
        (KeyStep::Written, 0),
        (KeyStep::Committed, 1),
    ] {
        crash(&place, "rotate", step);
        let mut device = place.open();
        assert_eq!(device.key_ref().key_epoch, epoch, "{step:?}");
        assert_works(&mut device);
    }
}

#[test]
fn a_crash_while_recovering_leaves_the_old_key_or_the_new_one() {
    for step in KEY_STEPS {
        let (_root, place) = used_device();
        crash(&place, "recover", step);
        let committed = step == KeyStep::Committed;
        let stored = place.new_file().open();
        assert_eq!(stored.is_ok(), step != KeyStep::Made, "{step:?}");
        let mut device = place.open();
        assert_eq!(
            device.key_ref().key_epoch,
            if committed { 65536 } else { 0 }
        );
        assert_works(&mut device);
        // The file that fits the device: the new one after the commit, the old one before.
        let opened = if committed {
            stored.unwrap()
        } else {
            place.old_file().open().unwrap()
        };
        let sink = MemoryRecovery::default();
        device
            .recover_identity(&opened, &recover_options(), &sink, &[])
            .unwrap();
        assert_works(&mut device);
    }
}

#[test]
fn a_crash_while_recovering_into_a_new_directory() {
    for step in KEY_STEPS {
        let (_root, place) = used_device();
        std::fs::remove_dir_all(place.device()).unwrap();
        crash(&place, "recover_new", step);
        let result = Device::open_with_clock(place.device(), clock());
        if step == KeyStep::Committed {
            let device = result.unwrap();
            assert_eq!(device.key_ref().key_epoch, 65536);
            assert_replays(&device);
            continue;
        }
        assert_eq!(code(result), "KW-6004", "{step:?}");
        let opened = place.old_file().open().unwrap();
        let sink = MemoryRecovery::default();
        let (dir, options) = (place.device(), recover_options());
        let (device, _) =
            Device::recover_new(&dir, &opened, &options, &sink, clock(), "new").unwrap();
        assert_replays(&device);
    }
}

#[test]
fn a_crash_while_replacing_the_kek_loses_nothing() {
    let (_root, place) = used_device();
    let keks = || {
        std::fs::read_dir(place.device())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".key"))
            .collect::<Vec<_>>()
    };
    for step in RotationStep::ALL {
        crash(&place, "kek", step);
        let mut device = place.open();
        assert_eq!(keks().len(), 1, "{step:?}");
        assert_works(&mut device);
    }
    // And without a crash the handle goes on working.
    let before = keks();
    let mut device = place.open();
    device.rotate_kek().unwrap();
    assert_ne!(before, keks());
    assert_works(&mut device);
    device.rotate_identity(&rotation(), &[]).unwrap();
    assert_works(&mut device);
}

/// Run one function on each of two handles of one device at the same time.
fn race<A: Send, B: Send>(
    dir: &Path,
    a: impl FnOnce(&mut Device) -> A + Send,
    b: impl FnOnce(&mut Device) -> B + Send,
) -> (A, B) {
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let mut device = Device::open_with_clock(dir, clock()).unwrap();
            start.wait();
            a(&mut device)
        });
        let second = scope.spawn(|| {
            let mut device = Device::open_with_clock(dir, clock()).unwrap();
            start.wait();
            b(&mut device)
        });
        (first.join().unwrap(), second.join().unwrap())
    })
}

#[test]
fn two_rotations_at_once_make_one_new_key() {
    let (_root, place) = used_device();
    let rotate = |device: &mut Device| {
        device
            .rotate_identity(&rotation(), &[])
            .map(|report| report.key_id)
            .map_err(|error| error.code())
    };
    let (a, b) = race(&place.device(), rotate, rotate);
    let mut results = [a, b];
    results.sort();
    let [Ok(winner), Err("KW-6001")] = &results else {
        panic!("{results:?}");
    };
    let mut device = place.open();
    assert_eq!(device.key_ref().key_epoch, 1);
    assert_eq!(device.key_ref().key_id.as_str(), winner);
    assert_works(&mut device);
}

#[test]
fn two_commits_at_once_make_one_delivery() {
    let (_root, place) = used_device();
    let mut device = place.open();
    let digest = device.list_capabilities().unwrap()[0]
        .content_digest
        .clone();
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    drop(device);
    let commit = |device: &mut Device| {
        let receipt = device.commit_delivery(&proposal.proposal_id, vec![]);
        receipt.unwrap().receipt_digest
    };
    // Repeating a commit returns the receipt that is there.
    let (a, b) = race(&place.device(), commit, commit);
    assert_eq!(a, b);
    let device = place.open();
    assert_eq!(device.list_receipts().unwrap().len(), 2);
    assert_eq!(device.list_stock().unwrap()[0].delivered, 2);
    assert_eq!(device.pending_outbox().unwrap().len(), 2);
    assert_eq!(events(&device, "delivery_committed").len(), 2);
    assert_replays(&device);
}

#[test]
fn a_commit_and_a_rotation_at_once_are_one_after_the_other() {
    for _ in 0..3 {
        let (_root, place) = used_device();
        let mut device = place.open();
        let digest = device.list_capabilities().unwrap()[0]
            .content_digest
            .clone();
        let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
        drop(device);
        let (committed, rotated) = race(
            &place.device(),
            |device| {
                device
                    .commit_delivery(&proposal.proposal_id, vec![])
                    .map(|receipt| receipt.executor_key_epoch)
                    .map_err(|error| error.code())
            },
            |device| device.rotate_identity(&rotation(), &[]).map(drop),
        );
        rotated.unwrap();
        // Either with the old key before the rotation, or not at all.
        assert!(matches!(committed, Ok(0) | Err("KW-6001")), "{committed:?}");
        let device = place.open();
        let receipts = device.list_receipts().unwrap().len();
        assert_eq!(receipts, 1 + usize::from(committed.is_ok()));
        assert_replays(&device);
    }
}

#[test]
fn a_rotation_and_a_kek_rotation_at_once_lose_no_key() {
    for _ in 0..3 {
        let (_root, place) = used_device();
        let (rotated, kek) = race(
            &place.device(),
            |device| device.rotate_identity(&rotation(), &[]).map(drop),
            |device| device.rotate_kek().map(drop),
        );
        // The one that comes second may find the other KEK and refuse; nothing is lost.
        kek.unwrap();
        let mut device = place.open();
        let epoch = u32::from(rotated.is_ok());
        assert_eq!(device.key_ref().key_epoch, epoch, "{rotated:?}");
        assert_works(&mut device);
    }
}

/// R4-1: a read-only open sees one state of the keys, also while another handle replaces them.
#[test]
fn a_read_only_open_during_rotations_never_fails() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = bare_device(0, &clock);
    let done = AtomicBool::new(false);
    let opened = std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut opened = 0;
            while !done.load(Ordering::Relaxed) {
                if let Err(error) = Device::open_existing_readonly(dir.path()) {
                    return Err(format!("{} after {opened}: {error}", error.code()));
                }
                opened += 1;
            }
            Ok(opened)
        });
        for _ in 0..25 {
            device.rotate_identity(&rotation(), &[]).unwrap();
        }
        done.store(true, Ordering::Relaxed);
        reader.join().unwrap()
    });
    assert!(opened.unwrap() > 0);
}
