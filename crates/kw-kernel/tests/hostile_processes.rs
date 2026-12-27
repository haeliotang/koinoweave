// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Several processes with one device directory, and processes that are killed at any moment
//! (`SIGKILL`), not only at the steps that `key_crash.rs` names.
//!
//! `KW_HOSTILE_FACTOR=N` runs N times as many rounds. With `KW_HOSTILE_BINARY=path/to/kw` the
//! rounds of [`a_killed_kw_loses_nothing`] use that program; without it the test does nothing.

mod common;
#[path = "../../kw-contract/tests/hostile/mutate.rs"]
mod mutate;

use common::*;
use kw_contract::Digest;
use kw_kernel::{Device, FixedClock, KernelError, RecoveryFile};
use mutate::{Rng, campaign};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const PASSPHRASE: &str = "correct horse battery staple";

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::new(NOW))
}

/// Prints `ok` or the code of the refusal. Runs in a process of its own.
#[test]
fn child() {
    let Ok(operation) = std::env::var("KW_HOSTILE_OPERATION") else {
        return;
    };
    let root = PathBuf::from(std::env::var("KW_HOSTILE_ROOT").unwrap());
    // All children of a round begin together.
    while !root.join("go").exists() {
        std::thread::sleep(Duration::from_millis(1));
    }
    let result = work(&root, &operation);
    if let Err(error) = &result {
        println!("{operation}: {error}");
    }
    println!(
        "result={}",
        result.map_or_else(|error| error.code(), |()| "ok")
    );
}

fn work(root: &Path, operation: &str) -> Result<(), KernelError> {
    let (name, argument) = operation.split_once(' ').unwrap_or((operation, ""));
    let dir = root.join("device");
    if name == "create" {
        let file = root.join(format!("recovery-{argument}.json"));
        let sink = RecoveryFile::new(file, Zeroizing::new(PASSPHRASE.to_owned()));
        return Device::create(&dir, &sink, clock(), &options()).map(drop);
    }
    let mut device = Device::open_with_clock(&dir, clock())?;
    match name {
        "commit" => device.commit_delivery(argument, vec![]).map(drop),
        "prepare" => device.prepare_delivery(one(argument)).map(drop),
        "rotate" => device.rotate_identity(&rotation(), &[]).map(drop),
        "kek" => device.rotate_kek(),
        "anchor" => device.record_time_anchor("again", NOW, 0).map(drop),
        // Work until killed: deliveries with a key change now and then.
        "all" => {
            for round in 0.. {
                let proposal = device.prepare_delivery(one(argument))?;
                device.commit_delivery(&proposal.proposal_id, vec![])?;
                match round % 4 {
                    0 => match device.rotate_identity(&rotation(), &[]) {
                        // An identity cannot rotate for ever without its recovery key.
                        Err(error) if error.code() != "KW-8007" => return Err(error),
                        _ => {}
                    },
                    1 => device.rotate_kek()?,
                    2 => drop(device.create_checkpoint()?),
                    _ => drop(device.record_time_anchor("again", NOW, 0)?),
                }
            }
            Ok(())
        }
        other => panic!("{other}"),
    }
}

/// One ration of the stock that [`place`] adds, which does not run out.
fn one(digest: &str) -> kw_kernel::DeliveryRequest {
    let mut request = request(digest, 1, &[]);
    request.item_id = "food-2".to_owned();
    request
}

fn start(root: &Path, operation: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--nocapture"])
        .env("KW_HOSTILE_OPERATION", operation)
        .env("KW_HOSTILE_ROOT", root)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Run these at the same time, one process each.
fn together(root: &Path, operations: &[String]) -> Vec<String> {
    let children: Vec<Child> = operations.iter().map(|o| start(root, o)).collect();
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(root.join("go"), "").unwrap();
    let results = children.into_iter().map(|child| {
        let output = child.wait_with_output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let result = text.split("result=").nth(1);
        let result = result.unwrap_or_else(|| panic!("a child failed: {text}"));
        result.split_whitespace().next().unwrap().to_owned()
    });
    let results = results.collect();
    std::fs::remove_file(root.join("go")).unwrap();
    results
}

/// Device `n` as [`common::station`] makes it, in `root/device`, with a capability that lasts.
fn place(n: usize) -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    let (dir, mut device) = station(n, &FixedClock::new(NOW));
    device
        .register_stock("food-2", "FOOD", "RATION", 1_000_000)
        .unwrap();
    let digest = admit(
        &mut device,
        &capability(|e| {
            e.capability.maximum_quantity = 1_000_000;
            e.constraints.maximum_offline_uses = 100_000;
        }),
    );
    drop(device);
    std::fs::rename(copy_dir(dir.path()).keep(), root.path().join("device")).unwrap();
    (root, digest)
}

fn open_place(root: &Path) -> Device {
    Device::open_with_clock(root.join("device"), clock()).unwrap()
}

/// Consistent, and good for one more delivery.
fn assert_works(device: &mut Device, digest: &str) {
    assert_replays(device);
    let receipts = device.list_receipts().unwrap().len();
    assert_eq!(events(device, "delivery_committed").len(), receipts);
    assert_eq!(device.pending_outbox().unwrap().len(), receipts);
    let stock = device.list_stock().unwrap();
    let delivered: u64 = stock.iter().map(|item| item.delivered).sum();
    assert_eq!(delivered as usize, receipts);
    let proposal = device.prepare_delivery(one(digest)).unwrap();
    device.cancel_delivery(&proposal.proposal_id).unwrap();
    device.create_checkpoint().unwrap();
}

fn count(results: &[String], what: &str) -> usize {
    results.iter().filter(|result| *result == what).count()
}

#[test]
fn processes_that_create_the_same_device() {
    let root = tempfile::tempdir().unwrap();
    let operations: Vec<_> = (0..4).map(|n| format!("create {n}")).collect();
    let results = together(root.path(), &operations);
    assert_eq!(count(&results, "ok"), 1, "{results:?}");
    assert_eq!(count(&results, "KW-6001"), 3, "{results:?}");
    let device = open_place(root.path());
    let winner = results.iter().position(|result| result == "ok").unwrap();
    let file = root.path().join(format!("recovery-{winner}.json"));
    let file = RecoveryFile::new(file, Zeroizing::new(PASSPHRASE.to_owned()));
    let recovered = file.open().unwrap();
    assert_eq!(recovered.chain.identity_id().as_str(), device.identity_id());
    assert_replays(&device);
}

#[test]
fn processes_that_commit_prepare_and_change_keys() {
    campaign("processes on one device", 4, |rng| {
        let (root, digest) = place(rng.below(3));
        let root = root.path();
        let mut device = open_place(root);
        let proposal = device.prepare_delivery(one(&digest)).unwrap();
        drop(device);
        let commit = format!("commit {}", proposal.proposal_id);
        let prepare = format!("prepare {digest}");
        let fixed = [&commit, &commit, &commit, &prepare, &prepare];
        let mut operations: Vec<String> = fixed.into_iter().cloned().collect();
        operations.extend(["rotate", "rotate", "kek", "anchor"].map(str::to_owned));
        for index in (1..operations.len()).rev() {
            operations.swap(index, rng.below(index + 1));
        }
        let results = together(root, &operations);
        let mut device = open_place(root);
        for (operation, result) in operations.iter().zip(&results) {
            // KW-6001: the keys of this handle were replaced meanwhile. KW-8004: the key that the
            // proposal names was. KW-4003: the KEK was, and only sealing needs it.
            let allowed = match result.as_str() {
                "KW-4003" => ["rotate", "kek"].contains(&operation.as_str()),
                other => ["ok", "KW-6001", "KW-8004"].contains(&other),
            };
            assert!(allowed, "{operation}: {result}");
        }
        let committed = operations.iter().zip(&results);
        let committed = committed
            .filter(|(o, r)| **o == commit && *r == "ok")
            .count();
        let receipts = device.list_receipts().unwrap().len();
        assert_eq!(receipts, committed.min(1), "{operations:?} {results:?}");
        let rotated = operations.iter().zip(&results);
        let rotated = rotated
            .filter(|(o, r)| *o == "rotate" && *r == "ok")
            .count();
        assert_eq!(device.key_ref().key_epoch as usize, rotated);
        assert_works(&mut device, &digest);
    });
}

/// Everything that an earlier process has finished must still be there.
fn finished(device: &Device) -> BTreeSet<String> {
    let events = kw_storage::list_events(device.storage().connection()).unwrap();
    events.into_iter().map(|event| event.hash).collect()
}

#[test]
fn a_killed_process_loses_nothing() {
    let (root, digest) = place(0);
    let root = root.path();
    std::fs::write(root.join("go"), "").unwrap();
    let mut before = finished(&open_place(root));
    campaign("killed processes", 15, |rng| {
        let mut child = start(root, &format!("all {digest}"));
        std::thread::sleep(Duration::from_millis(20 + rng.below(400) as u64));
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(!text.contains("result="), "it stopped by itself: {text}");
        let mut device = open_place(root);
        let now = finished(&device);
        assert!(now.is_superset(&before));
        assert_works(&mut device, &digest);
        // One KEK, and no half-written file after a writable open.
        let keys = std::fs::read_dir(root.join("device")).unwrap();
        let keys = keys.filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().contains("keystore-")
        });
        assert_eq!(keys.count(), 1);
        before = finished(&device);
    });
    let device = open_place(root);
    let receipts = device.list_receipts().unwrap().len();
    println!(
        "  {receipts} deliveries, epoch {}",
        device.key_ref().key_epoch
    );
}

// -- the program itself -----------------------------------------------------------------------

struct Program {
    binary: PathBuf,
    root: PathBuf,
}

impl Program {
    fn command(&self, arguments: &str) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .current_dir(&self.root)
            .args(["--data-dir", "device"])
            .args(arguments.split(' '))
            .env("HOME", &self.root)
            .env_remove("KW_DATA_DIR")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    /// The code of a refusal.
    fn run(&self, arguments: &str) -> Result<(), String> {
        let output = self.command(arguments).output().unwrap();
        if output.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        let code = text.split(['[', ']']).nth(1);
        Err(code
            .filter(|c| mutate::is_code(c))
            .unwrap_or(&text)
            .to_owned())
    }

    /// Start, and kill after a random time. Returns whether the program was still running.
    fn kill(&self, arguments: &str, rng: &mut Rng, milliseconds: usize) -> bool {
        let mut child = self.command(arguments).spawn().unwrap();
        std::thread::sleep(Duration::from_micros(rng.below(milliseconds * 1000) as u64));
        let running = child.try_wait().unwrap().is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        running
    }
}

/// `kw` itself, killed while it does each of its writing commands.
#[test]
fn a_killed_kw_loses_nothing() {
    let Some(binary) = std::env::var_os("KW_HOSTILE_BINARY") else {
        println!("KW_HOSTILE_BINARY is not set: nothing was run");
        return;
    };
    let binary = std::fs::canonicalize(binary).unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let kw = Program {
        binary,
        root: path.to_owned(),
    };
    kw_storage::files::write_new(&path.join("passphrase"), PASSPHRASE.as_bytes()).unwrap();

    // init: no device, or a whole one. Killed until one is whole.
    let init = |n: u64| {
        format!(
            "init --suite {} --passphrase-file passphrase --recovery-out r{n}",
            SUITE.id()
        )
    };
    let mut made = false;
    campaign("kw init, killed", 10, |rng| {
        if made {
            return;
        }
        let n = rng.next();
        kw.kill(&init(n), rng, 1500);
        match kw.run("status") {
            Ok(()) => made = true,
            Err(code) => assert_eq!(code, "KW-6004"),
        }
    });
    if !made {
        kw.run(&init(0)).unwrap();
    }
    kw.run("replay").unwrap();

    let policy = Digest::of_bytes(b"policy").to_prefixed_hex();
    kw.run("dev identity --out issuer").unwrap();
    let identity = std::fs::read_to_string(path.join("issuer/identity.json")).unwrap();
    let identity: serde_json::Value = serde_json::from_str(&identity).unwrap();
    let issuer = identity["identity_id"].as_str().unwrap();
    kw.run(&format!(
        "trust add --identity-id {issuer} --records issuer/identity.json --policy-digest {policy} \
         --accept-unestablished-provenance"
    ))
    .unwrap();
    kw.run("stock add --item-id food --class FOOD --unit RATION --quantity 1000000")
        .unwrap();
    kw.run(&format!(
        "dev issue-capability --issuer issuer --policy-digest {policy} --out capability.json \
         --max-quantity 1000000 --max-offline-uses 100000"
    ))
    .unwrap();
    let now = kw_kernel::Clock::now_unix(&kw_kernel::SystemClock::new());
    let anchor = format!("time anchor --at {}", ts(now).as_str());
    kw.run(&anchor).unwrap();
    kw.run("capability import --file capability.json").unwrap();
    let open = || Device::open_existing_readonly(path.join("device")).unwrap();
    let digest = open().list_capabilities().unwrap()[0]
        .content_digest
        .clone();

    let (mut number, mut killed) = (0, 0);
    let mut before = finished(&open());
    campaign("kw, killed", 40, |rng| {
        number += 1;
        let prepare = format!(
            "delivery prepare --capability {digest} --item food --quantity 1 \
             --evidence-digest {digest} --out p{number}"
        );
        let commit = format!("delivery commit --proposal p{number} --out receipt{number}");
        let rotate = "identity rotate --accept-until 2099-01-01T00:00:00Z";
        let command = match rng.below(6) {
            0 => prepare.as_str(),
            1 | 2 => {
                kw.run(&prepare).unwrap();
                commit.as_str()
            }
            3 => rotate,
            4 => "keystore rotate-kek",
            _ => anchor.as_str(),
        };
        killed += usize::from(kw.kill(command, rng, 60));
        kw.run("replay").unwrap();
        let device = open();
        let now = finished(&device);
        assert!(now.is_superset(&before));
        let receipts = device.list_receipts().unwrap().len();
        assert_eq!(events(&device, "delivery_committed").len(), receipts);
        drop(device);
        // A commit that was killed can be repeated and makes one receipt.
        if command == commit {
            let _ = std::fs::remove_file(path.join(format!("receipt{number}")));
            kw.run(&commit).unwrap();
            let device = open();
            assert_eq!(device.list_receipts().unwrap().len(), number_of(&device));
        }
        kw.run("status").unwrap();
        before = finished(&open());
    });
    println!("  {killed} commands were running when they were killed");
    kw.run("replay").unwrap();
}

fn number_of(device: &Device) -> usize {
    let proposals = device.list_proposals().unwrap();
    proposals.iter().filter(|p| p.status == "COMMITTED").count()
}
