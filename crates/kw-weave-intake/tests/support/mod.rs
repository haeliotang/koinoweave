// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Devices and issuers for the tests of this crate. Making an identity takes about a second
//! because of its recovery key, so each test program makes them once and every test works on a
//! copy of the directories.

#![allow(dead_code)]

use crate::common::*;
use kw_contract::{IdentityChain, OpenedRecovery};
use kw_crypto::{SecretKey, Suite};
use kw_kernel::{Device, DeviceOptions, FixedClock, KernelError, RecoverySink};
use kw_weave_intake::issuer::{self, IssuerDir, Registration};
use kw_weave_intake::{import, keyset, store::Layout};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::TempDir;

pub const SUITE: Suite = Suite::MlDsa65Ed25519;
pub const ISSUER_LABEL: &str = "kw-weave-issuer";

/// Keeps the recovery key in memory.
#[derive(Default)]
pub struct MemoryRecovery(Mutex<Option<(IdentityChain, Vec<u8>)>>);

impl RecoverySink for MemoryRecovery {
    fn check(&self, _: &Path) -> Result<(), KernelError> {
        Ok(())
    }
    fn store(&self, chain: &IdentityChain, key: &SecretKey) -> Result<(), KernelError> {
        *self.0.lock().unwrap() = Some((chain.clone(), key.to_secret_bytes().to_vec()));
        Ok(())
    }
}

impl MemoryRecovery {
    pub fn open(&self) -> OpenedRecovery {
        let stored = self.0.lock().unwrap();
        let (chain, secret) = stored.as_ref().unwrap();
        OpenedRecovery {
            recovery_key: SecretKey::from_secret_bytes(Suite::SlhDsaSha2_192s, secret).unwrap(),
            chain: chain.clone(),
        }
    }
}

pub fn registration(declaration_out: &Path) -> Registration<'_> {
    Registration {
        label: ISSUER_LABEL,
        accept_classical_provenance: true,
        weave_2: false,
        valid_until: None,
        declaration_out: Some(declaration_out),
    }
}

pub fn open(dir: &Path) -> Device {
    open_at(dir, NOW)
}

pub fn open_at(dir: &Path, now: i64) -> Device {
    Device::open_with_clock(dir, Arc::new(FixedClock::new(now))).unwrap()
}

/// A device with an identity that no other test device has.
pub fn new_device(dir: &Path) -> Device {
    let options = DeviceOptions {
        name: "koinod".to_owned(),
        suite: SUITE,
    };
    let clock = Arc::new(FixedClock::new(NOW));
    let recovery = MemoryRecovery::default();
    Device::create(dir, &recovery, clock, &options).unwrap()
}

static BARE: LazyLock<TempDir> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    new_device(&dir.path().join("dev"));
    dir
});

/// The device in `dir`; if there is none yet, a new one without anything.
pub fn device(dir: &Path) -> Device {
    if !dir.exists() {
        copy_dir(&BARE.path().join("dev"), dir);
    }
    open(dir)
}

pub struct Ready {
    dir: TempDir,
    recovery: MemoryRecovery,
}

/// `dev` with the AW keyset, the J2a samples and the issuer; `owner`, `owner.keyset`, `issuer`,
/// `issuer.key` (the WR key alone) and `issuer.declaration.json` beside it.
static READY: LazyLock<Ready> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut device = device(&root.join("dev"));
    let layout = Layout::new(device.data_dir());
    layout.ensure().unwrap();
    keyset::add(&layout, &aw_org()).unwrap();
    for name in ["container-1", "container-2", "container-3"] {
        let input = received().join(name);
        let conn = device.storage().connection();
        let outcome = import::import(conn, device.data_dir(), &input, NOW, accepted()).unwrap();
        assert_eq!(outcome.decision, "accepted", "{name}: {}", outcome.message);
    }
    owner_ready(&mut device, root);
    write_issuer_key(&root.join("issuer.key"));
    let recovery = MemoryRecovery::default();
    let declaration = root.join("issuer.declaration.json");
    issuer::init(
        &mut device,
        &root.join("issuer"),
        SUITE,
        Some(&root.join("issuer.key")),
        &recovery,
        &registration(&declaration),
        NOW,
    )
    .unwrap();
    ingest(&device, root, &declaration);
    Ready { dir, recovery }
});

/// A copy of the prepared device, owner and issuer in `root`.
pub fn derive_device(root: &Path) -> (Device, IssuerDir) {
    copy_dir(READY.dir.path(), root);
    (open(&root.join("dev")), issuer_dir(root))
}

/// Only the issuer directory of [`derive_device`].
pub fn copy_issuer(root: &Path) {
    copy_dir(&READY.dir.path().join("issuer"), &root.join("issuer"));
}

pub fn issuer_recovery() -> OpenedRecovery {
    READY.recovery.open()
}

pub fn issuer_dir(root: &Path) -> IssuerDir {
    IssuerDir::open(&root.join("issuer")).unwrap()
}

pub fn aw_org() -> Vec<u8> {
    fs::read(received().join("keyset/owner-declaration.json")).unwrap()
}

/// Owner and device co-signature only (what `issuer init` needs before it runs).
pub fn owner_ready(device: &mut Device, root: &Path) -> PathBuf {
    let ts = kw_bridge_weave::wr::ts_from_unix(NOW).unwrap();
    let owner = root.join("owner");
    write_owner(&owner, &root.join("owner.keyset"), &ts);
    kw_bridge_weave::owner::cosign_device(&owner, device.data_dir(), device, &ts, false).unwrap();
    owner
}

/// Co-sign an issuer declaration with the owner in `root` and ingest it.
pub fn ingest(device: &Device, root: &Path, declaration: &Path) {
    let bytes = fs::read(declaration).unwrap();
    let cosigned = kw_bridge_weave::owner::cosign_program(&root.join("owner"), &bytes).unwrap();
    issuer::ingest(device, &cosigned.bytes, NOW).unwrap();
}

/// Copy a directory with its links and modes.
pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    fs::set_permissions(to, from.metadata().unwrap().permissions()).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_dir(&entry.path(), &target);
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path()).unwrap(), target).unwrap();
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The operator's acceptance of the retired format, which these tests are about.
pub fn accepted() -> kw_weave_intake::retired::RetiredV1Accepted {
    kw_weave_intake::retired::check(true).unwrap()
}

pub fn code_of<T>(result: kw_weave_intake::Result<T>) -> &'static str {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error.code,
    }
}

pub fn import_at(device: &Device, input: &Path) -> import::Outcome {
    import::import(
        device.storage().connection(),
        device.data_dir(),
        input,
        NOW,
        accepted(),
    )
    .unwrap()
}

/// Import an AW container with these records beside the sample declarations and evidence.
pub fn import_crafted(device: &Device, root: &Path, name: &str, records: &[serde_json::Value]) {
    import_crafted_at(device, root, name, records, "2026-11-23T12:00:00.000Z");
}

pub fn import_crafted_at(
    device: &Device,
    root: &Path,
    name: &str,
    records: &[serde_json::Value],
    at: &str,
) {
    let dir = root.join(name);
    aw_container(&dir, records, None, at);
    let outcome = import_at(device, &dir);
    assert_eq!(outcome.decision, "accepted", "{name}: {}", outcome.message);
}

/// Run one command in a process of its own that aborts at the fault point `point`. The test
/// program must have a test `child` that does what `KW_CHILD` says in the directory
/// `KW_CHILD_ROOT`.
#[cfg(feature = "test-hooks")]
pub fn crash(root: &Path, command: &str, point: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash::child", "--nocapture"])
        .env("KW_CHILD", command)
        .env("KW_CHILD_ROOT", root)
        .env("KW_INTAKE_FAULT", point)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("FAULT {point}")),
        "{command} did not reach {point}: {stderr}"
    );
}
