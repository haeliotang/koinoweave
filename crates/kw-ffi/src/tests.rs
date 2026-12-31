// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! T02 read-only FFI contract tests.

use crate::abi::KwFfiDevice;
use crate::abi::{kw_ffi_close, kw_ffi_command, kw_ffi_free, kw_ffi_last_error, kw_ffi_open};
use crate::commands::{MAX_REQUEST_BYTES, REJECTED_STATE_COMMANDS};
use kw_contract::IdentityChain;
use kw_crypto::{SecretKey, Suite};
use kw_kernel::{Device, DeviceOptions, KernelError, RecoverySink, SystemClock};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

fn snapshot_dir(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            files.insert(
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            );
        }
    }
    files
}

struct NoRecovery;

impl RecoverySink for NoRecovery {
    fn check(&self, _: &Path) -> Result<(), KernelError> {
        Ok(())
    }
    fn store(&self, _: &IdentityChain, _: &SecretKey) -> Result<(), KernelError> {
        Ok(())
    }
}

/// Making an identity takes about a second, so the tests work on copies of one device.
fn initialize_device(path: &Path) -> Device {
    static TEMPLATE: LazyLock<tempfile::TempDir> = LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let options = DeviceOptions {
            name: "ffi".to_owned(),
            suite: Suite::MlDsa65Ed25519,
        };
        let clock = Arc::new(SystemClock::new());
        let mut device =
            Device::create(dir.path().join("dev"), &NoRecovery, clock, &options).unwrap();
        device
            .record_time_anchor("ffi-test", 1_800_000_000, 0)
            .unwrap();
        device
            .register_stock("food-1", "FOOD", "RATION", 10)
            .unwrap();
        dir
    });
    for entry in std::fs::read_dir(TEMPLATE.path().join("dev")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), path.join(entry.file_name())).unwrap();
    }
    Device::open(path).unwrap()
}

/// The key-encryption key file of a device.
fn key_file(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "key"))
        .unwrap()
}

fn device_dir(device: &Device) -> String {
    device.data_dir().to_str().unwrap().to_owned()
}

unsafe fn open_handle(dir: &str) -> *mut KwFfiDevice {
    unsafe { kw_ffi_open(dir.as_ptr(), dir.len()) }
}

unsafe fn call_raw(handle: *mut KwFfiDevice, request: &[u8]) -> Value {
    let mut out_len = 0usize;
    let ptr = unsafe { kw_ffi_command(handle, request.as_ptr(), request.len(), &mut out_len) };
    assert!(!ptr.is_null(), "command returned null");
    let bytes = unsafe { std::slice::from_raw_parts(ptr, out_len) }.to_vec();
    unsafe { kw_ffi_free(ptr, out_len) };
    serde_json::from_slice(&bytes).expect("FFI response is JSON")
}

unsafe fn call(handle: *mut KwFfiDevice, request: &str) -> Value {
    unsafe { call_raw(handle, request.as_bytes()) }
}

unsafe fn last_error() -> Value {
    let mut out_len = 0usize;
    let ptr = unsafe { kw_ffi_last_error(&mut out_len) };
    assert!(!ptr.is_null());
    let bytes = unsafe { std::slice::from_raw_parts(ptr, out_len) }.to_vec();
    unsafe { kw_ffi_free(ptr, out_len) };
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn read_only_surface_returns_kernel_views() {
    let dir = tempfile::tempdir().unwrap();
    let device = initialize_device(dir.path());
    let dir_string = device_dir(&device);
    drop(device);
    let handle = unsafe { open_handle(&dir_string) };
    assert!(!handle.is_null());

    let status = unsafe { call(handle, r#"{"cmd":"status"}"#) };
    assert_eq!(status["ok"], true);
    assert_eq!(status["result"]["event_count"], 3);
    assert_eq!(status["api"]["version"], "0.2.0");
    assert_eq!(status["result"]["identity_state"], "ACTIVE");
    assert_eq!(
        status["result"]["unaccepted_receipts"],
        serde_json::json!([])
    );
    for old in ["device_id", "device_key_id", "device_public_key_hex"] {
        assert!(status["result"].get(old).is_none(), "{old}");
    }

    let stock = unsafe { call(handle, r#"{"cmd":"stock"}"#) };
    assert_eq!(stock["ok"], true);
    assert_eq!(stock["result"][0]["item_id"], "food-1");
    assert_eq!(stock["result"][0]["total"], 10);

    for cmd in [
        "capabilities",
        "receipts",
        "proposals",
        "trust",
        "peers",
        "audit",
        "version",
    ] {
        let response = unsafe { call(handle, &format!(r#"{{"cmd":"{cmd}"}}"#)) };
        assert_eq!(response["ok"], true, "{cmd}: {response}");
    }

    let replay = unsafe { call(handle, r#"{"cmd":"replay"}"#) };
    assert_eq!(replay["ok"], true);
    assert_eq!(replay["result"]["chain_ok"], true);
    assert_eq!(replay["result"]["projections_match"], true);

    let time = unsafe { call(handle, r#"{"cmd":"time"}"#) };
    assert_eq!(time["ok"], true);
    assert_eq!(time["result"]["confidence"], "TRUSTED_ANCHOR");

    unsafe { kw_ffi_close(handle) };
}

#[test]
fn malformed_and_oversized_requests_are_rejected_without_touching_state() {
    let dir = tempfile::tempdir().unwrap();
    let device = initialize_device(dir.path());
    let dir_string = device_dir(&device);
    drop(device);
    let handle = unsafe { open_handle(&dir_string) };
    assert!(!handle.is_null());

    for (request, expected) in [
        ("", "KW-1001"),
        ("not json", "KW-1001"),
        (r#"{"cmd":123}"#, "KW-1001"),
        (r#"{"cmd":"status","extra":true}"#, "KW-1001"),
        (r#"{"cmd":"init","cmd":"status"}"#, "KW-1001"),
        (r#"{"nope":"status"}"#, "KW-1001"),
        (r#"{"cmd":"does-not-exist"}"#, "KW-6001"),
    ] {
        let response = unsafe { call(handle, request) };
        assert_eq!(response["ok"], false, "{request}");
        assert_eq!(response["code"], expected, "{request}");
    }

    let oversized = vec![b'a'; MAX_REQUEST_BYTES + 1];
    let response = unsafe { call_raw(handle, &oversized) };
    assert_eq!(response["code"], "KW-1001");

    let invalid_utf8 = vec![0xff, 0xfe];
    let response = unsafe { call_raw(handle, &invalid_utf8) };
    assert_eq!(response["code"], "KW-1001");

    // Null request pointer with a non-zero length must be rejected before any slice is built.
    let mut out_len = 0usize;
    let ptr = unsafe { kw_ffi_command(handle, std::ptr::null(), 1, &mut out_len) };
    assert!(!ptr.is_null());
    let bytes = unsafe { std::slice::from_raw_parts(ptr, out_len) }.to_vec();
    unsafe { kw_ffi_free(ptr, out_len) };
    let response: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(response["code"], "KW-1001");

    // Null handle returns a structured error buffer.
    let response = unsafe { call(std::ptr::null_mut(), r#"{"cmd":"status"}"#) };
    assert_eq!(response["code"], "KW-6004");

    unsafe { kw_ffi_close(handle) };
}

#[test]
fn state_changing_commands_are_explicitly_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let device = initialize_device(dir.path());
    let dir_string = device_dir(&device);
    drop(device);
    let handle = unsafe { open_handle(&dir_string) };
    assert!(!handle.is_null());
    for command in REJECTED_STATE_COMMANDS {
        let response = unsafe { call(handle, &format!(r#"{{"cmd":"{command}"}}"#)) };
        assert_eq!(response["ok"], false, "{command}");
        assert_eq!(response["code"], "KW-6005", "{command}");
    }
    unsafe { kw_ffi_close(handle) };
}

#[test]
fn open_zero_byte_database_is_rejected_without_writes() {
    let dir = tempfile::tempdir().unwrap();
    let device = initialize_device(dir.path());
    drop(device);
    let bad = tempfile::tempdir().unwrap();
    let key = key_file(dir.path());
    std::fs::copy(&key, bad.path().join(key.file_name().unwrap())).unwrap();
    std::fs::write(bad.path().join("kw.db"), b"").unwrap();
    let before = snapshot_dir(bad.path());
    let path = bad.path().to_str().unwrap();
    let handle = unsafe { open_handle(path) };
    assert!(
        handle.is_null(),
        "zero-byte database must not be initialized"
    );
    let error = unsafe { last_error() };
    assert_eq!(error["ok"], false);
    assert!(
        matches!(error["code"].as_str(), Some("KW-4002") | Some("KW-6004")),
        "unexpected code: {error}"
    );
    let after = snapshot_dir(bad.path());
    assert_eq!(
        before, after,
        "rejected read-only open must not mutate the filesystem"
    );
    assert_eq!(
        std::fs::metadata(bad.path().join("kw.db")).unwrap().len(),
        0
    );
}

#[test]
fn read_only_open_does_not_mutate_an_initialized_device() {
    let dir = tempfile::tempdir().unwrap();
    let device = initialize_device(dir.path());
    let dir_string = device_dir(&device);
    drop(device);
    let db = dir.path().join("kw.db");
    let keystore = key_file(dir.path());
    let before_db = std::fs::read(&db).unwrap();
    let before_keystore = std::fs::read(&keystore).unwrap();
    let before_events = snapshot_dir(dir.path()).keys().cloned().collect::<Vec<_>>();
    let handle = unsafe { open_handle(&dir_string) };
    assert!(!handle.is_null());
    let status = unsafe { call(handle, r#"{"cmd":"status"}"#) };
    assert_eq!(status["ok"], true);
    unsafe { kw_ffi_close(handle) };
    assert_eq!(
        std::fs::read(&db).unwrap(),
        before_db,
        "read-only open must not modify the database file"
    );
    assert_eq!(
        std::fs::read(&keystore).unwrap(),
        before_keystore,
        "read-only open must not modify the keystore"
    );
    // SQLite may materialise WAL/SHM sidecars for a read-only WAL connection;
    // these are SQLite bookkeeping, not protocol state. No protocol table may
    // change, and the database/keystore bytes above are unchanged.
    let after_files = snapshot_dir(dir.path()).keys().cloned().collect::<Vec<_>>();
    let unexpected: Vec<_> = after_files
        .iter()
        .filter(|name| !before_events.contains(name) && !name.starts_with("kw.db-"))
        .cloned()
        .collect();
    assert!(unexpected.is_empty(), "unexpected files: {unexpected:?}");
}

#[test]
fn open_requires_an_initialized_device() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let handle = unsafe { open_handle(path) };
    assert!(handle.is_null());
    let error = unsafe { last_error() };
    assert_eq!(error["ok"], false);
    assert_eq!(error["code"], "KW-6004");
}

/// What a writable open would repair or refuse is only refused here, and nothing is touched.
#[test]
fn an_incomplete_old_or_open_device_is_refused_unchanged() {
    use std::os::unix::fs::PermissionsExt as _;
    let refused = |dir: &Path, code: &str| {
        // SQLite may add its sidecars to a database in WAL mode.
        let files = || {
            let mut files = snapshot_dir(dir);
            files.retain(|name, _| !name.starts_with("kw.db-"));
            files
        };
        let before = files();
        assert!(unsafe { open_handle(dir.to_str().unwrap()) }.is_null());
        let error = unsafe { last_error() };
        assert_eq!(error["code"], code, "{error}");
        assert!(files() == before, "{code}: files changed");
    };
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    drop(initialize_device(dir));

    let key = key_file(dir);
    let aside = tempfile::tempdir().unwrap();
    std::fs::rename(&key, aside.path().join("key")).unwrap();
    refused(dir, "KW-6004");
    std::fs::rename(aside.path().join("key"), &key).unwrap();

    let db = dir.join("kw.db");
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    refused(dir, "KW-4003");
    assert_eq!(db.metadata().unwrap().permissions().mode() & 0o777, 0o644);
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();

    // The schema version of a 0.1 database, in the header of the file.
    let mut bytes = std::fs::read(&db).unwrap();
    bytes[60..64].copy_from_slice(&5u32.to_be_bytes());
    std::fs::write(&db, bytes).unwrap();
    refused(dir, "KW-4002");
}

#[test]
fn read_only_commands_do_not_change_protocol_state() {
    let dir = tempfile::tempdir().unwrap();
    let device = initialize_device(dir.path());
    let dir_string = device_dir(&device);
    drop(device);
    let handle = unsafe { open_handle(&dir_string) };
    assert!(!handle.is_null());

    let before = unsafe { call(handle, r#"{"cmd":"replay"}"#) };
    for cmd in [
        "status",
        "capabilities",
        "stock",
        "receipts",
        "proposals",
        "replay",
        "audit",
        "trust",
        "peers",
        "time",
        "version",
    ] {
        let response = unsafe { call(handle, &format!(r#"{{"cmd":"{cmd}"}}"#)) };
        assert_eq!(response["ok"], true, "{cmd}: {response}");
    }
    // Not what `kw audit` prints; the header says so.
    let audit = unsafe { call(handle, r#"{"cmd":"audit"}"#) };
    assert_eq!(audit["result"]["format"], "kw-audit-export/2");
    assert!(include_str!("../include/koinoweave_ffi.h").contains("kw-audit-export/2"));
    let after = unsafe { call(handle, r#"{"cmd":"replay"}"#) };
    assert_eq!(
        before["result"]["digest_live"],
        after["result"]["digest_live"]
    );
    assert_eq!(
        before["result"]["digest_replayed"],
        after["result"]["digest_replayed"]
    );
    assert_eq!(before["result"]["events"], after["result"]["events"]);
    assert_eq!(before["result"]["projections_match"], true);
    assert_eq!(after["result"]["projections_match"], true);

    unsafe { kw_ffi_close(handle) };
}

#[test]
fn close_null_and_free_null_are_no_ops() {
    unsafe {
        kw_ffi_close(std::ptr::null_mut());
        kw_ffi_free(std::ptr::null_mut(), 0);
    }
}
