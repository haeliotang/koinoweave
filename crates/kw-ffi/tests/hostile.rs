// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Requests with any bytes through the C ABI. Every answer is a JSON document of the protocol,
//! only the exact commands are answered with a result, and nothing on disk changes. See
//! `kw-contract/tests/hostile/mutate.rs` for how to run more of them.

#[path = "../../kw-contract/tests/hostile/mutate.rs"]
mod mutate;

use kw_contract::{IdentityChain, strict};
use kw_crypto::{SecretKey, Suite};
use kw_ffi::*;
use kw_kernel::{Device, DeviceOptions, KernelError, RecoverySink, SystemClock};
use mutate::{campaign, mutant, shown};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

struct NoRecovery;

impl RecoverySink for NoRecovery {
    fn check(&self, _: &Path) -> Result<(), KernelError> {
        Ok(())
    }
    fn store(&self, _: &IdentityChain, _: &SecretKey) -> Result<(), KernelError> {
        Ok(())
    }
}

fn files(dir: &Path) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
    let entries = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap());
    entries
        // SQLite's shared memory is not content.
        .filter(|entry| !entry.file_name().to_string_lossy().ends_with("-shm"))
        .map(|entry| (entry.file_name(), std::fs::read(entry.path()).unwrap()))
        .collect()
}

/// Take a buffer of the library.
fn taken(pointer: *mut u8, length: usize) -> Value {
    assert!(!pointer.is_null());
    // SAFETY: the library gave this buffer with this length; it is freed once.
    let bytes = unsafe {
        let bytes = std::slice::from_raw_parts(pointer, length).to_vec();
        kw_ffi_free(pointer, length);
        bytes
    };
    let answer: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(answer["api"]["version"], API_VERSION);
    let code = answer["code"].as_str();
    assert_eq!(answer["ok"] == true, code.is_none());
    assert!(code.is_none_or(mutate::is_code), "{code:?}");
    answer
}

fn call(handle: *mut KwFfiDevice, request: &[u8]) -> Value {
    let mut length = 0;
    // SAFETY: a live handle, a request of this length and a writable length.
    let pointer = unsafe { kw_ffi_command(handle, request.as_ptr(), request.len(), &mut length) };
    taken(pointer, length)
}

#[test]
fn requests_and_paths() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dev");
    let options = DeviceOptions {
        name: "ffi".to_owned(),
        suite: Suite::MlDsa65Ed25519,
    };
    let clock = Arc::new(SystemClock::new());
    drop(Device::create(&path, &NoRecovery, clock, &options).unwrap());
    let text = path.to_str().unwrap();
    // SAFETY: the path is readable for this length.
    let handle = unsafe { kw_ffi_open(text.as_ptr(), text.len()) };
    assert!(!handle.is_null());
    let before = files(&path);

    let seeds: Vec<Value> = READ_ONLY_COMMANDS
        .iter()
        .chain(&["init", "delivery commit", "weave import"])
        .map(|command| json!({ "cmd": command }))
        .collect();
    let mut answered = 0;
    campaign("FFI request", 4000, |rng| {
        let input = mutant(&seeds, rng.below(seeds.len()), rng);
        let answer = call(handle, &input);
        assert!(!answer["detail"].to_string().contains("panic"));
        if answer["ok"] == true {
            answered += 1;
            // Strict JSON, so that no other reader sees another command in it.
            let read = strict::parse_value(&input);
            let read = read.unwrap_or_else(|e| panic!("{e}: {}", shown(&input)));
            let command = read["cmd"].as_str().unwrap();
            assert!(READ_ONLY_COMMANDS.contains(&command));
            assert_eq!(read, json!({ "cmd": command }));
        }
    });
    assert!(answered > 0);
    assert_eq!(files(&path), before);

    campaign("FFI path", 500, |rng| {
        let other = b"\0/../dev/./".repeat(500);
        let input = mutate::mutate_bytes(text.as_bytes(), &[&other], rng);
        // SAFETY: as above.
        let opened = unsafe { kw_ffi_open(input.as_ptr(), input.len()) };
        if opened.is_null() {
            let mut length = 0;
            // SAFETY: a writable length.
            let pointer = unsafe { kw_ffi_last_error(&mut length) };
            assert_eq!(taken(pointer, length)["ok"], false);
        } else {
            assert_eq!(call(opened, br#"{"cmd":"status"}"#)["ok"], true);
            // SAFETY: the handle is live and closed once.
            unsafe { kw_ffi_close(opened) };
        }
    });
    // SAFETY: as above.
    unsafe { kw_ffi_close(handle) };
    assert_eq!(files(&path), before);
}
