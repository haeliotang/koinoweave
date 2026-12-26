// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The daemon serves an existing device and never makes one.

use kw_contract::IdentityChain;
use kw_crypto::{SecretKey, Suite};
use kw_kernel::{Device, DeviceOptions, KernelError, RecoverySink, SystemClock};
use serde_json::Value;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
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

fn koinod(dir: &Path, input: impl AsRef<[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_koinod"))
        .arg("--data-dir")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A daemon that refused to start does not read its input.
    let _ = child.stdin.take().unwrap().write_all(input.as_ref());
    child.wait_with_output().unwrap()
}

#[test]
fn a_missing_device_is_refused_and_not_created() {
    let root = tempfile::tempdir().unwrap();
    let empty = root.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    for dir in [root.path().join("missing"), empty.clone()] {
        let out = koinod(&dir, "{\"cmd\":\"status\"}\n");
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("[KW-6004]"), "{stderr}");
        assert!(out.stdout.is_empty());
    }
    assert!(!root.path().join("missing").exists());
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
}

fn new_device(dir: &Path) {
    let options = DeviceOptions {
        name: "daemon".to_owned(),
        suite: Suite::MlDsa65Ed25519,
    };
    let clock = Arc::new(SystemClock::new());
    drop(Device::create(dir, &NoRecovery, clock, &options).unwrap());
}

fn answers(out: Output) -> Vec<Value> {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Bytes from whoever is at the other end of stdin end no daemon and fill no memory.
#[test]
fn a_bad_line_does_not_end_the_daemon() {
    let root = tempfile::tempdir().unwrap();
    // A name that is not UTF-8, where the file system allows one.
    let name = std::ffi::OsStr::from_bytes(b"dev-\xff");
    let mut dir = root.path().join(name);
    if std::fs::create_dir(&dir).is_err() {
        dir = root.path().join("dev");
    } else {
        std::fs::remove_dir(&dir).unwrap();
    }
    new_device(&dir);
    let status = b"{\"cmd\":\"status\"}";
    let mut input = b"\xff\xfe\n".to_vec();
    input.extend_from_slice(status);
    input.extend(b"\r\n\n");
    // Exactly at the limit, one byte longer, and much longer.
    for length in [1 << 20, (1 << 20) + 1, 5 << 20] {
        input.extend_from_slice(status);
        input.extend(std::iter::repeat_n(b' ', length - status.len()));
        input.push(b'\n');
    }
    // Without a newline at the end.
    input.extend_from_slice(status);
    let lines = answers(koinod(&dir, input));
    let codes: Vec<_> = lines[1..]
        .iter()
        .map(|line| line["code"].as_str())
        .collect();
    let bad = Some("KW-1001");
    assert_eq!(codes, [bad, None, None, bad, bad, None], "{lines:?}");
    for index in [2, 3, 6] {
        assert_eq!(lines[index]["result"]["identity_state"], "ACTIVE");
    }
}

#[test]
fn commands_are_answered_line_by_line() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("dev");
    new_device(&dir);
    let input = r#"{"cmd":"status"}
not json
{"cmd":"init"}
{"cmd":"replay"}
{"cmd":"reconcile"}
{"cmd":"audit"}
{"cmd":"shutdown"}
{"cmd":"status"}
"#;
    let lines = answers(koinod(&dir, input));
    assert_eq!(lines.len(), 8, "{lines:?}");
    assert_eq!(lines[0]["event"], "ready");
    assert_eq!(lines[1]["result"]["identity_state"], "ACTIVE");
    assert_eq!(lines[2]["code"], "KW-1001");
    assert_eq!(lines[3]["code"], "KW-6001");
    assert_eq!(lines[4]["result"]["projections_match"], true);
    assert_eq!(lines[5]["ok"], true);
    assert_eq!(lines[6]["result"]["format"], "kw-traceweave-export/2");
    assert_eq!(lines[7]["result"], "shutting down");
}
