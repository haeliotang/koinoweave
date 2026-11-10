// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `koinod` — minimal headless Koinoweave daemon.
//!
//! v0.1 is intentionally a single-process control loop, not an async network
//! service: the offline kernel is synchronous and all external transports belong
//! to later gates. The daemon opens (or creates) a device directory, prints its
//! status, and serves newline-delimited JSON commands on stdin/stdout for local
//! supervision tooling.
//!
//! Commands:
//! - `{"cmd":"status"}`
//! - `{"cmd":"replay"}`
//! - `{"cmd":"reconcile"}`
//! - `{"cmd":"audit"}`
//! - `{"cmd":"shutdown"}`
//!
//! This is a control surface, not a security boundary: anyone who can attach to
//! stdin can read the local (non-secret) state. It does not expose secret keys.

use kw_kernel::{Device, KernelError};
use serde_json::{Value, json};
use std::io::{BufRead, Write};

/// AGPL-3.0-or-later §13 source notice. Default points at the repository and
/// the commit this binary was built from; `KOINOWEAVE_SOURCE_URL` overrides it.
const SOURCE_URL: &str = match option_env!("KOINOWEAVE_SOURCE_URL") {
    Some(url) => url,
    None => concat!(
        env!("CARGO_PKG_REPOSITORY"),
        "/tree/",
        env!("KOINOWEAVE_SOURCE_REV")
    ),
};

fn main() {
    if let Err(error) = run() {
        eprintln!("koinod error [{}]: {}", error.code(), error.detail());
        std::process::exit(1);
    }
}

fn run() -> Result<(), KernelError> {
    let mut data_dir = None;
    let mut once = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" | "-d" => {
                data_dir = Some(
                    args.next()
                        .ok_or_else(|| KernelError::invalid_state("--data-dir needs a value"))?,
                );
            }
            "--once" => once = true,
            "--version" | "-V" => {
                println!(
                    "koinod {} (AGPL-3.0-or-later)\nSource: {}",
                    env!("CARGO_PKG_VERSION"),
                    SOURCE_URL
                );
                return Ok(());
            }
            "--help" | "-h" => {
                println!("usage: koinod --data-dir <dir> [--once]");
                println!("License: AGPL-3.0-or-later");
                println!("Source: {SOURCE_URL}");
                return Ok(());
            }
            other if data_dir.is_none() && !other.starts_with('-') => {
                data_dir = Some(other.to_owned());
            }
            other => {
                return Err(KernelError::invalid_state(format!(
                    "unknown argument `{other}`"
                )));
            }
        }
    }
    let data_dir =
        data_dir.ok_or_else(|| KernelError::invalid_state("--data-dir <dir> is required"))?;
    let mut device = Device::open(data_dir)?;
    emit(&json!({ "event": "ready", "status": device.status()? }))?;
    if once {
        return Ok(());
    }
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| KernelError::internal(format!("stdin: {e}")))?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let command: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(error) => {
                emit(
                    &json!({ "ok": false, "code": "KW-1001", "detail": format!("invalid JSON: {error}") }),
                )?;
                continue;
            }
        };
        let name = command.get("cmd").and_then(Value::as_str).unwrap_or("");
        let response = match name {
            "status" => json!({ "ok": true, "result": device.status()? }),
            "replay" => json!({ "ok": true, "result": device.verify_replay()? }),
            "reconcile" => json!({ "ok": true, "result": device.reconcile()? }),
            "audit" => {
                let snapshot = device.audit_snapshot()?;
                match kw_bridge_trace::build_audit_export(&snapshot) {
                    Ok(value) => json!({ "ok": true, "result": value }),
                    Err(error) => {
                        json!({ "ok": false, "code": error.code(), "detail": error.to_string() })
                    }
                }
            }
            "shutdown" => {
                emit(&json!({ "ok": true, "result": "shutting down" }))?;
                return Ok(());
            }
            other => json!({
                "ok": false,
                "code": "KW-6001",
                "detail": format!("unknown daemon command `{other}`"),
            }),
        };
        emit(&response)?;
    }
    Ok(())
}

fn emit(value: &Value) -> Result<(), KernelError> {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer(&mut lock, value)?;
    lock.write_all(b"\n")
        .and_then(|_| lock.flush())
        .map_err(|e| KernelError::internal(format!("stdout: {e}")))
}
