// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `koinod` — minimal headless Koinoweave daemon.
//!
//! v0.1 is intentionally a single-process control loop, not an async network
//! service: the offline kernel is synchronous and all external transports belong
//! to later gates. The daemon opens an existing device directory (`kw init` makes
//! one; the daemon never does, `KW-6004`), prints its status, and serves
//! newline-delimited JSON commands on stdin/stdout for local supervision tooling.
//!
//! Commands:
//! - `{"cmd":"status"}`
//! - `{"cmd":"replay"}`
//! - `{"cmd":"reconcile"}`
//! - `{"cmd":"audit"}`
//! - `{"cmd":"shutdown"}`
//!
//! A command that fails is answered with `{"ok":false,"code":...,"detail":...}` and the daemon
//! goes on, also after a line that is not UTF-8, not JSON or longer than 1 MiB. Only a failure to open the device or to use stdin/stdout ends it.
//!
//! This is a control surface, not a security boundary: anyone who can attach to
//! stdin can read the local (non-secret) state. It does not expose secret keys.

use kw_contract::ErrorCode;
use kw_kernel::{Device, KernelError};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::{BufRead, Read, Write};

/// Longest command line, as for requests to `kw-ffi`.
const MAX_LINE_BYTES: usize = 1024 * 1024;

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
    let mut data_dir: Option<OsString> = None;
    let mut once = false;
    // A path need not be UTF-8.
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_string_lossy().as_ref() {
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
                data_dir = Some(arg);
            }
            other => {
                return Err(KernelError::invalid_state(format!(
                    "unknown argument {other:?}"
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
    let mut stdin = std::io::stdin().lock();
    loop {
        let line = read_line(&mut stdin);
        let command = match line.map_err(|e| KernelError::internal(format!("stdin: {e}")))? {
            Line::End => return Ok(()),
            Line::Text(line) if line.trim_ascii().is_empty() => continue,
            Line::Text(line) => serde_json::from_slice::<Value>(&line)
                .map_err(|error| format!("invalid JSON: {error}")),
            Line::TooLong => Err(format!("a line has more than {MAX_LINE_BYTES} bytes")),
        };
        let command = match command {
            Ok(value) => value,
            Err(detail) => {
                emit(&json!({ "ok": false, "code": "KW-1001", "detail": detail }))?;
                continue;
            }
        };
        let name = command.get("cmd").and_then(Value::as_str).unwrap_or("");
        if name == "shutdown" {
            emit(&json!({ "ok": true, "result": "shutting down" }))?;
            return Ok(());
        }
        let response = match answer(&mut device, name) {
            Ok(result) => json!({ "ok": true, "result": result }),
            Err(error) => {
                json!({ "ok": false, "code": error.code(), "detail": error.detail() })
            }
        };
        emit(&response)?;
    }
}

enum Line {
    Text(Vec<u8>),
    /// Skipped up to its end, without keeping it in memory.
    TooLong,
    End,
}

fn read_line(input: &mut impl BufRead) -> std::io::Result<Line> {
    let mut line = Vec::new();
    let limit = MAX_LINE_BYTES as u64 + 1;
    if input.by_ref().take(limit).read_until(b'\n', &mut line)? == 0 {
        return Ok(Line::End);
    }
    if line.ends_with(b"\n") || line.len() <= MAX_LINE_BYTES {
        return Ok(Line::Text(line));
    }
    input.skip_until(b'\n')?;
    Ok(Line::TooLong)
}

fn answer(device: &mut Device, command: &str) -> Result<Value, KernelError> {
    Ok(match command {
        "status" => serde_json::to_value(device.status()?)?,
        "replay" => serde_json::to_value(device.verify_replay()?)?,
        "reconcile" => serde_json::to_value(device.reconcile()?)?,
        "audit" => {
            kw_bridge_trace::build_audit_export(&device.audit_snapshot()?).map_err(|error| {
                let code = ErrorCode::from_code(error.code());
                let code = code.unwrap_or(ErrorCode::StateInvariantViolation);
                KernelError::new(code, error.to_string())
            })?
        }
        other => {
            return Err(KernelError::invalid_state(format!(
                "unknown daemon command `{other}`"
            )));
        }
    })
}

fn emit(value: &Value) -> Result<(), KernelError> {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer(&mut lock, value)?;
    lock.write_all(b"\n")
        .and_then(|_| lock.flush())
        .map_err(|e| KernelError::internal(format!("stdout: {e}")))
}
