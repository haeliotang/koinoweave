// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Frozen read-only JSON command protocol for the T02 FFI surface.
//!
//! Request: exactly one field, `{"cmd": "<name>"}`. Unknown or repeated fields, missing or
//! non-string `cmd`, invalid UTF-8, empty requests and requests above
//! [`MAX_REQUEST_BYTES`] are rejected before touching the kernel.
//!
//! Response: `{"api":{"name":"kw-ffi-json","version":"0.2.0"},"ok":true,"result":...}` or
//! `{"api":...,"ok":false,"code":"KW-…","detail":"…"}`. Every `result` is the same JSON as the
//! output of the matching `kw --json` command, but for `audit`: it is the snapshot of the kernel
//! (`kw-audit-export/2`), from which `kw audit` and `koinod` make their minimal Traceweave
//! export (`kw-traceweave-export/2`).
//!
//! 0.2.0 reports identities (`identity_id`, `key_epoch`, `key_id`, `suite`) where 0.1.0 had
//! Ed25519 key ids and `public_key_hex`.
//!
//! This surface is deliberately read-only. State-changing commands return
//! `KW-6005` until the T04 interface is separately reviewed and frozen.

use kw_kernel::Device;
use serde::Serialize;
use serde_json::{Value, json};

/// Response protocol identifier.
pub const API_NAME: &str = "kw-ffi-json";
/// Response protocol version.
pub const API_VERSION: &str = "0.2.0";
/// Maximum accepted request size (bytes).
pub const MAX_REQUEST_BYTES: usize = 1_048_576;
/// Maximum response size before returning a structured error (bytes).
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Error code used for state-changing commands on the read-only surface.
pub const ERROR_UNSUPPORTED_STATE_COMMAND: &str = "KW-6005";

/// Commands available on the read-only T02 surface.
pub const READ_ONLY_COMMANDS: &[&str] = &[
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
];

/// State-changing commands recognized only to reject them explicitly.
pub const REJECTED_STATE_COMMANDS: &[&str] = &[
    "init",
    "identity import",
    "identity rotate",
    "identity recover",
    "identity revoke",
    "trust add",
    "trust add-self",
    "trust revoke",
    "peer add",
    "peer revoke",
    "keystore rotate-kek",
    "keystore rotate",
    "crypto-policy forbid",
    "crypto-policy tighten",
    "ledger checkpoint create",
    "time anchor",
    "stock add",
    "capability import",
    "capability recheck",
    "delivery prepare",
    "delivery commit",
    "delivery cancel",
    "receipt import",
    "bundle import",
    "reconcile",
    "weave export",
    "weave owner cosign",
    "weave keyset add",
    "weave keyset remove",
    "weave import",
    "weave pending promote",
    "weave pending drop",
    "weave issuer init",
    "weave issuer ingest",
    "weave grant derive",
];

fn api() -> Value {
    json!({"name": API_NAME, "version": API_VERSION})
}

/// Serialize a successful response.
pub fn success_json(result: Value) -> String {
    json!({"api": api(), "ok": true, "result": result}).to_string()
}

/// Serialize an error response.
pub fn error_json(code: &str, detail: impl AsRef<str>) -> String {
    json!({
        "api": api(),
        "ok": false,
        "code": code,
        "detail": detail.as_ref(),
    })
    .to_string()
}

fn serialized<T: Serialize>(result: Result<T, kw_kernel::KernelError>) -> String {
    match result {
        Ok(value) => match serde_json::to_value(value) {
            Ok(value) => success_json(value),
            Err(error) => error_json(
                "KW-4007",
                format!("kernel view serialization failed: {error}"),
            ),
        },
        Err(error) => error_json(error.code(), error.detail()),
    }
}

/// Dispatch one read-only command against an already-open device.
///
/// Panic-free for all inputs handled by the caller; the C ABI additionally
/// contains panics because this function is not a safety boundary on its own.
pub fn dispatch_read_only(device: &Device, request: &str) -> String {
    if request.len() > MAX_REQUEST_BYTES {
        return error_json(
            "KW-1001",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
        );
    }
    // A general parser takes the last of two `cmd` members; another reader may take the first.
    let parsed = match kw_contract::strict::parse_value(request.as_bytes()) {
        Ok(value) => value,
        Err(error) => return error_json("KW-1001", format!("invalid JSON: {error}")),
    };
    let Some(object) = parsed.as_object() else {
        return error_json("KW-1001", "request must be a JSON object");
    };
    if object.len() != 1 {
        return error_json(
            "KW-1001",
            "request must contain exactly the `cmd` field and no others",
        );
    }
    let Some(cmd) = object.get("cmd").and_then(Value::as_str) else {
        return error_json("KW-1001", "`cmd` must be a string");
    };
    match cmd {
        "status" => serialized(device.status()),
        "capabilities" => serialized(device.list_capabilities()),
        "stock" => serialized(device.list_stock()),
        "receipts" => serialized(device.list_receipts()),
        "proposals" => serialized(device.list_proposals()),
        "replay" => serialized(device.verify_replay()),
        "audit" => serialized(device.audit_snapshot()),
        "time" => serialized(device.time_assessment()),
        "trust" => serialized(device.list_trusted_issuers()),
        "peers" => serialized(device.list_peers()),
        "version" => success_json(json!({
            "ffi_version": env!("CARGO_PKG_VERSION"),
            "kernel_version": kw_kernel::VERSION,
            "api": {"name": API_NAME, "version": API_VERSION},
        })),
        other if REJECTED_STATE_COMMANDS.contains(&other) => error_json(
            ERROR_UNSUPPORTED_STATE_COMMAND,
            "state-changing command is not available on the read-only FFI surface (G2A-T02); it is deferred until the T04 interface is separately reviewed",
        ),
        other => error_json("KW-6001", format!("unknown command `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_and_success_envelopes_are_stable() {
        let ok: Value = serde_json::from_str(&success_json(json!({"x": 1}))).unwrap();
        assert_eq!(ok["api"]["name"], API_NAME);
        assert_eq!(ok["api"]["version"], API_VERSION);
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["result"]["x"], 1);

        let err: Value = serde_json::from_str(&error_json("KW-1001", "bad")).unwrap();
        assert_eq!(err["api"]["name"], API_NAME);
        assert_eq!(err["ok"], false);
        assert_eq!(err["code"], "KW-1001");
        assert_eq!(err["detail"], "bad");
    }

    #[test]
    fn read_only_and_rejected_command_lists_do_not_overlap() {
        for command in READ_ONLY_COMMANDS {
            assert!(
                !REJECTED_STATE_COMMANDS.contains(command),
                "{command} is both read-only and state-changing"
            );
        }
    }
}
