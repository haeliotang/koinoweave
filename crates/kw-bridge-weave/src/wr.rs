// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Minimal WR-CJ v1 / byte-construction helpers for `weave-record/1`.
//!
//! KW-CJ v1 and WR-CJ v1 are both restricted RFC 8785 profiles: UTF-16
//! member ordering, ECMAScript escaping and integer-only numbers. The
//! canonicaliser is the one already used by the frozen Koinoweave contract
//! crate; this module only adds the `weave-record/1` domain separators and
//! encodings.

use crate::error::WeaveError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use time::macros::format_description;

pub const RECORD_DIGEST_PREFIX: &[u8] = b"weave-record/1/digest\n";
pub const RECORD_SIG_PREFIX: &[u8] = b"weave-record/1/sig\n";
pub const MANIFEST_DIGEST_PREFIX: &[u8] = b"weave-record/1/manifest-digest\n";
pub const MANIFEST_SIG_PREFIX: &[u8] = b"weave-record/1/manifest\n";

/// Canonicalise a JSON value as WR-CJ v1.
pub fn canonical(value: &Value) -> Result<String, WeaveError> {
    kw_contract::canonicalize(value).map_err(|error| WeaveError::Canonical(error.to_string()))
}

/// Strict unpadded base64url encoding.
pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Key id per `weave-record/1` §2.5.
pub fn key_id(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    format!("ed25519:{}", hex::encode(&digest[..16]))
}

/// `sha256:<lowercase hex>`.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// `sha256:<lowercase hex>` of raw bytes already known to be a digest.
pub fn digest_hex(bytes: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(bytes))
}

/// Record digest (§2.2).
pub fn record_digest(record: &Value) -> Result<String, WeaveError> {
    let mut unsigned = record.clone();
    if let Some(object) = unsigned.as_object_mut() {
        object.remove("sigs");
    }
    let canonical = canonical(&unsigned)?;
    let mut hasher = Sha256::new();
    hasher.update(RECORD_DIGEST_PREFIX);
    hasher.update(canonical.as_bytes());
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Manifest digest (§2.4) over the canonical manifest bytes without trailing LF.
pub fn manifest_digest(canonical_manifest: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MANIFEST_DIGEST_PREFIX);
    hasher.update(canonical_manifest);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Message signed by a record signature.
pub fn record_sig_message(record_digest: &str) -> Vec<u8> {
    let mut message = RECORD_SIG_PREFIX.to_vec();
    message.extend_from_slice(record_digest.as_bytes());
    message
}

/// Message signed by the container manifest signature.
pub fn manifest_sig_message(manifest_digest: &str) -> Vec<u8> {
    let mut message = MANIFEST_SIG_PREFIX.to_vec();
    message.extend_from_slice(manifest_digest.as_bytes());
    message
}

const TS_FORMAT: &[time::format_description::FormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// Format a Unix timestamp as a `weave-record/1` TS literal.
pub fn ts_from_unix(unix: i64) -> Result<String, WeaveError> {
    let value = OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|error| WeaveError::Canonical(format!("invalid timestamp: {error}")))?;
    value
        .format(TS_FORMAT)
        .map_err(|error| WeaveError::Canonical(format!("timestamp formatting: {error}")))
}

/// Current time as a TS literal.
pub fn now_ts() -> Result<String, WeaveError> {
    ts_from_unix(OffsetDateTime::now_utc().unix_timestamp())
}
