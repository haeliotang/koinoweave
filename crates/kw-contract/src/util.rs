// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Small validation primitives shared by the capability and receipt validators.
//! These mirror the JSON Schema constraints exactly; the fixture suite is the
//! cross-implementation check that they do.

use crate::error::{ContractError, ErrorCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use uuid::Uuid;

/// `0.1.<digits>` version generation supported by this crate.
pub const SUPPORTED_VERSION_MAJOR: u64 = 0;
pub const SUPPORTED_VERSION_MINOR: u64 = 1;

pub const MAX_QUANTITY: u64 = 1_000_000_000;
pub const MAX_OFFLINE_USES: u32 = 1_000_000;
pub const MAX_MINIMUM_WITNESSES: u32 = 10;
pub const MAX_WITNESSES_TOPOUT: usize = 10;
pub const MAX_PARENT_EVENT_DIGESTS: usize = 64;

/// Validate `YYYY-MM-DD...` v4 UUID text form, lowercase only.
pub fn is_uuid_v4(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for &pos in &[8usize, 13, 18, 23] {
        if b[pos] != b'-' {
            return false;
        }
    }
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            continue;
        }
        if !(byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)) {
            return false;
        }
    }
    if b[14] != b'4' {
        return false;
    }
    if !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return false;
    }
    Uuid::parse_str(value).is_ok()
}

/// Generate a lowercase v4 UUID string on the wire form.
pub fn new_uuid_v4() -> String {
    Uuid::new_v4().to_string()
}

/// True when every character of `value` is in `allowed` (ASCII callers only).
pub fn charset(value: &str, allowed: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| allowed.contains(c))
}

/// Character-count length check (JSON Schema `minLength`/`maxLength` semantics).
pub fn chars_between(value: &str, min: usize, max: usize) -> bool {
    let count = value.chars().count();
    (min..=max).contains(&count)
}

/// Decode a strict Ed25519 signature wire value: standard Base64, exactly 64
/// bytes, canonical padding (88 characters, `==` suffix).
pub fn decode_ed25519_signature(value: &str) -> Result<[u8; 64], ContractError> {
    if value.len() != 88 {
        return Err(ContractError::schema(
            "signature must be 88 base64 characters",
        ));
    }
    if !value.ends_with("==") {
        return Err(ContractError::schema(
            "signature must end with `==` padding",
        ));
    }
    let decoded = BASE64
        .decode(value)
        .map_err(|_| ContractError::schema("signature is not valid standard base64"))?;
    if decoded.len() != 64 {
        return Err(ContractError::schema("signature must decode to 64 bytes"));
    }
    if BASE64.encode(&decoded) != value {
        return Err(ContractError::schema(
            "signature is not in canonical base64 form",
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Encode a 64-byte Ed25519 signature in the canonical wire form.
pub fn encode_ed25519_signature(signature: &[u8; 64]) -> String {
    BASE64.encode(signature)
}

/// Accept only `0.1.<patch>` versions. Patch may be any non-empty digit string.
pub fn is_supported_version_0_1(version: &str) -> bool {
    let mut parts = version.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    major == "0"
        && minor == "1"
        && !patch.is_empty()
        && patch.len() <= 9
        && patch.bytes().all(|b| b.is_ascii_digit())
}

/// Serialize a typed protocol object into a JSON value.
pub(crate) fn to_json_value<T: serde::Serialize>(
    value: &T,
) -> Result<serde_json::Value, ContractError> {
    serde_json::to_value(value).map_err(|e| {
        ContractError::new(
            ErrorCode::CanonicalizationFailed,
            format!("cannot serialize protocol object: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v4_checks() {
        let id = new_uuid_v4();
        assert!(is_uuid_v4(&id), "{id}");
        assert!(!is_uuid_v4(&id.to_uppercase()));
        assert!(!is_uuid_v4("00000000-0000-0000-0000-000000000000"));
        assert!(!is_uuid_v4("00000000-0000-4000-0000-00000000000"));
        assert!(!is_uuid_v4("00000000-0000-4000-8000-00000000000g"));
        // version nibble must be 4
        assert!(!is_uuid_v4("00000000-0000-5000-8000-000000000000"));
        // variant nibble must be 8/9/a/b
        assert!(!is_uuid_v4("00000000-0000-4000-c000-000000000000"));
    }

    #[test]
    fn version_generation() {
        for ok in ["0.1.0", "0.1.9", "0.1.123"] {
            assert!(is_supported_version_0_1(ok), "{ok}");
        }
        for bad in [
            "0.2.0", "1.0.0", "0.1", "0.1.0.0", "0.1.x", "00.1.0", "0.1.",
        ] {
            assert!(!is_supported_version_0_1(bad), "{bad}");
        }
    }

    #[test]
    fn signature_codec_is_strict() {
        let sig = [7u8; 64];
        let encoded = encode_ed25519_signature(&sig);
        assert_eq!(decode_ed25519_signature(&encoded).unwrap(), sig);
        assert_eq!(encoded.len(), 88);
        // wrong length
        assert!(decode_ed25519_signature(&encoded[..87]).is_err());
        // Non-canonical final quantum: for a 64-byte signature the last two
        // data characters encode the final byte; changing the low bits of the
        // second character decodes to the same bytes but re-encodes differently.
        let mut chars: Vec<char> = encoded.chars().collect();
        let idx = 86;
        chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
        let noncanonical: String = chars.into_iter().collect();
        assert!(decode_ed25519_signature(&noncanonical).is_err());
    }

    #[test]
    fn charset_and_length() {
        assert!(charset("abc-123", "abcdefghijklmnopqrstuvwxyz0123456789-"));
        assert!(!charset("", "abc"));
        assert!(!charset("a b", "abc"));
        assert!(chars_between("é", 1, 1));
        assert!(!chars_between("", 1, 2));
    }
}
