// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Validation primitives shared by all document kinds. They mirror the JSON Schemas; the shared
//! fixtures are the cross-implementation check that they do.

use crate::canonical::canonicalize_bytes;
use crate::error::{ContractError, ErrorCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The only accepted value of every `version` member.
pub const PROTOCOL_VERSION: &str = "0.2.0";

/// Limit of a capability, receipt, checkpoint or binding, in bytes.
pub const MAX_ARTIFACT_BYTES: usize = 262_144;
/// Limit of an identity record, in bytes of its KW-CJ encoding.
pub const MAX_IDENTITY_RECORD_BYTES: usize = 65_536;
/// Limit of a bundle or identity-records file, in bytes.
pub const MAX_CARRIER_BYTES: usize = 1_048_576;
/// Limit of a recovery file and of a binding sidecar, in bytes.
pub const MAX_LARGE_FILE_BYTES: usize = 8 * 1_048_576;

pub const MAX_QUANTITY: u64 = 1_000_000_000;
pub const MAX_OFFLINE_USES: u32 = 1_000_000;
pub const MAX_MINIMUM_WITNESSES: u32 = 10;
pub const MAX_WITNESSES_TOPOUT: usize = 10;
pub const MAX_PARENT_EVENT_DIGESTS: usize = 64;

/// Lowercase version 4 UUID, variant 8, 9, a or b.
pub fn is_uuid_v4(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 36
        && b[14] == b'4'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
        && b.iter().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => is_lower_hex_digit(*byte),
        })
}

/// A new random lowercase version 4 UUID; `KW-8005` if the random source fails.
pub fn new_uuid_v4() -> Result<String, ContractError> {
    Ok(kw_crypto::rng::uuid_v4()?)
}

fn is_lower_hex_digit(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// `prefix` followed by exactly `digits` lowercase hex digits.
pub(crate) fn is_prefixed_hex(value: &str, prefix: &str, digits: usize) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|hex| hex.len() == digits && hex.bytes().all(is_lower_hex_digit))
}

/// Length in Unicode code points (JSON Schema `minLength`/`maxLength`).
pub(crate) fn chars_between(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.chars().count())
}

/// `KW-1001` with `what` unless `ok`.
pub(crate) fn require(ok: bool, what: &str) -> Result<(), ContractError> {
    if ok {
        Ok(())
    } else {
        Err(ContractError::schema(format!("{what} is not valid")))
    }
}

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// RFC 4648 section 4, padded, zero trailing bits; anything else is `KW-1001`.
pub(crate) fn decode_base64(value: &str) -> Result<Vec<u8>, ContractError> {
    STANDARD
        .decode(value)
        .map_err(|_| ContractError::schema("value is not canonical standard base64"))
}

/// Base64 of exactly `N` bytes, else `KW-1001`.
pub(crate) fn decode_base64_array<const N: usize>(value: &str) -> Result<[u8; N], ContractError> {
    decode_base64(value)?
        .try_into()
        .map_err(|_| ContractError::schema(format!("base64 value does not hold {N} bytes")))
}

/// Pipeline steps P2 and P3: `protocol`, then `version`.
pub(crate) fn check_header(document: &Value, protocol: &str) -> Result<(), ContractError> {
    let member = |name: &str| {
        document
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| ContractError::schema(format!("`{name}` is missing or not a string")))
    };
    check_protocol(member("protocol")?, protocol)?;
    check_version(member("version")?)
}

/// P2 and P3 for a typed value, which may not have come from a parser.
pub(crate) fn check_typed_header(
    protocol: &str,
    version: &str,
    expected: &str,
) -> Result<(), ContractError> {
    check_protocol(protocol, expected)?;
    check_version(version)
}

fn check_protocol(got: &str, protocol: &str) -> Result<(), ContractError> {
    if got != protocol {
        return Err(ContractError::new(
            ErrorCode::UnsupportedProtocol,
            format!("expected protocol `{protocol}`"),
        ));
    }
    Ok(())
}

fn check_version(got: &str) -> Result<(), ContractError> {
    if got != PROTOCOL_VERSION {
        return Err(ContractError::new(
            ErrorCode::UnsupportedVersion,
            format!("expected version `{PROTOCOL_VERSION}`"),
        ));
    }
    Ok(())
}

/// Read a typed document and require that writing it gives back the same value.
///
/// serde alone is too lax for a signed format: it takes an array for a struct, an object for an
/// enum name and null for an absent optional member. The comparison refuses all of these and any
/// unknown member, and it proves that the bytes signed for the typed value are the bytes received.
pub(crate) fn typed<T: DeserializeOwned + Serialize>(document: &Value) -> Result<T, ContractError> {
    let read = T::deserialize(document)
        .map_err(|e| ContractError::schema(format!("schema violation: {e}")))?;
    if to_json_value(&read)? == *document {
        Ok(read)
    } else {
        Err(ContractError::schema(
            "schema violation: unknown member, null member or wrong JSON type",
        ))
    }
}

pub(crate) fn to_json_value<T: Serialize>(value: &T) -> Result<Value, ContractError> {
    serde_json::to_value(value).map_err(|e| {
        ContractError::new(
            ErrorCode::CanonicalizationFailed,
            format!("cannot serialize protocol object: {e}"),
        )
    })
}

/// KW-CJ of `value` without the members named by `paths`; see [`remove`].
pub(crate) fn canonical_without<T: Serialize>(
    value: &T,
    paths: &[&[&str]],
) -> Result<Vec<u8>, ContractError> {
    let mut json = to_json_value(value)?;
    for path in paths {
        remove(&mut json, path);
    }
    Ok(canonicalize_bytes(&json)?)
}

/// Remove the member at `path`. An array on the way applies the rest of the path to every item.
fn remove(value: &mut Value, path: &[&str]) {
    match (value, path) {
        (Value::Array(items), _) => items.iter_mut().for_each(|item| remove(item, path)),
        (Value::Object(map), [last]) => {
            map.remove(*last);
        }
        (Value::Object(map), [first, rest @ ..]) => {
            if let Some(inner) = map.get_mut(*first) {
                remove(inner, rest);
            }
        }
        _ => {}
    }
}

/// KW-CJ text of a complete document, the form to store and to export.
pub(crate) fn canonical_text<T: Serialize>(value: &T) -> Result<String, ContractError> {
    Ok(crate::canonical::canonicalize(&to_json_value(value)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use serde_json::json;

    #[test]
    fn uuid_v4_checks() {
        let id = new_uuid_v4().unwrap();
        assert!(is_uuid_v4(&id), "{id}");
        assert!(!is_uuid_v4(&id.to_uppercase()));
        assert!(!is_uuid_v4(&format!("{id}\n")));
        assert!(!is_uuid_v4("00000000-0000-0000-0000-000000000000"));
        assert!(!is_uuid_v4("00000000-0000-4000-0000-00000000000"));
        assert!(!is_uuid_v4("00000000-0000-4000-8000-00000000000g"));
        assert!(!is_uuid_v4("00000000-0000-5000-8000-000000000000"));
        assert!(!is_uuid_v4("00000000-0000-4000-c000-000000000000"));
    }

    #[test]
    fn version_is_matched_exactly() {
        let check = |version: Value| {
            check_header(&json!({"protocol": "p", "version": version}), "p")
                .err()
                .map(|e| e.code_str())
        };
        assert_eq!(check(json!("0.2.0")), None);
        for bad in [
            "0.1.0", "0.2.1", "0.2", "1.0.0", "0.2.0 ", "0.2.0\n", "00.2.0", "",
        ] {
            assert_eq!(check(json!(bad)), Some("KW-1003"), "{bad}");
        }
        assert_eq!(check(json!(2)), Some("KW-1001"));
        let wrong_both = json!({"protocol": "q", "version": "0.1.0"});
        assert_eq!(
            check_header(&wrong_both, "p").unwrap_err().code_str(),
            "KW-1002"
        );
    }

    #[test]
    fn base64_is_strict() {
        let encoded = encode_base64(&[7u8; 64]);
        assert_eq!(decode_base64(&encoded).unwrap(), [7u8; 64]);
        assert!(decode_base64_array::<64>(&encoded).is_ok());
        assert!(decode_base64_array::<63>(&encoded).is_err());
        for bad in [
            "AAAAA", "AA", "AB==", "AAB=", "AA==\n", " AAAA", "-_-_", "AA=A",
        ] {
            assert!(decode_base64(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hex_prefix_and_length() {
        assert!(is_prefixed_hex("x-0f", "x-", 2));
        for bad in ["x-0F", "x-0", "x-0f0", "y-0f", "x-0g"] {
            assert!(!is_prefixed_hex(bad, "x-", 2), "{bad}");
        }
        assert!(chars_between("é", 1, 1));
        assert!(!chars_between("", 1, 2));
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct Sample {
        inner: Inner,
        kind: Kind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        option: Option<u32>,
    }
    #[derive(Debug, Serialize, Deserialize)]
    struct Inner {
        a: u32,
    }
    #[derive(Debug, Serialize, Deserialize)]
    enum Kind {
        One,
    }

    #[test]
    fn typed_refuses_what_serde_tolerates() {
        assert!(typed::<Sample>(&json!({"inner": {"a": 1}, "kind": "One"})).is_ok());
        for bad in [
            json!({"inner": [1], "kind": "One"}),
            json!({"inner": {"a": 1}, "kind": {"One": null}}),
            json!({"inner": {"a": 1}, "kind": "One", "option": null}),
            json!({"inner": {"a": 1, "b": 2}, "kind": "One"}),
            json!([{"a": 1}, "One"]),
        ] {
            assert_eq!(
                typed::<Sample>(&bad).unwrap_err().code(),
                ErrorCode::SchemaInvalid,
                "{bad}"
            );
        }
    }

    #[test]
    fn members_are_removed_through_arrays() {
        let value = json!({"s": {"v": 1, "k": 2}, "w": [{"v": 1, "k": 3}, {"v": 4}]});
        let bytes = canonical_without(&value, &[&["s", "v"], &["w", "v"], &["none"]]).unwrap();
        assert_eq!(bytes, br#"{"s":{"k":2},"w":[{"k":3},{}]}"#);
    }

    /// `KW-1004` cannot be reached from a document, only from values built in memory.
    #[test]
    fn unrepresentable_values_are_kw1004() {
        let error = canonical_without(&json!({"a": 1.5}), &[]).unwrap_err();
        assert_eq!(error.code_str(), "KW-1004");
    }
}
