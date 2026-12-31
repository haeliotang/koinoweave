// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-CJ v1 canonical JSON, SHA-256 helpers and the `sha256:` digest type.
//!
//! The canonicalizer is intentionally restricted: no floating point, UTF-16
//! code-unit ordering for object members, ECMAScript string escaping. See
//! `docs/protocols/canonical-encoding.md`. It exists so that independently
//! written implementations produce byte-identical signing payloads.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::fmt;
use std::str::FromStr;

/// Canonicalization failures. These are always surfaced as `KW-1004` through
/// [`ContractError`](crate::ContractError).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    #[error("floating-point numbers are not representable in KW-CJ v1")]
    FloatingPoint,
    #[error("value cannot be canonicalized: {0}")]
    Unsupported(String),
}

/// Serialize `value` to KW-CJ v1 canonical JSON.
pub fn canonicalize(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Serialize `value` to KW-CJ v1 canonical JSON bytes (UTF-8).
pub fn canonicalize_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    Ok(canonicalize(value)?.into_bytes())
}

/// Parse strict JSON (see [`crate::strict`]) and canonicalize it.
pub fn canonicalize_json_bytes(bytes: &[u8]) -> Result<Vec<u8>, CanonicalError> {
    let value = crate::strict::parse_value(bytes)
        .map_err(|e| CanonicalError::Unsupported(e.detail().to_owned()))?;
    canonicalize_bytes(&value)
}

fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(CanonicalError::FloatingPoint);
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Raw SHA-256 digest bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `sha256:<lowercase hex>` for arbitrary bytes.
pub fn sha256_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha256_bytes(data)))
}

/// Parse a `sha256:<64 lowercase hex>` digest string into raw bytes.
pub fn parse_sha256_prefixed(value: &str) -> Result<[u8; 32], DigestError> {
    let hex_part = value.strip_prefix("sha256:").ok_or(DigestError)?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DigestError);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).map_err(|_| DigestError)?;
    Ok(out)
}

/// Error for malformed `sha256:` strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("digest must be `sha256:` followed by 64 lowercase hex characters")]
pub struct DigestError;

/// A SHA-256 digest rendered as `sha256:<lowercase hex>` in JSON.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Digest of arbitrary bytes.
    pub fn of_bytes(data: &[u8]) -> Self {
        Self(sha256_bytes(data))
    }

    /// SHA-256(`domain` || `\n` || `data`), the form of every 0.2 content digest.
    pub fn with_domain(domain: &str, data: &[u8]) -> Self {
        let hash = Sha256::new()
            .chain_update(domain)
            .chain_update(b"\n")
            .chain_update(data);
        Self(hash.finalize().into())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `sha256:<hex>` representation used on the wire.
    pub fn to_prefixed_hex(&self) -> String {
        format!("sha256:{}", hex::encode(self.0))
    }

    /// Parse the strict wire representation (`sha256:` + 64 lowercase hex).
    pub fn parse_prefixed(value: &str) -> Result<Self, DigestError> {
        parse_sha256_prefixed(value).map(Self)
    }

    /// Hex digest without the `sha256:` prefix.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_prefixed_hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_prefixed_hex())
    }
}

impl FromStr for Digest {
    type Err = DigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_prefixed(s)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_prefixed_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse_prefixed(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(v: Value) -> String {
        canonicalize(&v).expect("canonicalizable")
    }

    #[test]
    fn empty_containers() {
        assert_eq!(canon(json!({})), "{}");
        assert_eq!(canon(json!([])), "[]");
    }

    #[test]
    fn key_ordering_is_utf16_lexicographic() {
        let v = json!({"b": 1, "a": 2, "aa": 3, "A": 4, "": 5});
        assert_eq!(canon(v), r#"{"":5,"A":4,"a":2,"aa":3,"b":1}"#);
    }

    #[test]
    fn integers_and_booleans_and_null() {
        assert_eq!(
            canon(
                json!({"n": -1, "z": 0, "max": 18446744073709551615u64, "b": true, "f": false, "null": null})
            ),
            r#"{"b":true,"f":false,"max":18446744073709551615,"n":-1,"null":null,"z":0}"#
        );
    }

    #[test]
    fn floats_are_rejected() {
        let err = canonicalize(&json!(1.5)).unwrap_err();
        assert_eq!(err, CanonicalError::FloatingPoint);
    }

    #[test]
    fn escapes_match_ecmascript() {
        let v = json!({"s": "\"\\\u{0000}\u{0001}\u{0008}\u{0009}\u{000a}\u{000b}\u{000c}\u{000d}\u{001f}/é😀"});
        assert_eq!(
            canon(v),
            r#"{"s":"\"\\\u0000\u0001\b\t\n\u000b\f\r\u001f/é😀"}"#
        );
    }

    #[test]
    fn array_order_is_preserved() {
        assert_eq!(canon(json!([3, 1, 2])), "[3,1,2]");
    }

    #[test]
    fn digest_roundtrip() {
        let d = Digest::of_bytes(b"hello");
        let s = d.to_prefixed_hex();
        assert_eq!(Digest::parse_prefixed(&s), Ok(d));
        assert_eq!(serde_json::to_value(d).unwrap(), json!(s));
        let back: Digest = serde_json::from_value(json!(s)).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn digest_rejects_non_canonical_forms() {
        assert!(Digest::parse_prefixed("sha256:ABCD").is_err());
        assert!(Digest::parse_prefixed("SHA256:0000").is_err());
        assert!(Digest::parse_prefixed(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(Digest::parse_prefixed(&format!("sha256:{}", "0".repeat(63))).is_err());
        let ok = format!("sha256:{}", "0".repeat(64));
        assert!(Digest::parse_prefixed(&ok).is_ok());
    }

    #[test]
    fn canonicalize_json_bytes_normalizes_whitespace() {
        let a = canonicalize_json_bytes(br#"{ "b" : 2, "a" : 1 }"#).unwrap();
        let b = canonicalize_json_bytes(br#"{"a":1,"b":2}"#).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn canonicalize_json_bytes_refuses_duplicates() {
        assert!(canonicalize_json_bytes(br#"{"a":1,"a":2}"#).is_err());
    }

    /// Check values printed in `canonical-encoding-0.2.md` section 4.
    #[test]
    fn domain_digests_match_the_published_check_values() {
        for (domain, hex) in [
            (
                "koinoweave/2/capability",
                "544b0f365d279356c9b4142a18ce9d324997f71c0476e74725c09ee49c2e5f35",
            ),
            (
                "koinoweave/2/receipt",
                "cac4636c47a05ff44176ef212446f0e756bd5e312d50bc9e051c7a9932a87127",
            ),
            (
                "koinoweave/2/identity-record",
                "0e44c7a216e59d54ce06f18ae97408271a6f86fbd2f1264133d1078b2ef51ce8",
            ),
            (
                "koinoweave/2/identity-id",
                "e059f5ad19dc7ebf7107c3fd2fc595a021903adcbb6d14dca1fdd8593549192b",
            ),
        ] {
            assert_eq!(Digest::with_domain(domain, br#"{"a":1}"#).to_hex(), hex);
        }
    }
}
