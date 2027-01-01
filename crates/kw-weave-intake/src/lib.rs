// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `weave-record/1` intake for Koinoweave (J2b, ADR 0007).
//!
//! Received containers are copied into private staging, verified there by the embedded
//! Hyphaweave H1 verifier library, and the staged bytes are stored unchanged (§11.11). Import
//! accepts only what H1 judges valid; a narrow pending-trust area holds chain-head containers
//! that would be valid once their own human or organization root declarations are trusted.
//! Nothing received is projected into Koinoweave's domain tables; the only consumer is the
//! grant view and the derivation of KW-001 capabilities from human-signed root grants, which
//! goes through the existing KW-001 admission path.
//!
//! Two trust stores are involved and they are never mixed:
//! - the device-local **weave keyset** (`kw weave keyset`), handed to H1 as its keyset;
//! - the KW-001 **issuer trust registry** (`kw trust add`), used by capability admission.

#[cfg(feature = "retired-weave-1-writer")]
pub mod carry;
pub mod decide;
pub mod derive;
pub mod erasure;
pub mod error;
pub mod fsio;
mod gendir;
pub mod grants;
pub mod import;
pub mod issuer;
pub mod keyset;
pub mod retired;
pub mod rooted;
pub mod store;
pub mod v2;

pub use error::{IntakeError, Result};

/// The Hyphaweave commit the embedded verifier is built from. Must equal the `rev` of the
/// `hyphaweave-verify` git dependency in `Cargo.toml` and in `Cargo.lock` (checked by a test).
pub const HYPHAWEAVE_REV: &str = "7353a1fa3a38a01b28ea92abecd0821ce3043679";

/// The same for the verifier of `weave-record/2` (`hyphaweave-verify-2`, ADR 0015).
pub const HYPHAWEAVE_2_REV: &str = "b8f313a13791b89541ceac30b378e8863ac54d73";

/// The receiver's own container size limit (bytes read from the input, directory or zip).
/// The §13 limits of the format are enforced by H1 itself.
pub const DEVICE_MAX_CONTAINER_BYTES: u64 = 64 * 1024 * 1024;

/// Largest key declaration file `kw weave keyset add` reads (the verifier record limit).
pub const MAX_DECLARATION_BYTES: u64 = hyphaweave_verify::limits::MAX_RECORD_BYTES as u64;

/// Process exit codes of `kw weave import` and `kw weave pending promote`.
pub mod exit {
    pub const ACCEPTED: i32 = 0;
    pub const REJECTED: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const PENDING: i32 = 3;
    pub const FORK: i32 = 4;
}

/// Named fault points for crash tests. Only a `test-hooks` build reads `KW_INTAKE_FAULT`; the
/// default build compiles this to nothing.
#[cfg(feature = "test-hooks")]
pub fn fault(point: &str) {
    if std::env::var("KW_INTAKE_FAULT").ok().as_deref() == Some(point) {
        eprintln!("FAULT {point}");
        std::process::abort();
    }
}

#[cfg(not(feature = "test-hooks"))]
#[inline(always)]
pub fn fault(_point: &str) {}

/// Named input faults for tests (`test-hooks` builds only, same variable as [`fault`]): `true`
/// when `KW_INTAKE_FAULT` names `point`. Used only to corrupt an input a check reads, never to
/// replace the check.
#[cfg(feature = "test-hooks")]
pub fn injected(point: &str) -> bool {
    std::env::var("KW_INTAKE_FAULT").ok().as_deref() == Some(point)
}

#[cfg(not(feature = "test-hooks"))]
#[inline(always)]
pub fn injected(_point: &str) -> bool {
    false
}

/// `sha256:<hex>` of bytes, using the embedded verifier's digest function.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    hyphaweave_verify::digest::sha256_digest_string(bytes)
}

/// Lower-case hex part of a `sha256:<hex>` string.
pub fn digest_hex(digest: &str) -> Option<&str> {
    let hex = digest.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(hex)
}

// The test material is written for the tests beside this crate.
#[cfg(test)]
extern crate self as kw_weave_intake;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::*;
    use crate::support::*;
    use serde_json::json;

    /// How often a container is opened, and how often H1 runs for a check, does not depend on
    /// how many key revocations a sender put into it.
    #[test]
    fn many_key_revocations_do_not_cost_more_reads() {
        const RECORDED: &str = "2026-11-24T12:00:00.000Z";
        let counts = [1, 40].map(|count| {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let (mut device, issuer) = derive_device(root);
            let mut files: Vec<_> = [ORG_DECLARATION, NODE_DECLARATION]
                .iter()
                .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
                .collect();
            for index in 0..count {
                // About the key that signed the sample grants, but later than them.
                let mut value = sample_value(ORG_DECLARATION);
                value["kind"] = json!(derive::KIND_KEY_REVOKED);
                value["id"] = json!(format!("revocation-{index}"));
                value["recorded_at"] = json!(RECORDED);
                value["body"] = json!({
                    "effective_at": RECORDED, "key": AW_ADMIN1_KEY_ID, "reason": "other",
                });
                resign(&mut value, &[&key(AW_ORG_LABEL)]);
                files.push((digest_of(&value), aw_bytes(&value)));
            }
            files.sort();
            write_container(&root.join("many"), &files, None, "2026-11-24T13:00:00.000Z");
            zip_of(&root.join("many"), &root.join("many.zip"));

            let take = || (fsio::OPENED.take(), derive::RECHECKED.take());
            take();
            let outcome = import_at(&device, &root.join("many.zip"));
            assert_eq!(outcome.decision, "accepted", "{}", outcome.message);
            let import = take();
            let views = grants::list(&device, NOW).unwrap();
            assert!(views.iter().any(|view| view.derivable));
            let view = take();
            let out = root.join("kw001.json");
            derive::derive(&mut device, GRANT2, &issuer, &out, NOW, support::accepted()).unwrap();
            (import, view, take())
        });
        assert!(counts[0].0.0 > 0 && counts[0].1.1 > 0, "{counts:?}");
        assert_eq!(counts[0], counts[1]);
    }

    /// The two revs are the ones Cargo actually resolved.
    #[test]
    fn hyphaweave_rev_matches_manifest_and_lockfile() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let lock = std::fs::read_to_string(root.join("../../Cargo.lock")).unwrap();
        let mut wanted = [HYPHAWEAVE_REV, HYPHAWEAVE_2_REV].map(|rev| {
            format!("source = \"git+https://github.com/haeliotang/hyphaweave?rev={rev}#{rev}\"")
        });
        wanted.sort();
        let mut sources: Vec<&str> = lock
            .lines()
            .filter(|line| line.contains("github.com/haeliotang/hyphaweave"))
            .collect();
        sources.sort_unstable();
        assert_eq!(sources, wanted, "Cargo.lock hyphaweave sources");
        let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
        for rev in [HYPHAWEAVE_REV, HYPHAWEAVE_2_REV] {
            assert!(manifest.contains(&format!("rev = \"{rev}\"")));
            assert_eq!(rev.len(), 40);
        }
    }

    #[test]
    fn digest_hex_accepts_only_sha256_lowercase() {
        let hex = "a".repeat(64);
        assert_eq!(digest_hex(&format!("sha256:{hex}")), Some(hex.as_str()));
        assert_eq!(digest_hex(&format!("sha256:{}", "A".repeat(64))), None);
        assert_eq!(digest_hex(&format!("sha512:{hex}")), None);
        assert_eq!(digest_hex("sha256:../x"), None);
    }
}
