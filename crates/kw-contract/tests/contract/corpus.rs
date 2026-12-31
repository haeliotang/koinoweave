// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Agreement with the independent Python validator on committed fixtures, and the corpus that
//! this crate writes for it.

#[path = "../support/corpus.rs"]
mod runner;
#[path = "../support/samples.rs"]
mod samples;

use crate::support;
use kw_contract::{canonicalize, sha256_prefixed};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// KW-CJ did not change, so the vectors of 0.1 still apply.
#[test]
fn canonicalization_vectors_match_independent_implementation() {
    let bytes = std::fs::read(fixtures().join("contract/canonicalization.json")).unwrap();
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(file["format"], "kw-canonical-vectors/1");
    let vectors = file["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 20);
    for vector in vectors {
        let canonical = canonicalize(&vector["value"]).unwrap();
        assert_eq!(vector["canonical"], canonical, "{}", vector["id"]);
        let digest = sha256_prefixed(canonical.as_bytes());
        assert_eq!(vector["canonical_sha256"], digest, "{}", vector["id"]);
    }
}

#[test]
fn fixtures_contract_0_2() {
    let corpus = fixtures().join("contract-0.2");
    for name in [
        "manifest.json",
        "key-states.json",
        "recovery-cases.json",
        "sidecar-cases.json",
        "vectors.json",
    ] {
        assert!(corpus.join(name).is_file(), "{name} is missing");
    }
    let result = runner::run(&corpus);
    println!("{} checks, {} skipped", result.checks, result.skipped);
    assert!(result.failures.is_empty(), "{}", result.failures.join("\n"));
    // A regenerated corpus may grow; it must not lose cases, and what this crate cannot judge
    // (33 receipt bundles, 16 prepared composite messages, 4 ledger events) is counted exactly.
    assert!(result.checks >= 1134, "{} checks", result.checks);
    assert_eq!(result.skipped, 33 + 16 + 4);
}

/// The samples of `examples/write_interop_samples.rs` agree with their own manifest here. The
/// Python validator reads the same directory.
#[test]
fn own_samples() {
    let directory = tempfile::tempdir().unwrap();
    samples::write(support::world(), directory.path()).unwrap();
    let result = runner::run(directory.path());
    assert!(result.failures.is_empty(), "{}", result.failures.join("\n"));
    assert!(result.checks >= 20 && result.skipped == 0);
}
