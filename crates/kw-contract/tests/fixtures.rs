// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Gate G0 conformance test: the Rust validator MUST agree with the independent
//! Python validator on every fixture produced by `tools/pyvalidator/`.
//!
//! This test consumes the fixture corpus as immutable data. It does not use the
//! Python implementation at test time; agreement is established by both sides
//! independently evaluating the same committed fixtures.
//!
//! Evidence: `fixtures/contract/cases.json` (37 cases), `canonicalization.json`
//! (20 vectors), `keys.json` (test-only public vectors).

use kw_contract::{
    ContractError, KeyRing, canonicalize, parse_capability, parse_receipt, sha256_prefixed,
};
use serde::Deserialize;
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/contract")
}

#[derive(Debug, Deserialize)]
struct Manifest {
    format: String,
    fixtures: Vec<FixtureCase>,
}

#[derive(Debug, Deserialize)]
struct FixtureCase {
    id: String,
    kind: String,
    file: String,
    expected: String,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeysFile {
    format: String,
    keys: Vec<TestKey>,
}

#[derive(Debug, Deserialize)]
struct TestKey {
    key_id: String,
    seed_hex: String,
    public_key_hex: String,
}

#[derive(Debug, Deserialize)]
struct CanonicalVectors {
    format: String,
    vectors: Vec<CanonicalVector>,
}

#[derive(Debug, Deserialize)]
struct CanonicalVector {
    id: String,
    value: serde_json::Value,
    canonical: String,
    canonical_sha256: String,
}

fn load_keys() -> KeyRing {
    let path = fixtures_dir().join("keys.json");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let file: KeysFile = serde_json::from_slice(&bytes).expect("keys.json parses");
    assert_eq!(file.format, "kw-test-keys/1");
    assert!(!file.keys.is_empty());
    let mut ring = KeyRing::new();
    for key in &file.keys {
        let seed_bytes = hex::decode(&key.seed_hex).expect("seed hex");
        assert_eq!(seed_bytes.len(), 32, "seed length for {}", key.key_id);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_bytes);
        let signing = kw_contract::signing_key_from_seed(seed);
        let derived = hex::encode(signing.verifying_key().to_bytes());
        assert_eq!(
            derived, key.public_key_hex,
            "derived public key mismatch for {} (fixtures must be reproducible)",
            key.key_id
        );
        ring.insert_public_hex(&key.key_id, &key.public_key_hex)
            .expect("insert fixture key");
    }
    ring
}

#[test]
fn canonicalization_vectors_match_independent_implementation() {
    let path = fixtures_dir().join("canonicalization.json");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let file: CanonicalVectors = serde_json::from_slice(&bytes).expect("canonicalization.json");
    assert_eq!(file.format, "kw-canonical-vectors/1");
    assert!(file.vectors.len() >= 20, "expected at least 20 vectors");
    for vector in &file.vectors {
        let canonical = canonicalize(&vector.value)
            .unwrap_or_else(|e| panic!("vector {} canonicalization failed: {e}", vector.id));
        assert_eq!(
            canonical, vector.canonical,
            "canonical bytes differ for vector {}",
            vector.id
        );
        let digest = sha256_prefixed(canonical.as_bytes());
        assert_eq!(
            digest, vector.canonical_sha256,
            "canonical digest differs for vector {}",
            vector.id
        );
    }
}

/// Validate a receipt with the fixture-contract strict witness policy: the G0
/// pipeline treats an unverifiable witness signature as an invalid receipt
/// (KW-1005/KW-1006), even though the kernel may ingest it with a soft witness
/// record.
fn validate_receipt_strict(bytes: &[u8], ring: &KeyRing) -> Result<(), ContractError> {
    let verified = parse_receipt(bytes, ring)?;
    if let Some(error) = verified.first_witness_error() {
        return Err(error.clone());
    }
    Ok(())
}

fn validate_capability(bytes: &[u8], ring: &KeyRing) -> Result<(), ContractError> {
    parse_capability(bytes, ring).map(|_| ())
}

#[test]
fn fixture_corpus_outcomes_match_manifest() {
    let dir = fixtures_dir();
    let manifest_bytes =
        std::fs::read(dir.join("cases.json")).expect("fixtures/contract/cases.json must exist");
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes).expect("manifest parses");
    assert_eq!(manifest.format, "kw-fixture-manifest/1");
    assert!(
        manifest.fixtures.len() >= 30,
        "expected a substantial fixture corpus"
    );
    let ring = load_keys();

    let mut outcomes = std::collections::BTreeMap::new();
    for case in &manifest.fixtures {
        let path = dir.join(&case.file);
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: cannot read {}: {e}", case.id, path.display()));
        let result = match case.kind.as_str() {
            "capability" => validate_capability(&bytes, &ring),
            "receipt" => validate_receipt_strict(&bytes, &ring),
            other => panic!("{}: unknown fixture kind {other}", case.id),
        };
        match case.expected.as_str() {
            "VALID" => {
                if let Err(error) = &result {
                    panic!(
                        "{}: Rust validator rejected a fixture the independent validator accepts: {error}",
                        case.id
                    );
                }
            }
            "INVALID" => {
                let error = match result {
                    Err(error) => error,
                    Ok(()) => panic!(
                        "{}: Rust validator accepted a fixture the independent validator rejects",
                        case.id
                    ),
                };
                let expected = case
                    .error
                    .as_deref()
                    .unwrap_or_else(|| panic!("{}: INVALID fixture missing error code", case.id));
                assert_eq!(
                    error.code_str(),
                    expected,
                    "{}: disagreement on error code",
                    case.id
                );
            }
            other => panic!("{}: unknown expected value {other}", case.id),
        }
        outcomes.insert(
            case.kind.clone(),
            outcomes.get(&case.kind).cloned().unwrap_or(0) + 1,
        );
    }

    // Keep the counts visible as G0 evidence when the test runs with --nocapture.
    println!(
        "G0 fixture conformance: {} cases passed",
        manifest.fixtures.len()
    );
    for (kind, count) in outcomes {
        println!("  {kind}: {count}");
    }
    // The corpus is frozen by the Python generator; keep the count assertion
    // loose so adding fixtures does not require editing this test, while still
    // guarding against a truncated corpus.
    assert!(
        manifest.fixtures.len() >= 30,
        "fixture corpus unexpectedly small"
    );
}
