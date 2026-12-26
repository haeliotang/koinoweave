// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Official vectors. Sources, commits and licences are in each file's `_source` member.

use super::COMPOSITES;
use super::rustcrypto::RustCrypto;
use crate::backend::{AwsLc, Backend, PqAlg, TradAlg};
use crate::composite::{self, Composite};
use crate::encoding::{ecdsa_p384_der_ok, ed25519_point_ok, ed25519_signature_ok};
use crate::{PublicKey, SecretKey, Suite};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

pub(super) fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub(super) fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn unhex_or_empty(value: &Value) -> Vec<u8> {
    value
        .as_str()
        .map(|text| hex::decode(text).unwrap())
        .unwrap_or_default()
}

fn unbase64(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

pub(super) fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

fn suite_of(composite: Composite) -> Suite {
    Suite::ALL
        .into_iter()
        .find(|suite| suite.composite() == Some(composite))
        .unwrap()
}

fn rfc10073<B: Backend>() {
    let file = load("rfc10073-composite.json");
    let (message, context) = (unbase64(&file["m"]), unbase64(&file["ctx"]));
    let case = |id: &str| {
        list(&file["tests"])
            .iter()
            .find(|case| case["tcId"] == id)
            .unwrap()
    };
    for composite in COMPOSITES {
        let suite = suite_of(composite);
        let case = case(suite.id());
        let (public, secret) = (unbase64(&case["pk"]), unbase64(&case["sk"]));
        let (plain, with_context) = (unbase64(&case["s"]), unbase64(&case["sWithContext"]));
        assert_eq!(public.len(), suite.public_key_len());
        assert_eq!(secret.len(), suite.secret_key_len());
        assert!(suite.signature_len().contains(&plain.len()));

        assert_eq!(
            composite::derive_public::<B>(composite, &secret).unwrap(),
            public
        );
        composite::check_public::<B>(composite, &public).unwrap();
        let key = SecretKey::from_secret_bytes(suite, &secret).unwrap();
        assert_eq!(key.public_key(), &PublicKey::new(suite, &public).unwrap());
        assert_eq!(*key.to_secret_bytes(), secret);

        let verify = |message: &[u8], context: &[u8], signature: &[u8]| {
            composite::verify::<B>(composite, &public, message, context, signature).is_ok()
        };
        assert!(verify(&message, b"", &plain));
        assert!(verify(&message, &context, &with_context));
        assert!(!verify(&message, &context, &plain));
        assert!(!verify(&message, b"", &with_context));
        assert!(!verify(b"other", b"", &plain));
    }
    for (id, alg) in [
        ("id-ML-DSA-65", PqAlg::MlDsa65),
        ("id-ML-DSA-87", PqAlg::MlDsa87),
    ] {
        let case = case(id);
        let public = unbase64(&case["pk"]);
        assert_eq!(B::pq_public(alg, &unbase64(&case["sk"])).unwrap(), public);
        B::pq_verify(alg, &public, &message, b"", &unbase64(&case["s"])).unwrap();
        let signature = unbase64(&case["sWithContext"]);
        B::pq_verify(alg, &public, &message, &context, &signature).unwrap();
    }
}

#[test]
fn rfc10073_aws_lc() {
    rfc10073::<AwsLc>();
}

#[test]
fn rfc10073_rustcrypto() {
    rfc10073::<RustCrypto>();
}

/// Runs both code bases on one ML-DSA case and returns their common verdict.
fn ml_dsa(alg: PqAlg, public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let aws = AwsLc::pq_verify(alg, public, message, context, signature).is_ok();
    let rust = RustCrypto::pq_verify(alg, public, message, context, signature).is_ok();
    assert_eq!(aws, rust, "the two code bases disagree");
    aws
}

#[test]
fn acvp_ml_dsa_sigver() {
    let (mut accepted, mut refused) = (0, 0);
    for group in list(&load("acvp-mldsa-sigver.json")["testGroups"]) {
        let alg = match group["parameterSet"].as_str().unwrap() {
            "ML-DSA-65" => PqAlg::MlDsa65,
            "ML-DSA-87" => PqAlg::MlDsa87,
            other => panic!("unexpected parameter set {other}"),
        };
        for case in list(&group["tests"]) {
            let [public, message, context, signature] =
                ["pk", "message", "context", "signature"].map(|name| unhex(&case[name]));
            let valid = ml_dsa(alg, &public, &message, &context, &signature);
            assert_eq!(valid, case["testPassed"], "case {}", case["tcId"]);
            if valid { accepted += 1 } else { refused += 1 }
        }
    }
    assert_eq!((accepted, refused), (6, 24));
}

#[test]
fn wycheproof_ml_dsa() {
    for (name, alg, expected) in [
        ("wycheproof-mldsa65-verify.json", PqAlg::MlDsa65, (10, 17)),
        ("wycheproof-mldsa87-verify.json", PqAlg::MlDsa87, (11, 18)),
    ] {
        let (mut accepted, mut refused) = (0, 0);
        for group in list(&load(name)["testGroups"]) {
            let public = unhex(&group["publicKey"]);
            for case in list(&group["tests"]) {
                let context = unhex_or_empty(&case["ctx"]);
                let valid = ml_dsa(
                    alg,
                    &public,
                    &unhex(&case["msg"]),
                    &context,
                    &unhex(&case["sig"]),
                );
                assert_eq!(
                    valid,
                    case["result"] == "valid",
                    "{name} case {}",
                    case["tcId"]
                );
                if valid { accepted += 1 } else { refused += 1 }
            }
        }
        assert_eq!((accepted, refused), expected, "{name}");
    }
}

#[test]
fn wycheproof_ecdsa_p384() {
    let (mut accepted, mut refused) = (0, 0);
    for group in list(&load("wycheproof-ecdsa-p384-sha384.json")["testGroups"]) {
        let public = unhex(&group["publicKey"]["uncompressed"]);
        for case in list(&group["tests"]) {
            let (message, signature) = (unhex(&case["msg"]), unhex(&case["sig"]));
            let alg = TradAlg::EcdsaP384;
            let valid = case["result"] == "valid";
            let aws = AwsLc::trad_verify(alg, &public, &message, &signature).is_ok();
            let rust = RustCrypto::trad_verify(alg, &public, &message, &signature).is_ok();
            assert_eq!((aws, rust), (valid, valid), "case {}", case["tcId"]);
            if valid {
                assert!(ecdsa_p384_der_ok(&signature), "case {}", case["tcId"]);
                accepted += 1;
            } else {
                refused += 1;
            }
        }
    }
    assert_eq!((accepted, refused), (44, 69));
}

#[test]
fn wycheproof_ed25519() {
    let (mut accepted, mut refused, mut acceptable) = (0, 0, 0);
    for group in list(&load("wycheproof-ed25519.json")["testGroups"]) {
        let public = unhex(&group["publicKey"]["pk"]);
        for case in list(&group["tests"]) {
            let (message, signature) = (unhex(&case["msg"]), unhex(&case["sig"]));
            let guarded = ed25519_point_ok(&public) && ed25519_signature_ok(&signature);
            let alg = TradAlg::Ed25519;
            let aws = guarded && AwsLc::trad_verify(alg, &public, &message, &signature).is_ok();
            let rust =
                guarded && RustCrypto::trad_verify(alg, &public, &message, &signature).is_ok();
            assert_eq!(aws, rust, "case {}", case["tcId"]);
            // Our rule is stricter than the vectors only for small-order points ("acceptable").
            match case["result"].as_str().unwrap() {
                "valid" => assert!(aws, "case {}", case["tcId"]),
                "invalid" => assert!(!aws, "case {}", case["tcId"]),
                "acceptable" => acceptable += usize::from(aws),
                other => panic!("unexpected result {other}"),
            }
            if aws { accepted += 1 } else { refused += 1 }
        }
    }
    assert_eq!((accepted, refused), (20, 34));
    // Of the ten `acceptable` cases these have a public key or R of mixed order, which section 5
    // of signatures-0.2.md does not refuse; the other five are of small order.
    assert_eq!(acceptable, 5);
}
