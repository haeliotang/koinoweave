// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Public-key encodings, judged by the public constructors.

use super::rustcrypto::RustCrypto;
use super::{COMPOSITES, Prng};
use crate::backend::{AwsLc, Backend, TradAlg};
use crate::composite::{self, Composite};
use crate::encoding::ed25519_point_ok;
use crate::error::CryptoError;
use crate::weave::WrPublicKey;
use crate::{PublicKey, Suite};
use curve25519_dalek::constants::EIGHT_TORSION;

fn refused(suite: Suite, bytes: &[u8]) -> bool {
    match PublicKey::new(suite, bytes) {
        Ok(_) => false,
        Err(error) => {
            assert_eq!(error.code(), "KW-8003");
            true
        }
    }
}

fn composite_public(suite: Composite, label: &'static str) -> Vec<u8> {
    let secret = Prng::new(label).composite_secret(suite);
    composite::derive_public::<AwsLc>(suite, &secret).unwrap()
}

/// Every encoding the rule names: small order (with both sign bits) and y >= p.
fn rejected_ed25519() -> Vec<[u8; 32]> {
    let mut list: Vec<[u8; 32]> = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ]
    .map(|text| hex::decode(text).unwrap().try_into().unwrap())
    .to_vec();
    for low in 0xed..=0xff {
        let mut y = [0xff; 32];
        y[0] = low;
        y[31] = 0x7f;
        list.push(y);
    }
    let negative = list.iter().map(|y| {
        let mut y = *y;
        y[31] |= 0x80;
        y
    });
    let negative: Vec<_> = negative.collect();
    list.extend(negative);
    list
}

#[test]
fn every_rejected_ed25519_encoding_is_refused() {
    let suite = Composite::MlDsa65Ed25519;
    let mut public = composite_public(suite, "ed25519 forms");
    let split = suite.pq_public_len();
    assert!(!refused(Suite::MlDsa65Ed25519, &public));
    let rejected = rejected_ed25519();
    assert_eq!(rejected.len(), 48);
    for bad in &rejected {
        assert!(!ed25519_point_ok(bad));
        public[split..].copy_from_slice(bad);
        assert!(
            refused(Suite::MlDsa65Ed25519, &public),
            "{}",
            hex::encode(bad)
        );
        assert_eq!(WrPublicKey::from_bytes(bad).unwrap_err().code(), "KW-8003");
    }
    for point in EIGHT_TORSION {
        assert!(
            rejected.contains(&point.compress().to_bytes()),
            "a torsion point is missing"
        );
    }
}

/// For everything that decodes to a point, the byte rule equals "canonical and not small order".
#[test]
fn ed25519_rule_matches_the_curve_library() {
    let mut random = Prng::new("ed25519 rule");
    let mut points = 0;
    for round in 0..4000_u32 {
        let mut bytes: [u8; 32] = random.array();
        if round % 2 == 0 {
            bytes[1..31].fill(0xff);
            bytes[31] |= 0x7f;
        }
        if let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes) {
            let canonical = key.to_edwards().compress().to_bytes() == bytes;
            assert_eq!(ed25519_point_ok(&bytes), canonical && !key.is_weak());
            points += 1;
        }
    }
    assert!(points > 500);
}

#[test]
fn only_uncompressed_p384_points_are_accepted() {
    let suite = Composite::MlDsa87EcdsaP384;
    let public = composite_public(suite, "p384 forms");
    let (pq, point) = public.split_at(suite.pq_public_len());
    assert!(!refused(Suite::MlDsa87EcdsaP384, &public));
    let parity = point[96] & 1;
    let compressed = [&[2 + parity], &point[1..49]].concat();
    let mut hybrid = point.to_vec();
    hybrid[0] = 6 + parity;
    for lax in [&compressed, &hybrid] {
        AwsLc::trad_check_public(TradAlg::EcdsaP384, lax)
            .expect("the raw backend accepts it, which is why the rule exists");
    }
    let mut hybrid_wrong_parity = hybrid.clone();
    hybrid_wrong_parity[0] ^= 1;
    let mut off_curve = point.to_vec();
    off_curve[96] ^= 1;
    let mut too_large = vec![0xff; 97];
    too_large[0] = 4;
    let mut zero = vec![0; 97];
    zero[0] = 4;
    let spki_head = hex::decode("3076301006072a8648ce3d020106052b81040022036200").unwrap();
    for (name, bad) in [
        ("compressed", compressed.clone()),
        ("compressed, padded to length", {
            let mut padded = compressed;
            padded.resize(97, 0);
            padded
        }),
        ("hybrid", hybrid),
        ("hybrid, wrong parity", hybrid_wrong_parity),
        ("off the curve", off_curve),
        ("coordinates >= p", too_large),
        ("zero coordinates", zero),
        ("point at infinity", vec![0]),
        ("SPKI", [&spki_head, point].concat()),
        ("trailing byte", [point, &[0]].concat()),
        ("truncated", point[..96].to_vec()),
        ("missing", vec![]),
    ] {
        assert!(
            refused(Suite::MlDsa87EcdsaP384, &[pq, &bad].concat()),
            "{name}"
        );
        // The composite verifier applies the same rule on its own.
        let bytes = [pq, &bad].concat();
        assert!(
            composite::check_public::<AwsLc>(suite, &bytes).is_err(),
            "{name}"
        );
        assert!(
            composite::check_public::<RustCrypto>(suite, &bytes).is_err(),
            "{name}"
        );
    }
}

#[test]
fn public_key_lengths_are_exact() {
    for suite in Suite::ALL {
        for length in [
            0,
            1,
            32,
            suite.public_key_len() - 1,
            suite.public_key_len() + 1,
        ] {
            assert!(refused(suite, &vec![4; length]));
        }
    }
    // A key of one suite is not a key of another.
    for suite in COMPOSITES {
        let public = composite_public(suite, "cross suite");
        let accepted: Vec<_> = Suite::ALL
            .into_iter()
            .filter(|suite| PublicKey::new(*suite, &public).is_ok())
            .collect();
        assert_eq!(accepted.len(), 1);
    }
}

#[test]
fn json_form_is_strict() {
    let public = composite_public(Composite::MlDsa65Ed25519, "json");
    let key = PublicKey::new(Suite::MlDsa65Ed25519, &public).unwrap();
    let json = serde_json::to_value(&key).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"suite": "id-MLDSA65-Ed25519-SHA512", "public_key": key.to_base64()})
    );
    assert_eq!(
        serde_json::from_value::<PublicKey>(json.clone()).unwrap(),
        key
    );
    let mut extra = json.clone();
    extra["epoch"] = 0.into();
    assert!(serde_json::from_value::<PublicKey>(extra).is_err());

    let id = Suite::MlDsa65Ed25519.id();
    let text = key.to_base64();
    assert_eq!(PublicKey::from_parts(id, &text).unwrap(), key);
    assert_eq!(
        PublicKey::from_parts("ed25519", &text),
        Err(CryptoError::SuiteUnknown)
    );
    // 1984 bytes leave one byte in the last group: two characters, then "==".
    assert!(text.ends_with("=="));
    let stem = &text[..text.len() - 3];
    let last = text.as_bytes()[text.len() - 3];
    let nonzero_trailing_bits = format!("{stem}{}==", char::from(last + 1));
    for bad in [
        text.trim_end_matches('=').to_owned(),
        format!("{text}\n"),
        format!(" {text}"),
        nonzero_trailing_bits,
        format!("{}-{}", &text[..8], &text[9..]),
    ] {
        assert_eq!(
            PublicKey::from_parts(id, &bad).unwrap_err().code(),
            "KW-8003"
        );
    }
}

#[test]
fn no_panic_on_random_public_keys() {
    let mut random = Prng::new("fuzz public keys");
    for suite in Suite::ALL {
        for round in 0..300 {
            let length = if round % 2 == 0 {
                suite.public_key_len()
            } else {
                round
            };
            let _ = PublicKey::new(suite, &random.bytes(length));
        }
        for _ in 0..100 {
            let text = String::from_utf8_lossy(&random.bytes(80)).into_owned();
            let _ = PublicKey::from_parts(suite.id(), &text);
            assert!(PublicKey::from_parts(&text, &text).is_err());
        }
    }
}
