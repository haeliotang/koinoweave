// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Secret-key encoding, generation and randomness failures.

use super::Prng;
use crate::backend::{EC384_HEAD, EC384_TAIL};
use crate::error::{CryptoError, Result};
use crate::sign::sign_with;
use crate::{Policy, Purpose, SecretKey, Suite, Usage, sign, verify};

fn purpose_for(suite: Suite) -> Purpose {
    match suite {
        Suite::SlhDsaSha2_192s => Purpose::IdentityRecovery,
        _ => Purpose::CapabilityIssue,
    }
}

fn refused(suite: Suite, secret: &[u8]) -> bool {
    match SecretKey::from_secret_bytes(suite, secret) {
        Ok(_) => false,
        Err(error) => {
            assert_eq!(error.code(), "KW-8006");
            true
        }
    }
}

#[test]
fn generated_keys_round_trip() {
    let policy = Policy::builtin();
    for suite in Suite::ALL {
        let key = SecretKey::generate(suite).unwrap();
        let bytes = key.to_secret_bytes();
        assert_eq!(bytes.len(), suite.secret_key_len());
        if suite == Suite::MlDsa87EcdsaP384 {
            assert_eq!(bytes[32..39], EC384_HEAD);
            assert_eq!(bytes[87..], EC384_TAIL);
        }
        let again = SecretKey::from_secret_bytes(suite, &bytes).unwrap();
        assert_eq!(*again.to_secret_bytes(), *bytes);
        assert_eq!(again.public_key(), key.public_key());
        let purpose = purpose_for(suite);
        let signature = sign(&again, purpose, b"m", &policy).unwrap();
        assert!(suite.signature_len().contains(&signature.len()));
        verify(
            key.public_key(),
            purpose,
            b"m",
            &signature,
            &policy,
            Usage::New,
        )
        .unwrap();

        let other = SecretKey::generate(suite).unwrap();
        assert_ne!(other.public_key(), key.public_key());
        for (a, b) in other
            .public_key()
            .component_digests()
            .iter()
            .zip(key.public_key().component_digests())
        {
            assert_ne!(*a, b);
        }
    }
}

#[test]
fn wrong_lengths_are_refused() {
    for suite in Suite::ALL {
        for length in [
            0,
            1,
            32,
            suite.secret_key_len() - 1,
            suite.secret_key_len() + 1,
            167,
            199,
        ] {
            assert!(refused(suite, &vec![1; length]));
        }
    }
}

#[test]
fn p384_fixed_bytes_and_scalar_range_are_checked() {
    let suite = Suite::MlDsa87EcdsaP384;
    let good = SecretKey::generate(suite).unwrap().to_secret_bytes();
    assert!(!refused(suite, &good));
    for position in (32..39).chain(87..96) {
        let mut bad = good.to_vec();
        bad[position] ^= 1;
        assert!(refused(suite, &bad), "fixed byte {position}");
    }
    let order = hex::decode(concat!(
        "ffffffffffffffffffffffffffffffffffffffffffffffff",
        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973"
    ))
    .unwrap();
    let mut below = order.clone();
    below[47] -= 1;
    let mut one = vec![0; 48];
    one[47] = 1;
    for (name, scalar, valid) in [
        ("0", vec![0; 48], false),
        ("1", one, true),
        ("n - 1", below, true),
        ("n", order, false),
        ("2^384 - 1", vec![0xff; 48], false),
    ] {
        let mut secret = good.to_vec();
        secret[39..87].copy_from_slice(&scalar);
        assert_eq!(!refused(suite, &secret), valid, "scalar {name}");
    }
}

#[test]
fn slh_dsa_public_half_is_recomputed() {
    let suite = Suite::SlhDsaSha2_192s;
    let good = SecretKey::generate(suite).unwrap().to_secret_bytes();
    // SK.seed, PK.seed and both ends of PK.root. A changed SK.prf is a different, valid key.
    for position in [0, 48, 71, 72, 95] {
        let mut bad = good.to_vec();
        bad[position] ^= 1;
        assert!(refused(suite, &bad), "byte {position}");
    }
}

#[test]
fn debug_output_is_redacted() {
    for suite in Suite::ALL {
        let key = SecretKey::generate(suite).unwrap();
        let text = format!("{key:?} {key:#?}");
        assert!(text.contains("<redacted>"));
        let bytes = key.to_secret_bytes();
        assert!(!text.contains(&hex::encode(&bytes[..8])));
        let decimal = format!("{:?}", &bytes[..4]);
        assert!(!text.contains(decimal.trim_matches(['[', ']'])));
        // Nothing but the suite and the public key id.
        let id = key.public_key().key_id();
        assert_eq!(
            format!("{key:?}"),
            format!("SecretKey({suite}, {id}, <redacted>)")
        );
    }
}

/// A source that fails from the n-th call on.
fn failing_from(call: usize) -> impl FnMut(&mut [u8]) -> Result<()> {
    let mut random = Prng::new("failing");
    let mut calls = 0;
    move |buffer| {
        calls += 1;
        if calls >= call {
            return Err(CryptoError::RandomFailure);
        }
        buffer.copy_from_slice(&random.bytes(buffer.len()));
        Ok(())
    }
}

#[test]
fn random_failure_is_an_error() {
    let policy = Policy::builtin();
    for (suite, draws) in [
        (Suite::MlDsa87EcdsaP384, 2),
        (Suite::MlDsa65Ed25519, 2),
        (Suite::SlhDsaSha2_192s, 1),
    ] {
        for call in 1..=draws {
            let error = SecretKey::generate_with(suite, &mut failing_from(call)).unwrap_err();
            assert_eq!(error.code(), "KW-8005");
        }
        let key = SecretKey::generate_with(suite, &mut failing_from(draws + 1)).unwrap();
        let purpose = purpose_for(suite);
        let error = sign_with(&key, purpose, b"m", &policy, &mut failing_from(1)).unwrap_err();
        assert_eq!(error.code(), "KW-8005");
        if suite == Suite::SlhDsaSha2_192s {
            let error = sign_with(&key, purpose, b"m", &policy, &mut failing_from(2)).unwrap_err();
            assert_eq!(error.code(), "KW-8005");
        }
    }
}

#[test]
fn p384_scalar_is_redrawn_at_most_eight_times() {
    // The first draw is the ML-DSA seed; 0xff.. is above the group order.
    let source = |rejections: usize| {
        let mut calls = 0;
        move |buffer: &mut [u8]| {
            calls += 1;
            buffer.fill(if calls > 1 && calls <= 1 + rejections {
                0xff
            } else {
                7
            });
            Ok(())
        }
    };
    let suite = Suite::MlDsa87EcdsaP384;
    let key = SecretKey::generate_with(suite, &mut source(7)).unwrap();
    assert_eq!(key.to_secret_bytes()[39..87], [7; 48]);
    let error = SecretKey::generate_with(suite, &mut source(8)).unwrap_err();
    assert_eq!(error, CryptoError::RandomFailure);
}

#[test]
fn no_panic_on_random_secret_keys() {
    let mut random = Prng::new("fuzz secret keys");
    for suite in Suite::ALL {
        for round in 0..150 {
            let _ = SecretKey::from_secret_bytes(suite, &random.bytes(round));
        }
        for _ in 0..5 {
            let result = SecretKey::from_secret_bytes(suite, &random.bytes(suite.secret_key_len()));
            assert_eq!(result.is_ok(), suite == Suite::MlDsa65Ed25519);
        }
    }
}
