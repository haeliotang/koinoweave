// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! SLH-DSA-SHA2-192s: ACVP vectors, and RustCrypto `slh-dsa` against `fips205`.

use super::Prng;
use super::vectors::{list, load, unhex};
use crate::sign::sign_with;
use crate::{Policy, Purpose, SecretKey, Suite, slh};
use fips205::slh_dsa_sha2_192s as other;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};

const CONTEXT: &[u8] = b"koinoweave/2/identity-recovery";

/// Runs both code bases and returns their common verdict.
fn verify(public: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let first = slh::verify(public, message, context, signature).is_ok();
    let second = signature
        .try_into()
        .is_ok_and(|signature: &[u8; other::SIG_LEN]| {
            other::PublicKey::try_from_bytes(public.try_into().unwrap())
                .unwrap()
                .verify(message, signature, context)
        });
    assert_eq!(first, second, "the two code bases disagree");
    first
}

#[test]
fn acvp_keygen() {
    let mut count = 0;
    for case in list(&load("acvp-slhdsa-sha2-192s-keygen.json")["testGroups"][0]["tests"]) {
        let seeds = ["skSeed", "skPrf", "pkSeed"]
            .map(|name| <[u8; 24]>::try_from(unhex(&case[name])).unwrap());
        let (public, private) = other::KG::keygen_from_seed(&seeds[0], &seeds[1], &seeds[2]);
        assert_eq!(public.into_bytes()[..], unhex(&case["pk"]));
        assert_eq!(private.into_bytes()[..], unhex(&case["sk"]));
        let seeds = seeds.concat();
        let secret = slh::expand(&seeds.try_into().unwrap());
        assert_eq!(*secret, unhex(&case["sk"]));
        assert_eq!(slh::derive_public(&secret).unwrap(), unhex(&case["pk"]));
        count += 1;
    }
    assert_eq!(count, 10);
}

#[test]
fn acvp_sigver() {
    let (mut accepted, mut refused) = (0, 0);
    for group in list(&load("acvp-slhdsa-sha2-192s-sigver.json")["testGroups"]) {
        assert_eq!(group["parameterSet"], "SLH-DSA-SHA2-192s");
        for case in list(&group["tests"]) {
            let [public, message, context, signature] =
                ["pk", "message", "context", "signature"].map(|name| unhex(&case[name]));
            let valid = verify(&public, &message, &context, &signature);
            assert_eq!(valid, case["testPassed"], "case {}", case["tcId"]);
            if valid { accepted += 1 } else { refused += 1 }
        }
    }
    assert_eq!((accepted, refused), (1, 6));
}

/// `sign` uses its second draw (the first is the entropy probe) as the randomizer. Two sources give
/// two signatures, so a constant randomizer would be noticed.
#[test]
fn signing_is_hedged_with_the_drawn_randomizer() {
    let suite = Suite::SlhDsaSha2_192s;
    let secret = slh::expand(&Prng::new("hedged key").array());
    let key = SecretKey::from_secret_bytes(suite, &secret).unwrap();
    let [first, second] = [0x11, 0x22].map(|fill: u8| {
        let mut draw = 0;
        let mut random = |buffer: &mut [u8]| {
            draw += 1;
            buffer.fill(fill + draw);
            Ok(())
        };
        let policy = Policy::builtin();
        let purpose = Purpose::IdentityRecovery;
        let signature = sign_with(&key, purpose, b"m", &policy, &mut random).unwrap();
        assert_eq!(draw, 2);
        let expected = slh::sign(&secret, b"m", CONTEXT, &[fill + 2; slh::RANDOMIZER]);
        assert_eq!(signature, expected.unwrap());
        signature
    });
    assert_ne!(first, second);
    for signature in [first, second] {
        assert!(verify(
            key.public_key().as_bytes(),
            b"m",
            CONTEXT,
            &signature
        ));
    }
}

#[test]
fn both_code_bases_agree() {
    let mut random = Prng::new("slh differential");
    let secret = slh::expand(&random.array());
    let public = slh::derive_public(&secret).unwrap();
    let ours = slh::sign(&secret, b"m", CONTEXT, &random.array()).unwrap();
    assert!(verify(&public, b"m", CONTEXT, &ours));

    let key = other::PrivateKey::try_from_bytes(secret.as_slice().try_into().unwrap()).unwrap();
    let theirs = key.try_sign(b"m", CONTEXT, false).unwrap();
    assert!(verify(&public, b"m", CONTEXT, &theirs));
    // FIPS 205: the deterministic variant uses PK.seed as randomizer.
    let deterministic =
        slh::sign(&secret, b"m", CONTEXT, public[..24].try_into().unwrap()).unwrap();
    assert_eq!(deterministic, theirs);
    assert_ne!(deterministic, ours);

    assert!(!verify(&public, b"n", CONTEXT, &ours));
    assert!(!verify(
        &public,
        b"m",
        b"koinoweave/2/identity-control",
        &ours
    ));
    assert!(!verify(&public, b"m", b"", &ours));
    assert!(!verify(&public, b"m", CONTEXT, &ours[..ours.len() - 1]));
    assert!(!verify(&public, b"m", CONTEXT, &[&ours[..], &[0]].concat()));
    for round in 0..40 {
        let mut changed = ours.clone();
        changed[round * 400] ^= 1;
        assert!(!verify(&public, b"m", CONTEXT, &changed));
        assert!(!verify(&random.bytes(48), b"m", CONTEXT, &ours));
        assert!(!verify(&public, b"m", CONTEXT, &random.bytes(16224)));
        assert!(!verify(&public, b"m", CONTEXT, &random.bytes(round)));
    }
}
