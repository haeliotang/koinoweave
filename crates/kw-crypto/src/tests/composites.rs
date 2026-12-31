// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The composite construction over both code bases, and forged combinations of halves.

use super::rustcrypto::RustCrypto;
use super::{COMPOSITES, Prng};
use crate::backend::{AwsLc, Backend, TradAlg};
use crate::composite::{self, Composite, message_representative};
use crate::error::CryptoError;
use crate::purpose::Purpose;
use curve25519_dalek::Scalar;
use sha2::{Digest as _, Sha512};

const CONTEXT: &[u8] = b"koinoweave/2/receipt-execute";

/// The verdict of both code bases, which must agree; a refusal must be `KW-1005`.
fn verify(
    suite: Composite,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let aws = composite::verify::<AwsLc>(suite, public, message, context, signature);
    let rust = composite::verify::<RustCrypto>(suite, public, message, context, signature);
    assert_eq!(aws, rust, "the two code bases disagree");
    assert!(matches!(aws, Ok(()) | Err(CryptoError::SignatureInvalid)));
    aws.is_ok()
}

#[test]
fn both_code_bases_agree_on_random_keys() {
    let mut random = Prng::new("differential");
    for suite in COMPOSITES {
        for round in 0..25 {
            let secret = random.composite_secret(suite);
            let message = random.bytes(round * 37);
            let public = composite::derive_public::<AwsLc>(suite, &secret).unwrap();
            assert_eq!(
                composite::derive_public::<RustCrypto>(suite, &secret).unwrap(),
                public
            );
            composite::check_public::<AwsLc>(suite, &public).unwrap();
            let aws = composite::sign::<AwsLc>(suite, &secret, &message, CONTEXT).unwrap();
            let rust = composite::sign::<RustCrypto>(suite, &secret, &message, CONTEXT).unwrap();
            for signature in [&aws, &rust] {
                assert!(verify(suite, &public, &message, CONTEXT, signature));
                assert!(!verify(suite, &public, &message, b"other", signature));
                let mut other = message.clone();
                other.push(0);
                assert!(!verify(suite, &public, &other, CONTEXT, signature));
            }
            let again = composite::sign::<AwsLc>(suite, &secret, &message, CONTEXT).unwrap();
            let half = suite.pq_signature_len();
            assert_ne!(again[..half], aws[..half], "ML-DSA must be hedged");
        }
    }
}

struct Signed {
    public: Vec<u8>,
    signature: Vec<u8>,
}

fn signed(suite: Composite, secret: &[u8], message: &[u8], context: &[u8]) -> Signed {
    Signed {
        public: composite::derive_public::<AwsLc>(suite, secret).unwrap(),
        signature: composite::sign::<AwsLc>(suite, secret, message, context).unwrap(),
    }
}

#[test]
fn halves_cannot_be_stripped_or_changed() {
    let mut random = Prng::new("strip");
    for suite in COMPOSITES {
        let Signed { public, signature } =
            signed(suite, &random.composite_secret(suite), b"m", CONTEXT);
        let half = suite.pq_signature_len();
        let ok = |signature: &[u8]| verify(suite, &public, b"m", CONTEXT, signature);
        assert!(ok(&signature));
        assert!(!ok(&signature[..half]), "traditional half missing");
        assert!(!ok(&signature[half..]), "ML-DSA half missing");
        assert!(
            !ok(&[&vec![0; half][..], &signature[half..]].concat()),
            "ML-DSA half zeroed"
        );
        let zeroed = [&signature[..half], &vec![0; signature.len() - half]].concat();
        assert!(!ok(&zeroed), "traditional half zeroed");
        assert!(
            !ok(&[&signature[half..], &signature[..half]].concat()),
            "order reversed"
        );
        assert!(!ok(b""));
        assert!(!ok(&signature[..signature.len() - 1]), "truncated");
        assert!(!ok(&[&signature[..], &[0]].concat()), "extended");
        assert!(!ok(&[&[0], &signature[..]].concat()), "shifted");
        // One flipped bit in each region, always refused by exactly one half.
        for position in [0, 40, half - 1, half, half + 6, signature.len() - 1] {
            let mut changed = signature.clone();
            changed[position] ^= 1;
            assert!(!ok(&changed), "bit flip at {position}");
        }
    }
}

#[test]
fn halves_cannot_be_swapped() {
    let mut random = Prng::new("swap");
    for suite in COMPOSITES {
        let half = suite.pq_signature_len();
        let (one, two) = (
            random.composite_secret(suite),
            random.composite_secret(suite),
        );
        let base = signed(suite, &one, b"m", CONTEXT);
        for (what, other) in [
            ("key", signed(suite, &two, b"m", CONTEXT)),
            ("message", signed(suite, &one, b"n", CONTEXT)),
            (
                "context",
                signed(suite, &one, b"m", b"koinoweave/2/receipt-witness"),
            ),
        ] {
            let first = [&base.signature[..half], &other.signature[half..]].concat();
            let second = [&other.signature[..half], &base.signature[half..]].concat();
            for mixed in [first, second] {
                assert!(
                    !verify(suite, &base.public, b"m", CONTEXT, &mixed),
                    "{what}"
                );
            }
        }
        // A mixed public key accepts neither signature.
        let other = signed(suite, &two, b"m", CONTEXT);
        let split = suite.pq_public_len();
        let mixed = [&base.public[..split], &other.public[split..]].concat();
        assert!(!verify(suite, &mixed, b"m", CONTEXT, &base.signature));
        assert!(!verify(suite, &mixed, b"m", CONTEXT, &other.signature));
        // Two valid signatures over the same input recombine (RFC 10073 section 9.2.2). This is
        // why signature bytes are never an identifier.
        let again = signed(suite, &one, b"m", CONTEXT);
        let recombined = [&base.signature[..half], &again.signature[half..]].concat();
        assert!(verify(suite, &base.public, b"m", CONTEXT, &recombined));
    }
}

#[test]
fn component_signatures_are_not_standalone_signatures() {
    // A half made over the bare message, not over M', must not count.
    let mut random = Prng::new("standalone");
    for suite in COMPOSITES {
        let secret = random.composite_secret(suite);
        let Signed { public, signature } = signed(suite, &secret, b"m", CONTEXT);
        let half = suite.pq_signature_len();
        let bare = AwsLc::pq_sign(suite.pq(), &secret[..32], b"m", CONTEXT).unwrap();
        assert!(!verify(
            suite,
            &public,
            b"m",
            CONTEXT,
            &[&bare, &signature[half..]].concat()
        ));
        let scalar = match suite.trad() {
            TradAlg::Ed25519 => &secret[32..],
            TradAlg::EcdsaP384 => &secret[39..87],
        };
        let bare = AwsLc::trad_sign(suite.trad(), scalar, b"m").unwrap();
        assert!(!verify(
            suite,
            &public,
            b"m",
            CONTEXT,
            &[&signature[..half], &bare].concat()
        ));
    }
}

#[test]
fn small_order_r_is_refused_although_the_backend_accepts_it() {
    let suite = Composite::MlDsa65Ed25519;
    let secret = Prng::new("small order R").composite_secret(suite);
    let Signed { public, signature } = signed(suite, &secret, b"m", CONTEXT);
    let trad_public = &public[suite.pq_public_len()..];
    let representative = message_representative(suite, b"m", CONTEXT).unwrap();

    // R = identity, S = H(R, A, M') * a satisfies the verification equation.
    let a = ed25519_dalek::SigningKey::from_bytes(secret[32..].try_into().unwrap()).to_scalar();
    let mut r = [0; 32];
    r[0] = 1;
    let hash = Sha512::new()
        .chain_update(r)
        .chain_update(trad_public)
        .chain_update(&representative)
        .finalize();
    let s = Scalar::from_bytes_mod_order_wide(&hash.into()) * a;
    let crafted = [r, s.to_bytes()].concat();
    AwsLc::trad_verify(TradAlg::Ed25519, trad_public, &representative, &crafted)
        .expect("the raw backend accepts it, which is why the rule exists");

    let forged = [&signature[..suite.pq_signature_len()], &crafted].concat();
    assert!(!verify(suite, &public, b"m", CONTEXT, &forged));
}

#[test]
fn s_not_below_the_order_is_refused() {
    let suite = Composite::MlDsa65Ed25519;
    let secret = Prng::new("S + L").composite_secret(suite);
    let Signed {
        public,
        mut signature,
    } = signed(suite, &secret, b"m", CONTEXT);
    let start = signature.len() - 32;
    let order = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0;
    for (byte, add) in signature[start..].iter_mut().zip(order.unwrap()) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert!(!verify(suite, &public, b"m", CONTEXT, &signature));
}

#[test]
fn only_the_unique_der_form_is_accepted() {
    let suite = Composite::MlDsa87EcdsaP384;
    let half = suite.pq_signature_len();
    let secret = Prng::new("der").composite_secret(suite);
    // r without a leading zero, so that every variant below is what its name says.
    let (public, signature) = loop {
        let Signed { public, signature } = signed(suite, &secret, b"m", CONTEXT);
        if signature[half + 3] == 0x30 {
            break (public, signature);
        }
    };
    let (pq, der) = signature.split_at(half);
    let r = &der[4..52];
    let s = &der[54..];
    let body = &der[2..];
    let encode = |r: &[u8], s: &[u8]| {
        let body = [&[2, r.len() as u8], r, &[2, s.len() as u8], s].concat();
        [&[0x30, body.len() as u8], &body[..]].concat()
    };
    assert_eq!(encode(r, s), der);
    let length = body.len() as u8;
    let parsed = p384::ecdsa::Signature::from_der(der).unwrap();
    let (r_scalar, s_scalar) = parsed.split_scalars();
    let negated = p384::ecdsa::Signature::from_scalars(r_scalar, -s_scalar).unwrap();
    let order = hex::decode(concat!(
        "00ffffffffffffffffffffffffffffffffffffffffffffffff",
        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973"
    ))
    .unwrap();
    for (name, candidate, valid) in [
        ("genuine", der.to_vec(), true),
        (
            "s replaced by n - s",
            negated.to_der().as_bytes().to_vec(),
            true,
        ),
        ("trailing byte", [der, &[0]].concat(), false),
        (
            "extra element",
            [&[0x30, length + 2], body, &[5, 0]].concat(),
            false,
        ),
        (
            "long-form length",
            [&[0x30, 0x81, length], body].concat(),
            false,
        ),
        (
            "indefinite length",
            [&[0x30, 0x80], body, &[0, 0]].concat(),
            false,
        ),
        ("padded r", encode(&[&[0], r].concat(), s), false),
        ("padded s", encode(r, &[&[0], s].concat()), false),
        ("r = 0", encode(&[0], s), false),
        ("s = 0", encode(r, &[0]), false),
        ("r = n", encode(&order, s), false),
        ("s = n", encode(r, &order), false),
        ("empty r", encode(&[], s), false),
        ("raw r || s", [r, &s[s.len() - 48..]].concat(), false),
        ("smallest DER", vec![0x30, 6, 2, 1, 1, 2, 1, 1], false),
    ] {
        let forged = [pq, &candidate].concat();
        assert_eq!(
            verify(suite, &public, b"m", CONTEXT, &forged),
            valid,
            "{name}"
        );
    }
}

#[test]
fn message_representative_layout() {
    let hash = Sha512::digest(b"message");
    for suite in COMPOSITES {
        for purpose in Purpose::ALL {
            let context = purpose.context();
            let expected = [
                b"CompositeAlgorithmSignatures2025",
                suite.label(),
                &[context.len() as u8],
                context.as_bytes(),
                &hash,
            ]
            .concat();
            let actual = message_representative(suite, b"message", context.as_bytes());
            assert_eq!(actual.unwrap(), expected);
        }
        assert!(message_representative(suite, b"", &[0; 255]).is_some());
        assert!(message_representative(suite, b"", &[0; 256]).is_none());
    }
}

#[test]
fn no_panic_on_random_or_mutated_input() {
    let mut random = Prng::new("fuzz composites");
    for suite in COMPOSITES {
        let secret = random.composite_secret(suite);
        let Signed { public, signature } = signed(suite, &secret, b"m", CONTEXT);
        for round in 0..200 {
            let [a, b, c, d]: [u8; 4] = random.array();
            let mut mutated = signature.clone();
            let position = (usize::from(a) << 8 | usize::from(b)) % mutated.len();
            mutated[position] ^= c | 1;
            assert!(!verify(suite, &public, b"m", CONTEXT, &mutated));
            // Only the traditional half random, so that its parser is reached.
            let tail = random.bytes(d.into());
            let forged = [&signature[..suite.pq_signature_len()], &tail].concat();
            assert!(!verify(suite, &public, b"m", CONTEXT, &forged));
            let garbage = random.bytes(round * 31);
            assert!(!verify(suite, &garbage, b"m", CONTEXT, &garbage));
            assert!(!verify(
                suite,
                &random.bytes(public.len()),
                b"m",
                CONTEXT,
                &signature
            ));
        }
    }
}
