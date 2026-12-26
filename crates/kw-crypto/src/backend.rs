// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Component operations behind the composite code, and their production implementation.
//!
//! The trait exists so that the tests can run the same composite code over a second,
//! independent code base. It is not a plug-in point and is not public.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING, ParsedPublicKey,
    PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, PqdsaVerifier,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqAlg {
    MlDsa65,
    MlDsa87,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TradAlg {
    Ed25519,
    EcdsaP384,
}

/// The backend refused; callers know from the operation what that means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused;

pub(crate) type Outcome<T> = Result<T, Refused>;

/// ML-DSA secrets are 32-byte seeds, Ed25519 secrets 32-byte seeds, P-384 secrets 48-byte
/// big-endian scalars. P-384 public keys are uncompressed points, signatures DER.
///
/// Implementations may assume that the caller has applied the rules in `encoding`.
pub(crate) trait Backend {
    fn pq_public(alg: PqAlg, seed: &[u8]) -> Outcome<Vec<u8>>;
    fn pq_check_public(alg: PqAlg, public: &[u8]) -> Outcome<()>;
    fn pq_sign(alg: PqAlg, seed: &[u8], message: &[u8], context: &[u8]) -> Outcome<Vec<u8>>;
    fn pq_verify(
        alg: PqAlg,
        public: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Outcome<()>;
    fn trad_public(alg: TradAlg, secret: &[u8]) -> Outcome<Vec<u8>>;
    fn trad_check_public(alg: TradAlg, public: &[u8]) -> Outcome<()>;
    fn trad_sign(alg: TradAlg, secret: &[u8], message: &[u8]) -> Outcome<Vec<u8>>;
    fn trad_verify(alg: TradAlg, public: &[u8], message: &[u8], signature: &[u8]) -> Outcome<()>;
}

/// RFC 5915 ECPrivateKey with namedCurve secp384r1 and without publicKey: head, scalar, tail.
pub(crate) const EC384_HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
pub(crate) const EC384_TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// AWS-LC through aws-lc-rs.
pub(crate) struct AwsLc;

fn signing(alg: PqAlg) -> &'static PqdsaSigningAlgorithm {
    match alg {
        PqAlg::MlDsa65 => &ML_DSA_65_SIGNING,
        PqAlg::MlDsa87 => &ML_DSA_87_SIGNING,
    }
}

fn parse_pq(alg: PqAlg, public: &[u8]) -> Outcome<ParsedPublicKey> {
    let verification: &'static PqdsaVerificationAlgorithm = match alg {
        PqAlg::MlDsa65 => &ML_DSA_65,
        PqAlg::MlDsa87 => &ML_DSA_87,
    };
    ParsedPublicKey::new(verification, public).map_err(|_| Refused)
}

fn parse_trad(alg: TradAlg, public: &[u8]) -> Outcome<ParsedPublicKey> {
    match alg {
        TradAlg::Ed25519 => ParsedPublicKey::new(&ED25519, public),
        TradAlg::EcdsaP384 => ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, public),
    }
    .map_err(|_| Refused)
}

fn p384(scalar: &[u8]) -> Outcome<EcdsaKeyPair> {
    if scalar.len() != 48 {
        return Err(Refused);
    }
    let mut der = Zeroizing::new(Vec::with_capacity(64));
    der.extend_from_slice(&EC384_HEAD);
    der.extend_from_slice(scalar);
    der.extend_from_slice(&EC384_TAIL);
    // Refuses 0 and values >= n.
    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, &der).map_err(|_| Refused)
}

impl Backend for AwsLc {
    fn pq_public(alg: PqAlg, seed: &[u8]) -> Outcome<Vec<u8>> {
        let pair = PqdsaKeyPair::from_seed(signing(alg), seed).map_err(|_| Refused)?;
        Ok(pair.public_key().as_ref().to_vec())
    }

    fn pq_check_public(alg: PqAlg, public: &[u8]) -> Outcome<()> {
        parse_pq(alg, public).map(drop)
    }

    fn pq_sign(alg: PqAlg, seed: &[u8], message: &[u8], context: &[u8]) -> Outcome<Vec<u8>> {
        let pair = PqdsaKeyPair::from_seed(signing(alg), seed).map_err(|_| Refused)?;
        let mut signature = vec![0; pair.algorithm().signature_len()];
        let written = pair
            .sign_with_context(message, context, &mut signature)
            .map_err(|_| Refused)?;
        signature.truncate(written);
        Ok(signature)
    }

    fn pq_verify(
        alg: PqAlg,
        public: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Outcome<()> {
        let public = parse_pq(alg, public)?;
        PqdsaVerifier::new(&public)
            .map_err(|_| Refused)?
            .verify_with_context(message, context, signature)
            .map_err(|_| Refused)
    }

    fn trad_public(alg: TradAlg, secret: &[u8]) -> Outcome<Vec<u8>> {
        Ok(match alg {
            TradAlg::Ed25519 => Ed25519KeyPair::from_seed_unchecked(secret)
                .map_err(|_| Refused)?
                .public_key()
                .as_ref()
                .to_vec(),
            TradAlg::EcdsaP384 => p384(secret)?.public_key().as_ref().to_vec(),
        })
    }

    fn trad_check_public(alg: TradAlg, public: &[u8]) -> Outcome<()> {
        parse_trad(alg, public).map(drop)
    }

    fn trad_sign(alg: TradAlg, secret: &[u8], message: &[u8]) -> Outcome<Vec<u8>> {
        let signature = match alg {
            TradAlg::Ed25519 => Ed25519KeyPair::from_seed_unchecked(secret)
                .map_err(|_| Refused)?
                .try_sign(message),
            // The API demands a random source and ignores it: AWS-LC draws the nonce itself.
            TradAlg::EcdsaP384 => p384(secret)?.sign(&SystemRandom::new(), message),
        };
        Ok(signature.map_err(|_| Refused)?.as_ref().to_vec())
    }

    fn trad_verify(alg: TradAlg, public: &[u8], message: &[u8], signature: &[u8]) -> Outcome<()> {
        parse_trad(alg, public)?
            .verify_sig(message, signature)
            .map_err(|_| Refused)
    }
}
