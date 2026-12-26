// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! RFC 10073 composite signatures, generic over the component backend.

use crate::backend::{Backend, EC384_HEAD, EC384_TAIL, PqAlg, TradAlg};
use crate::encoding::{ecdsa_p384_der_ok, ed25519_point_ok, ed25519_signature_ok};
use crate::error::{CryptoError, Result};
use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Length of an ML-DSA seed, the first part of every composite secret key.
pub(crate) const SEED: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Composite {
    MlDsa87EcdsaP384,
    MlDsa65Ed25519,
}

impl Composite {
    pub(crate) const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa87EcdsaP384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa65Ed25519 => b"COMPSIG-MLDSA65-Ed25519-SHA512",
        }
    }

    pub(crate) const fn pq(self) -> PqAlg {
        match self {
            Self::MlDsa87EcdsaP384 => PqAlg::MlDsa87,
            Self::MlDsa65Ed25519 => PqAlg::MlDsa65,
        }
    }

    pub(crate) const fn trad(self) -> TradAlg {
        match self {
            Self::MlDsa87EcdsaP384 => TradAlg::EcdsaP384,
            Self::MlDsa65Ed25519 => TradAlg::Ed25519,
        }
    }

    /// Length of the ML-DSA half of the public key.
    pub(crate) const fn pq_public_len(self) -> usize {
        match self {
            Self::MlDsa87EcdsaP384 => 2592,
            Self::MlDsa65Ed25519 => 1952,
        }
    }

    /// Length of the ML-DSA half of the signature.
    pub(crate) const fn pq_signature_len(self) -> usize {
        match self {
            Self::MlDsa87EcdsaP384 => 4627,
            Self::MlDsa65Ed25519 => 3309,
        }
    }
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`. None if ctx exceeds 255 bytes.
pub(crate) fn message_representative(
    suite: Composite,
    message: &[u8],
    context: &[u8],
) -> Option<Vec<u8>> {
    let length = u8::try_from(context.len()).ok()?;
    Some(
        [
            PREFIX,
            suite.label(),
            &[length],
            context,
            &Sha512::digest(message),
        ]
        .concat(),
    )
}

/// Split a secret key into the ML-DSA seed and the traditional secret, checking every fixed byte.
fn split_secret(suite: Composite, secret: &[u8]) -> Result<(&[u8], &[u8])> {
    let (seed, trad) = secret
        .split_at_checked(SEED)
        .ok_or(CryptoError::SecretKeyMalformed("length"))?;
    let trad = match suite.trad() {
        TradAlg::Ed25519 if trad.len() == 32 => trad,
        TradAlg::Ed25519 => return Err(CryptoError::SecretKeyMalformed("length")),
        TradAlg::EcdsaP384 => trad
            .strip_prefix(&EC384_HEAD)
            .and_then(|rest| rest.strip_suffix(&EC384_TAIL))
            .filter(|scalar| scalar.len() == 48)
            .ok_or(CryptoError::SecretKeyMalformed("ECPrivateKey encoding"))?,
    };
    Ok((seed, trad))
}

/// Encode a secret key from its parts.
pub(crate) fn encode_secret(
    suite: Composite,
    seed: &[u8; SEED],
    trad: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut secret = Zeroizing::new(Vec::with_capacity(SEED + 64));
    secret.extend_from_slice(seed);
    match suite.trad() {
        TradAlg::Ed25519 => secret.extend_from_slice(trad),
        TradAlg::EcdsaP384 => {
            secret.extend_from_slice(&EC384_HEAD);
            secret.extend_from_slice(trad);
            secret.extend_from_slice(&EC384_TAIL);
        }
    }
    secret
}

/// Recompute the public key from the secret parts.
pub(crate) fn derive_public<B: Backend>(suite: Composite, secret: &[u8]) -> Result<Vec<u8>> {
    let (seed, trad) = split_secret(suite, secret)?;
    let mut public = B::pq_public(suite.pq(), seed)
        .map_err(|_| CryptoError::SecretKeyMalformed("ML-DSA seed"))?;
    public.extend(
        B::trad_public(suite.trad(), trad)
            .map_err(|_| CryptoError::SecretKeyMalformed("traditional scalar"))?,
    );
    Ok(public)
}

/// The strict public-key rules. The backend parsers alone are too permissive.
pub(crate) fn check_public<B: Backend>(suite: Composite, public: &[u8]) -> Result<()> {
    let (pq, trad) = public
        .split_at_checked(suite.pq_public_len())
        .ok_or(CryptoError::PublicKeyMalformed("length"))?;
    match suite.trad() {
        TradAlg::Ed25519 if trad.len() != 32 => {
            return Err(CryptoError::PublicKeyMalformed("length"));
        }
        TradAlg::Ed25519 if !ed25519_point_ok(trad) => {
            return Err(CryptoError::PublicKeyMalformed("Ed25519 encoding"));
        }
        TradAlg::EcdsaP384 if trad.len() != 97 => {
            return Err(CryptoError::PublicKeyMalformed("length"));
        }
        TradAlg::EcdsaP384 if trad[0] != 0x04 => {
            return Err(CryptoError::PublicKeyMalformed(
                "P-384 point is not uncompressed",
            ));
        }
        _ => {}
    }
    B::pq_check_public(suite.pq(), pq)
        .map_err(|_| CryptoError::PublicKeyMalformed("ML-DSA encoding"))?;
    B::trad_check_public(suite.trad(), trad)
        .map_err(|_| CryptoError::PublicKeyMalformed("traditional point"))
}

pub(crate) fn sign<B: Backend>(
    suite: Composite,
    secret: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    let (seed, trad) = split_secret(suite, secret)?;
    let representative =
        message_representative(suite, message, context).ok_or(CryptoError::SignatureInvalid)?;
    // The keys were validated at import, so what remains is an entropy or memory failure.
    let mut signature = B::pq_sign(suite.pq(), seed, &representative, suite.label())
        .map_err(|_| CryptoError::RandomFailure)?;
    signature.extend(
        B::trad_sign(suite.trad(), trad, &representative)
            .map_err(|_| CryptoError::RandomFailure)?,
    );
    Ok(signature)
}

/// Both halves must verify. Every failure is `KW-1005`.
pub(crate) fn verify<B: Backend>(
    suite: Composite,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    verify_inner::<B>(suite, public, message, context, signature)
        .ok_or(CryptoError::SignatureInvalid)
}

fn verify_inner<B: Backend>(
    suite: Composite,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Option<()> {
    let representative = message_representative(suite, message, context)?;
    let (pq_public, trad_public) = public.split_at_checked(suite.pq_public_len())?;
    let (pq_signature, trad_signature) = signature.split_at_checked(suite.pq_signature_len())?;
    let well_formed = match suite.trad() {
        TradAlg::Ed25519 => ed25519_point_ok(trad_public) && ed25519_signature_ok(trad_signature),
        TradAlg::EcdsaP384 => {
            trad_public.len() == 97 && trad_public[0] == 0x04 && ecdsa_p384_der_ok(trad_signature)
        }
    };
    if !well_formed {
        return None;
    }
    B::pq_verify(
        suite.pq(),
        pq_public,
        &representative,
        suite.label(),
        pq_signature,
    )
    .ok()?;
    B::trad_verify(suite.trad(), trad_public, &representative, trad_signature).ok()
}
