// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Pure SLH-DSA-SHA2-192s (FIPS 205) through RustCrypto `slh-dsa`.
//!
//! The library key type prints its seeds with `Debug` and copies PK.root on import, so it never
//! leaves this module and PK.root is recomputed here.

use crate::error::{CryptoError, Result};
use crate::stack;
use slh_dsa::{Sha2_192s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// SK.seed || SK.prf || PK.seed.
pub(crate) const SEEDS: usize = 72;
/// The hedging randomizer.
pub(crate) const RANDOMIZER: usize = 24;
const PUBLIC: usize = 48;
const SECRET: usize = 96;

/// Compute the full 96-byte secret key, including PK.root.
pub(crate) fn expand(seeds: &[u8; SEEDS]) -> Zeroizing<Vec<u8>> {
    stack::wiped_after(|| {
        let key = SigningKey::<Sha2_192s>::slh_keygen_internal(
            &seeds[..24],
            &seeds[24..48],
            &seeds[48..],
        );
        let mut bytes = key.to_bytes();
        let secret = Zeroizing::new(bytes.to_vec());
        zeroize::Zeroize::zeroize(bytes.as_mut_slice());
        secret
    })
}

/// Recompute the public key; a stored PK.root that does not match is refused.
pub(crate) fn derive_public(secret: &[u8]) -> Result<Vec<u8>> {
    let seeds = secret
        .first_chunk()
        .filter(|_| secret.len() == SECRET)
        .ok_or(CryptoError::SecretKeyMalformed("length"))?;
    let expanded = expand(seeds);
    if expanded[SEEDS..] != secret[SEEDS..] {
        return Err(CryptoError::SecretKeyMalformed(
            "PK.root does not match the seeds",
        ));
    }
    Ok(expanded[SECRET - PUBLIC..].to_vec())
}

pub(crate) fn sign(
    secret: &[u8],
    message: &[u8],
    context: &[u8],
    randomizer: &[u8; RANDOMIZER],
) -> Result<Vec<u8>> {
    stack::wiped_after(|| {
        let key = SigningKey::<Sha2_192s>::try_from(secret)
            .map_err(|_| CryptoError::SecretKeyMalformed("length"))?;
        key.try_sign_with_context(message, context, Some(randomizer))
            .map(|signature| signature.to_bytes().to_vec())
            .map_err(|_| CryptoError::RandomFailure)
    })
}

pub(crate) fn verify(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    let verified = VerifyingKey::<Sha2_192s>::try_from(public)
        .ok()
        .and_then(|key| {
            let signature = Signature::try_from(signature).ok()?;
            key.try_verify_with_context(message, context, &signature)
                .ok()
        });
    verified.ok_or(CryptoError::SignatureInvalid)
}
