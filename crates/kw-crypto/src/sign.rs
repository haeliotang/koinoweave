// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Signing and verification for KW artifacts.

use crate::backend::AwsLc;
use crate::error::{CryptoError, Result};
use crate::key::{PublicKey, RandomSource, SecretKey};
use crate::policy::{Policy, Usage};
use crate::purpose::Purpose;
use crate::{composite, rng, slh};

/// Sign `message` for `purpose`. Hedged, so two calls give different bytes: a signature is never
/// an identifier. `KW-8002` if the policy does not allow it, `KW-8005` without randomness.
pub fn sign(key: &SecretKey, purpose: Purpose, message: &[u8], policy: &Policy) -> Result<Vec<u8>> {
    sign_with(key, purpose, message, policy, &mut rng::fill)
}

pub(crate) fn sign_with(
    key: &SecretKey,
    purpose: Purpose,
    message: &[u8],
    policy: &Policy,
    random: RandomSource<'_>,
) -> Result<Vec<u8>> {
    policy.check_sign(key.suite(), purpose)?;
    // AWS-LC draws its own nonces and aborts the process if its entropy source fails. Probe the
    // operating system first, so that an existing failure is an error instead.
    random(&mut [0; 32])?;
    let context = purpose.context().as_bytes();
    match key.suite().composite() {
        Some(suite) => composite::sign::<AwsLc>(suite, key.secret(), message, context),
        None => {
            let mut randomizer = [0; slh::RANDOMIZER];
            random(&mut randomizer)?;
            slh::sign(key.secret(), message, context, &randomizer)
        }
    }
}

/// Verify a signature. `KW-8002` if the policy does not permit this suite, purpose and usage;
/// every other failure, including a wrong length, is `KW-1005`.
pub fn verify(
    key: &PublicKey,
    purpose: Purpose,
    message: &[u8],
    signature: &[u8],
    policy: &Policy,
    usage: Usage,
) -> Result<()> {
    policy.check_verify(key.suite(), purpose, usage)?;
    if !key.suite().signature_len().contains(&signature.len()) {
        return Err(CryptoError::SignatureInvalid);
    }
    let context = purpose.context().as_bytes();
    match key.suite().composite() {
        Some(suite) => {
            composite::verify::<AwsLc>(suite, key.as_bytes(), message, context, signature)
        }
        None => slh::verify(key.as_bytes(), message, context, signature),
    }
}
