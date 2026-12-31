// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The second code base: RustCrypto `ml-dsa` and `p384`, and `ed25519-dalek`.

use crate::backend::{Backend, Outcome, PqAlg, Refused, TradAlg};
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, Signature, SigningKey, VerifyingKey};
use p384::ecdsa::signature::Verifier as _;

pub(super) struct RustCrypto;

macro_rules! with_level {
    ($alg:expr, $level:ident, $body:expr) => {
        match $alg {
            PqAlg::MlDsa65 => {
                type $level = MlDsa65;
                $body
            }
            PqAlg::MlDsa87 => {
                type $level = MlDsa87;
                $body
            }
        }
    };
}

fn dalek_public(public: &[u8]) -> Outcome<ed25519_dalek::VerifyingKey> {
    let bytes: [u8; 32] = public.try_into().map_err(|_| Refused)?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Refused)
}

fn dalek_secret(secret: &[u8]) -> Outcome<ed25519_dalek::SigningKey> {
    let bytes: [u8; 32] = secret.try_into().map_err(|_| Refused)?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

fn p384_secret(secret: &[u8]) -> Outcome<p384::ecdsa::SigningKey> {
    p384::ecdsa::SigningKey::from_slice(secret).map_err(|_| Refused)
}

impl Backend for RustCrypto {
    fn pq_public(alg: PqAlg, seed: &[u8]) -> Outcome<Vec<u8>> {
        let seed = seed.try_into().map_err(|_| Refused)?;
        with_level!(alg, L, {
            let key = SigningKey::<L>::from_seed(&seed);
            Ok(key.expanded_key().verifying_key().encode().to_vec())
        })
    }

    fn pq_check_public(alg: PqAlg, public: &[u8]) -> Outcome<()> {
        with_level!(alg, L, EncodedVerifyingKey::<L>::try_from(public).map(drop))
            .map_err(|_| Refused)
    }

    fn pq_sign(alg: PqAlg, seed: &[u8], message: &[u8], context: &[u8]) -> Outcome<Vec<u8>> {
        let seed = seed.try_into().map_err(|_| Refused)?;
        with_level!(alg, L, {
            let key = SigningKey::<L>::from_seed(&seed);
            let signature = key.expanded_key().sign_deterministic(message, context);
            Ok(signature.map_err(|_| Refused)?.encode().to_vec())
        })
    }

    fn pq_verify(
        alg: PqAlg,
        public: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Outcome<()> {
        with_level!(alg, L, {
            let public = EncodedVerifyingKey::<L>::try_from(public).map_err(|_| Refused)?;
            let signature = Signature::<L>::try_from(signature).map_err(|_| Refused)?;
            VerifyingKey::<L>::decode(&public)
                .verify_with_context(message, context, &signature)
                .then_some(())
                .ok_or(Refused)
        })
    }

    fn trad_public(alg: TradAlg, secret: &[u8]) -> Outcome<Vec<u8>> {
        Ok(match alg {
            TradAlg::Ed25519 => dalek_secret(secret)?.verifying_key().to_bytes().to_vec(),
            TradAlg::EcdsaP384 => p384_secret(secret)?
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        })
    }

    fn trad_check_public(alg: TradAlg, public: &[u8]) -> Outcome<()> {
        match alg {
            TradAlg::Ed25519 => dalek_public(public).map(drop),
            TradAlg::EcdsaP384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(public)
                .map(drop)
                .map_err(|_| Refused),
        }
    }

    fn trad_sign(alg: TradAlg, secret: &[u8], message: &[u8]) -> Outcome<Vec<u8>> {
        Ok(match alg {
            TradAlg::Ed25519 => dalek_secret(secret)?.sign(message).to_bytes().to_vec(),
            TradAlg::EcdsaP384 => {
                let signature: p384::ecdsa::Signature = p384_secret(secret)?.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
        })
    }

    fn trad_verify(alg: TradAlg, public: &[u8], message: &[u8], signature: &[u8]) -> Outcome<()> {
        match alg {
            TradAlg::Ed25519 => {
                let signature =
                    ed25519_dalek::Signature::from_slice(signature).map_err(|_| Refused)?;
                dalek_public(public)?
                    .verify_strict(message, &signature)
                    .map_err(|_| Refused)
            }
            TradAlg::EcdsaP384 => {
                let signature = p384::ecdsa::Signature::from_der(signature).map_err(|_| Refused)?;
                p384::ecdsa::VerifyingKey::from_sec1_bytes(public)
                    .map_err(|_| Refused)?
                    .verify(message, &signature)
                    .map_err(|_| Refused)
            }
        }
    }
}
