// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Plain Ed25519 for the external `weave-record/1` format (design decision D8).
//!
//! These keys are not a `Suite`, know no `Purpose` and cannot be converted to or from KW keys.
//! Only three kinds of message can be signed, and this module builds each of them itself.

use crate::backend::{AwsLc, Backend as _, TradAlg};
use crate::encoding::{ed25519_point_ok, ed25519_signature_ok};
use crate::error::{CryptoError, Result};
use crate::rng;
use sha2::{Digest as _, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// The only accepted value of a weave signature's `alg` member.
pub const ALGORITHM: &str = "ed25519";

const RECORD: &str = "weave-record/1/sig\n";
const MANIFEST: &str = "weave-record/1/manifest\n";
const BINDING: &str = "koinoweave/2/interop-key-binding\n";
const DIGEST_PREFIX: &str = "sha256:";

fn digest_message(domain: &str, digest: &[u8; 32]) -> Vec<u8> {
    format!("{domain}{DIGEST_PREFIX}{}", hex::encode(digest)).into_bytes()
}

fn binding_message(statement: &[u8]) -> Vec<u8> {
    [BINDING.as_bytes(), statement].concat()
}

/// Parse `sha256:<64 lower-case hex digits>`.
pub fn parse_digest(text: &str) -> Option<[u8; 32]> {
    let digits = text.strip_prefix(DIGEST_PREFIX)?;
    let mut digest = [0; 32];
    hex::decode_to_slice(digits, &mut digest).ok()?;
    // hex accepts upper case, the format does not.
    (hex::encode(digest) == digits).then_some(digest)
}

/// `ed25519:` followed by 32 lower-case hex digits (`weave-record/1` section 2.5).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WrKeyId(String);

impl WrKeyId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WrKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An Ed25519 public key that passed the encoding rule.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WrPublicKey([u8; 32]);

impl WrPublicKey {
    /// 32 canonical bytes that are not of small order, else `KW-8003`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if !ed25519_point_ok(bytes) {
            return Err(CryptoError::PublicKeyMalformed("Ed25519 encoding"));
        }
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| CryptoError::PublicKeyMalformed("length"))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn key_id(&self) -> WrKeyId {
        WrKeyId(format!(
            "{ALGORITHM}:{}",
            hex::encode(&Sha256::digest(self.0)[..16])
        ))
    }

    /// Verify a record signature. `alg` is the member next to the signature; any value but
    /// `ed25519` is refused. Every failure is `KW-1005`.
    pub fn verify_record(&self, alg: &str, digest: &[u8; 32], signature: &[u8]) -> Result<()> {
        self.verify(alg, &digest_message(RECORD, digest), signature)
    }

    /// Verify a container manifest signature, with the same rules.
    pub fn verify_manifest(&self, alg: &str, digest: &[u8; 32], signature: &[u8]) -> Result<()> {
        self.verify(alg, &digest_message(MANIFEST, digest), signature)
    }

    /// Verify `wr_proof` of an interop-key-binding. `statement` is KW-CJ(statement without
    /// `wr_proof` and `signature`).
    pub fn verify_binding(&self, statement: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(ALGORITHM, &binding_message(statement), signature)
    }

    fn verify(&self, alg: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        if alg != ALGORITHM || !ed25519_signature_ok(signature) {
            return Err(CryptoError::SignatureInvalid);
        }
        AwsLc::trad_verify(TradAlg::Ed25519, &self.0, message, signature)
            .map_err(|_| CryptoError::SignatureInvalid)
    }
}

impl fmt::Debug for WrPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WrPublicKey({})", self.key_id())
    }
}

/// An Ed25519 secret key for weave records. Same protections as [`crate::SecretKey`].
pub struct WrSecretKey {
    seed: Zeroizing<[u8; 32]>,
    public: WrPublicKey,
}

impl WrSecretKey {
    pub fn generate() -> Result<Self> {
        Self::from_seed(rng::array()?)
    }

    /// Import a 32-byte seed, else `KW-8006`.
    pub fn from_secret_bytes(seed: &[u8]) -> Result<Self> {
        let seed = seed
            .try_into()
            .map_err(|_| CryptoError::SecretKeyMalformed("length"))?;
        Self::from_seed(Zeroizing::new(seed))
    }

    fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self> {
        let public = AwsLc::trad_public(TradAlg::Ed25519, seed.as_slice())
            .ok()
            .and_then(|public| WrPublicKey::from_bytes(&public).ok())
            .ok_or(CryptoError::SecretKeyMalformed("Ed25519 seed"))?;
        Ok(Self { seed, public })
    }

    /// The 32-byte seed.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.seed.to_vec())
    }

    pub const fn public_key(&self) -> &WrPublicKey {
        &self.public
    }

    /// Sign a weave record digest.
    pub fn sign_record(&self, digest: &[u8; 32]) -> Result<[u8; 64]> {
        self.sign(&digest_message(RECORD, digest))
    }

    /// Sign a weave container manifest digest.
    pub fn sign_manifest(&self, digest: &[u8; 32]) -> Result<[u8; 64]> {
        self.sign(&digest_message(MANIFEST, digest))
    }

    /// Create `wr_proof` of an interop-key-binding; see [`WrPublicKey::verify_binding`].
    pub fn sign_binding(&self, statement: &[u8]) -> Result<[u8; 64]> {
        self.sign(&binding_message(statement))
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        AwsLc::trad_sign(TradAlg::Ed25519, self.seed.as_slice(), message)
            .ok()
            .and_then(|signature| signature.try_into().ok())
            .ok_or(CryptoError::RandomFailure)
    }
}

impl fmt::Debug for WrSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WrSecretKey({}, <redacted>)", self.public.key_id())
    }
}
