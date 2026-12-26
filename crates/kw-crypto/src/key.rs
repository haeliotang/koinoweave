// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Public keys, key ids and secret keys.

use crate::backend::{AwsLc, TradAlg};
use crate::error::{CryptoError, Result};
use crate::suite::Suite;
use crate::{composite, rng, slh};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const KEY_ID_PREFIX: &str = "kwk2-";
const KEY_ID_DOMAIN: &[u8] = b"koinoweave/2/key-id\n";
const COMPONENT_DOMAIN: &[u8] = b"koinoweave/2/key-component\n";

/// How often a P-384 scalar is drawn before giving up. One rejection has probability of about 2^-194.
const SCALAR_ATTEMPTS: usize = 8;

/// `kwk2-` followed by 64 lower-case hex digits.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// Check the form. A malformed id matches no key, hence `KW-8004`.
    pub fn parse(text: &str) -> Result<Self> {
        let digits = text
            .strip_prefix(KEY_ID_PREFIX)
            .ok_or(CryptoError::KeyMismatch)?;
        let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if digits.len() != 64 || !digits.bytes().all(hex) {
            return Err(CryptoError::KeyMismatch);
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.0)
    }
}

impl Serialize for KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// A public key that has passed the strict construction rules.
///
/// Serializes as exactly `{"suite": id, "public_key": base64}`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    suite: Suite,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Strict construction. Every violation is `KW-8003`.
    pub fn new(suite: Suite, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != suite.public_key_len() {
            return Err(CryptoError::PublicKeyMalformed("length"));
        }
        if let Some(composite) = suite.composite() {
            composite::check_public::<AwsLc>(composite, bytes)?;
        }
        Ok(Self {
            suite,
            bytes: bytes.to_vec(),
        })
    }

    /// From the two JSON members. The suite is judged first (`KW-8001`); base64 must be RFC 4648
    /// section 4 with padding and zero trailing bits, else `KW-8003`.
    pub fn from_parts(suite: &str, public_key: &str) -> Result<Self> {
        let suite = Suite::from_id(suite)?;
        let bytes = STANDARD
            .decode(public_key)
            .map_err(|_| CryptoError::PublicKeyMalformed("base64"))?;
        Self::new(suite, &bytes)
    }

    pub const fn suite(&self) -> Suite {
        self.suite
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The value of the JSON member `public_key`.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(&self.bytes)
    }

    /// `kwk2-` + hex of SHA-256(domain || suite id || `\n` || public key).
    pub fn key_id(&self) -> KeyId {
        let digest = Sha256::new()
            .chain_update(KEY_ID_DOMAIN)
            .chain_update(self.suite.id())
            .chain_update(b"\n")
            .chain_update(&self.bytes)
            .finalize();
        KeyId(format!("{KEY_ID_PREFIX}{}", hex::encode(digest)))
    }

    /// `KW-8004` unless an artifact's `suite` and `key_id` name exactly this key.
    pub fn check_claim(&self, suite: Suite, key_id: &str) -> Result<()> {
        if suite == self.suite && key_id == self.key_id().as_str() {
            Ok(())
        } else {
            Err(CryptoError::KeyMismatch)
        }
    }

    /// Lower-case hex SHA-256 of each component key, to detect reuse of a component in another
    /// key: ML-DSA then traditional for a composite, one entry for SLH-DSA.
    pub fn component_digests(&self) -> Vec<String> {
        let digest = |part: &[u8]| {
            hex::encode(
                Sha256::new()
                    .chain_update(COMPONENT_DOMAIN)
                    .chain_update(part)
                    .finalize(),
            )
        };
        match self.suite.composite() {
            Some(composite) => {
                let (pq, trad) = self.bytes.split_at(composite.pq_public_len());
                vec![digest(pq), digest(trad)]
            }
            None => vec![digest(&self.bytes)],
        }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}, {})", self.suite, self.key_id())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyJson {
    suite: String,
    public_key: String,
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        PublicKeyJson {
            suite: self.suite.id().to_owned(),
            public_key: self.to_base64(),
        }
        .serialize(serializer)
    }
}

/// Convenience for trusted, local data; see [`PublicKey::from_parts`] for one that keeps codes.
impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let json = PublicKeyJson::deserialize(deserializer)?;
        Self::from_parts(&json.suite, &json.public_key).map_err(serde::de::Error::custom)
    }
}

/// A secret key. Not cloneable, not serializable, redacted in `Debug`, zeroized on drop.
///
/// It holds the encoded secret and the public key recomputed from it; library key objects exist
/// only while signing.
pub struct SecretKey {
    secret: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

pub(crate) type RandomSource<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<()>;

impl SecretKey {
    /// Generate a key. All components are fresh; there is no way to supply one.
    pub fn generate(suite: Suite) -> Result<Self> {
        Self::generate_with(suite, &mut rng::fill)
    }

    pub(crate) fn generate_with(suite: Suite, random: RandomSource<'_>) -> Result<Self> {
        let Some(composite) = suite.composite() else {
            let mut seeds = Zeroizing::new([0; slh::SEEDS]);
            random(seeds.as_mut_slice())?;
            return Self::from_owned(suite, slh::expand(&seeds));
        };
        let mut seed = Zeroizing::new([0; composite::SEED]);
        random(seed.as_mut_slice())?;
        match composite.trad() {
            TradAlg::Ed25519 => {
                let mut trad = Zeroizing::new([0; 32]);
                random(trad.as_mut_slice())?;
                Self::from_owned(suite, composite::encode_secret(composite, &seed, &*trad))
            }
            TradAlg::EcdsaP384 => {
                let mut scalar = Zeroizing::new([0; 48]);
                for _ in 0..SCALAR_ATTEMPTS {
                    random(scalar.as_mut_slice())?;
                    let secret = composite::encode_secret(composite, &seed, &*scalar);
                    match Self::from_owned(suite, secret) {
                        Err(CryptoError::SecretKeyMalformed(_)) => {}
                        other => return other,
                    }
                }
                Err(CryptoError::RandomFailure)
            }
        }
    }

    /// Import the one accepted encoding of the suite; anything else is `KW-8006`. The public key
    /// is recomputed, and for SLH-DSA compared with the stored PK.root.
    pub fn from_secret_bytes(suite: Suite, secret: &[u8]) -> Result<Self> {
        if secret.len() != suite.secret_key_len() {
            return Err(CryptoError::SecretKeyMalformed("length"));
        }
        Self::from_owned(suite, Zeroizing::new(secret.to_vec()))
    }

    fn from_owned(suite: Suite, secret: Zeroizing<Vec<u8>>) -> Result<Self> {
        let public = match suite.composite() {
            Some(composite) => composite::derive_public::<AwsLc>(composite, &secret)?,
            None => slh::derive_public(&secret)?,
        };
        let public = PublicKey::new(suite, &public)
            .map_err(|_| CryptoError::SecretKeyMalformed("derived public key"))?;
        Ok(Self { secret, public })
    }

    /// The suite's one secret encoding (RFC 10073 section 4.2 or FIPS 205).
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.secret.clone()
    }

    pub(crate) fn secret(&self) -> &[u8] {
        &self.secret
    }

    pub const fn suite(&self) -> Suite {
        self.public.suite
    }

    /// The public key as recomputed from the secret parts at construction.
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretKey({}, {}, <redacted>)",
            self.suite(),
            self.public.key_id()
        )
    }
}
