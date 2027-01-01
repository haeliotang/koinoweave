// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Signing for the external `weave-record/2` format (ADR 0015). It only signs; containers and
//! records are checked by the external verifier.
//!
//! These keys are not KW keys: they have their own types and cannot be converted to or from
//! [`crate::SecretKey`]. Every component of a key is fresh. The only message that can be signed
//! is the statement of section 3.2 of the format, which this module builds itself. The
//! composite suite has the empty application context that the format requires; every KW signature
//! has a context, so neither can stand in for the other.

use crate::backend::AwsLc;
use crate::error::{CryptoError, Result};
use crate::{composite, rng, slh};
use sha2::{Digest as _, Sha384};
use std::fmt;
use zeroize::Zeroizing;

const KEY_ID_DOMAIN: &[u8] = b"weave-record/2/key-id\n";
const SIGNATURE_DOMAIN: &str = "weave-record/2/signature";
pub(crate) const SLH_CONTEXT: &[u8] = b"weave-record/2";

/// The closed suite registry of the format (section 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Weave2Suite {
    /// `id-MLDSA65-Ed25519-SHA512` of RFC 10073: ordinary keys.
    Composite,
    /// SLH-DSA-SHA2-192s: recovery keys, and ordinary keys after a failure of the composite.
    SlhDsa,
}

impl Weave2Suite {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Composite => "mldsa65-ed25519-sha512",
            Self::SlhDsa => "slhdsa-sha2-192s",
        }
    }

    /// Exact lookup; anything else is `KW-8001`.
    pub fn from_id(id: &str) -> Result<Self> {
        [Self::Composite, Self::SlhDsa]
            .into_iter()
            .find(|suite| suite.id() == id)
            .ok_or(CryptoError::SuiteUnknown)
    }

    pub(crate) const fn kw(self) -> crate::Suite {
        match self {
            Self::Composite => crate::Suite::MlDsa65Ed25519,
            Self::SlhDsa => crate::Suite::SlhDsaSha2_192s,
        }
    }
}

/// What a signature is for (section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weave2Purpose<'a> {
    /// A record. `event` is the digest of the identity event that lists the key.
    Record { event: &'a str },
    /// A container manifest. `event` as above.
    Manifest { event: &'a str },
    /// An event of the signer's own identity log.
    IdentityEvent,
}

/// A secret key. Not cloneable, not serializable, redacted in `Debug`, zeroized on drop.
pub struct Weave2SecretKey {
    suite: Weave2Suite,
    key: crate::SecretKey,
}

impl Weave2SecretKey {
    /// Generate a key. All components are fresh; there is no way to supply one.
    pub fn generate(suite: Weave2Suite) -> Result<Self> {
        let key = crate::SecretKey::generate(suite.kw())?;
        Ok(Self { suite, key })
    }

    /// Import the one accepted encoding of the suite, else `KW-8006`.
    pub fn from_secret_bytes(suite: Weave2Suite, secret: &[u8]) -> Result<Self> {
        let key = crate::SecretKey::from_secret_bytes(suite.kw(), secret)?;
        Ok(Self { suite, key })
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.key.to_secret_bytes()
    }

    pub const fn suite(&self) -> Weave2Suite {
        self.suite
    }

    pub fn public_bytes(&self) -> &[u8] {
        self.key.public_key().as_bytes()
    }

    /// `<suite>:` and 96 hex digits (section 2.3).
    pub fn key_id(&self) -> String {
        key_id(self.suite, self.public_bytes())
    }

    /// Sign `digest`, a record or manifest digest, as `identity`. Hedged, so two calls give
    /// different bytes. `KW-1005` if an argument does not have the form of the format.
    pub fn sign(
        &self,
        purpose: Weave2Purpose<'_>,
        identity: &str,
        digest: &str,
    ) -> Result<Vec<u8>> {
        let message = message(self.suite, &self.key_id(), purpose, identity, digest)
            .ok_or(CryptoError::SignatureInvalid)?;
        // See `crate::sign::sign`: AWS-LC aborts if its entropy source fails.
        rng::fill(&mut [0; 32])?;
        match self.suite.kw().composite() {
            Some(suite) => composite::sign::<AwsLc>(suite, self.key.secret(), &message, b""),
            None => {
                let mut randomizer = [0; slh::RANDOMIZER];
                rng::fill(&mut randomizer)?;
                slh::sign(self.key.secret(), &message, SLH_CONTEXT, &randomizer)
            }
        }
    }
}

impl fmt::Debug for Weave2SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Weave2SecretKey({}, <redacted>)", self.key_id())
    }
}

pub(crate) fn key_id(suite: Weave2Suite, public: &[u8]) -> String {
    let digest = Sha384::new()
        .chain_update(KEY_ID_DOMAIN)
        .chain_update(suite.id())
        .chain_update(b"\n")
        .chain_update(public)
        .finalize();
    format!("{}:{}", suite.id(), hex::encode(digest))
}

pub(crate) fn message(
    suite: Weave2Suite,
    key: &str,
    purpose: Weave2Purpose<'_>,
    identity: &str,
    digest: &str,
) -> Option<Vec<u8>> {
    let (purpose, event) = match purpose {
        Weave2Purpose::Record { event } => ("record", event),
        Weave2Purpose::Manifest { event } => ("manifest", event),
        Weave2Purpose::IdentityEvent => ("identity-event", "-"),
    };
    let well_formed = is_identity_id(identity)
        && is_digest(digest)
        && (event == "-") == (purpose == "identity-event")
        && (event == "-" || is_digest(event));
    well_formed.then(|| {
        let suite = suite.id();
        [
            SIGNATURE_DOMAIN,
            purpose,
            suite,
            identity,
            event,
            key,
            digest,
        ]
        .join("\n")
        .into_bytes()
    })
}

fn is_hex_after(text: &str, prefix: &str, digits: usize) -> bool {
    text.strip_prefix(prefix).is_some_and(|hex| {
        hex.len() == digits && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `sha384:` and 96 lower-case hex digits (section 2.2).
pub fn is_digest(text: &str) -> bool {
    is_hex_after(text, "sha384:", 96)
}

/// `weave-id:` and 64 lower-case hex digits (section 2.4).
pub fn is_identity_id(text: &str) -> bool {
    is_hex_after(text, "weave-id:", 64)
}

/// A new identity id: 256 random bits that depend on no key.
pub fn new_identity_id() -> Result<String> {
    let random = rng::array::<32>()?;
    Ok(format!("weave-id:{}", hex::encode(random.as_slice())))
}
