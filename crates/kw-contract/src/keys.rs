// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Signature blocks, the local key registry boundary and artifact signature checks.
//!
//! Trust is deliberately *not* decided here. A [`KeyRegistry`] answers "which keys did this
//! identity introduce at this epoch"; the kernel decides whether the identity, its key state and
//! its role authorize anything.

use crate::error::{ContractError, ErrorCode};
use crate::util::{chars_between, decode_base64, encode_base64, is_prefixed_hex, require};
use kw_crypto::{KeyId, Policy, PublicKey, Purpose, SecretKey, Suite, Usage};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

const IDENTITY_PREFIX: &str = "kwi2-";
/// Greatest length of a base64 signature value, that of the largest suite.
pub const MAX_SIGNATURE_VALUE_CHARS: usize = 21_632;

/// `kwi2-` followed by 64 lowercase hex digits: who, independent of any key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityId(String);

impl IdentityId {
    /// Check the form; `KW-1001` otherwise.
    pub fn parse(text: &str) -> Result<Self, ContractError> {
        require(is_prefixed_hex(text, IDENTITY_PREFIX, 64), "identity id")?;
        Ok(Self(text.to_owned()))
    }

    pub(crate) fn from_digest(digest: crate::Digest) -> Self {
        Self(format!("{IDENTITY_PREFIX}{}", digest.to_hex()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityId({})", self.0)
    }
}

impl Serialize for IdentityId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IdentityId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// The signed part of a signature block: which key of which identity signs.
///
/// `suite` stays text because an unknown suite is its own finding (`KW-8001`), made after the
/// structure checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRef {
    pub identity_id: IdentityId,
    pub key_epoch: u32,
    pub key_id: KeyId,
    pub suite: String,
}

impl KeyRef {
    pub fn new(identity_id: IdentityId, key_epoch: u32, key: &PublicKey) -> Self {
        Self {
            identity_id,
            key_epoch,
            key_id: key.key_id(),
            suite: key.suite().id().to_owned(),
        }
    }

    /// `KW-8001` for a suite outside the closed set.
    pub fn suite(&self) -> Result<Suite, ContractError> {
        Ok(Suite::from_id(&self.suite)?)
    }

    pub(crate) fn check_structure(&self) -> Result<(), ContractError> {
        check_suite_text(&self.suite)
    }
}

/// `{identity_id, key_epoch, key_id, suite, value}`. An empty `value` means "not signed yet" and
/// never passes validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureBlock {
    #[serde(flatten)]
    pub signer: KeyRef,
    pub value: String,
}

impl SignatureBlock {
    pub fn unsigned(signer: KeyRef) -> Self {
        Self {
            signer,
            value: String::new(),
        }
    }

    pub(crate) fn check_structure(&self) -> Result<(), ContractError> {
        self.signer.check_structure()?;
        check_signature_value(&self.value)
    }
}

pub(crate) fn check_suite_text(suite: &str) -> Result<(), ContractError> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    require(
        chars_between(suite, 1, 64) && suite.bytes().all(allowed),
        "suite",
    )
}

pub(crate) fn check_signature_value(value: &str) -> Result<(), ContractError> {
    require(
        (4..=MAX_SIGNATURE_VALUE_CHARS).contains(&value.len()),
        "signature value length",
    )?;
    decode_base64(value).map(drop)
}

/// One key as introduced by a valid identity record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredKey {
    pub key: PublicKey,
    /// Operational purposes, ascending.
    pub purposes: Vec<Purpose>,
}

/// The local registry: every key introduced by a valid KW-004 record that is held, whatever its
/// key state. Superseded and compromised keys stay in it.
pub trait KeyRegistry {
    /// All keys of `identity_id` at `epoch`; empty if there are none. A fork gives several.
    /// An error means that the registry could not be read, and is passed on unchanged.
    fn keys_at(
        &self,
        identity_id: &IdentityId,
        epoch: u32,
    ) -> Result<Vec<RegisteredKey>, ContractError>;
}

/// What a signature is judged with.
#[derive(Clone, Copy)]
pub struct VerifyContext<'a> {
    pub registry: &'a dyn KeyRegistry,
    pub policy: &'a Policy,
    pub usage: Usage,
}

impl<'a> VerifyContext<'a> {
    pub fn new(registry: &'a dyn KeyRegistry, policy: &'a Policy, usage: Usage) -> Self {
        Self {
            registry,
            policy,
            usage,
        }
    }

    /// Pipeline step P9, a to e, for one signature. Returns the registered key that verified it.
    pub fn verify(
        &self,
        signer: &KeyRef,
        value: &str,
        purpose: Purpose,
        message: &[u8],
    ) -> Result<RegisteredKey, ContractError> {
        let candidates = self
            .registry
            .keys_at(&signer.identity_id, signer.key_epoch)?;
        if candidates.is_empty() {
            return Err(ContractError::new(
                ErrorCode::SignatureKeyUnknown,
                format!(
                    "no key of {} at epoch {}",
                    signer.identity_id, signer.key_epoch
                ),
            ));
        }
        let suite = signer.suite()?;
        let matching: Vec<_> = candidates
            .into_iter()
            .filter(|k| k.key.check_claim(suite, signer.key_id.as_str()).is_ok())
            .collect();
        if matching.is_empty() {
            return Err(ContractError::new(
                ErrorCode::KeyMismatch,
                format!("{} is not the registered key and suite", signer.key_id),
            ));
        }
        // Two branches of a fork may introduce the same key with different purpose lists. The key
        // signed both lists itself.
        let registered = matching
            .into_iter()
            .find(|k| k.purposes.contains(&purpose))
            .ok_or_else(|| {
                ContractError::new(
                    ErrorCode::KeyPurposeNotAllowed,
                    format!("{} may not be used for {purpose}", signer.key_id),
                )
            })?;
        self.policy.check_verify(suite, purpose, self.usage)?;
        let signature = decode_base64(value)?;
        kw_crypto::verify(
            &registered.key,
            purpose,
            message,
            &signature,
            self.policy,
            self.usage,
        )?;
        Ok(registered)
    }
}

/// Sign `message` as `signer`. `KW-8004` if `key` is not the key that `signer` names.
pub(crate) fn sign_as(
    signer: &KeyRef,
    key: &SecretKey,
    purpose: Purpose,
    message: &[u8],
    policy: &Policy,
) -> Result<String, ContractError> {
    key.public_key()
        .check_claim(signer.suite()?, signer.key_id.as_str())?;
    Ok(encode_base64(&kw_crypto::sign(
        key, purpose, message, policy,
    )?))
}
