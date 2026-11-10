// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Public key lookup boundaries and Ed25519 verification.
//!
//! Trust is deliberately *not* decided here. A [`KeyLookup`] answers "what
//! public key does this key id have in my local material"; the kernel decides
//! whether that key is authorized for an issuer, resource class or time window.

use crate::error::{ContractError, ErrorCode};
use crate::util::decode_ed25519_signature;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, HashMap};

/// Local key material lookup by protocol `key_id`.
pub trait KeyLookup {
    fn ed25519_public_key(&self, key_id: &str) -> Option<[u8; 32]>;
}

/// A simple in-memory key ring, used by tests, fixtures and the CLI trust store
/// hydration path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyRing {
    keys: BTreeMap<String, [u8; 32]>,
}

impl KeyRing {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        key_id: impl Into<String>,
        public_key: [u8; 32],
    ) -> Result<(), ContractError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(ContractError::schema("key_id must not be empty"));
        }
        self.keys.insert(key_id, public_key);
        Ok(())
    }

    pub fn insert_public_hex(
        &mut self,
        key_id: &str,
        public_key_hex: &str,
    ) -> Result<(), ContractError> {
        let bytes = hex::decode(public_key_hex)
            .map_err(|_| ContractError::schema("public key is not valid hex"))?;
        if bytes.len() != 32 {
            return Err(ContractError::schema("Ed25519 public key must be 32 bytes"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        self.insert(key_id, key)
    }

    pub fn get(&self, key_id: &str) -> Option<&[u8; 32]> {
        self.keys.get(key_id)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &[u8; 32])> {
        self.keys.iter()
    }
}

impl KeyLookup for KeyRing {
    fn ed25519_public_key(&self, key_id: &str) -> Option<[u8; 32]> {
        self.keys.get(key_id).copied()
    }
}

impl KeyLookup for BTreeMap<String, [u8; 32]> {
    fn ed25519_public_key(&self, key_id: &str) -> Option<[u8; 32]> {
        self.get(key_id).copied()
    }
}

impl KeyLookup for HashMap<String, [u8; 32]> {
    fn ed25519_public_key(&self, key_id: &str) -> Option<[u8; 32]> {
        self.get(key_id).copied()
    }
}

/// Verify an Ed25519 signature over `payload` with the given public key.
///
/// `signature_b64` must be in the strict 88-character wire form; callers that
/// have already run structural validation can rely on that. Any cryptographic
/// failure is reported as `KW-1005`.
pub fn verify_ed25519(
    public_key: &[u8; 32],
    payload: &[u8],
    signature_b64: &str,
) -> Result<(), ContractError> {
    let signature_bytes = decode_ed25519_signature(signature_b64)?;
    let verifying_key = VerifyingKey::from_bytes(public_key).map_err(|e| {
        ContractError::new(ErrorCode::SignatureInvalid, format!("bad public key: {e}"))
    })?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify_strict(payload, &signature)
        .map_err(|_| ContractError::new(ErrorCode::SignatureInvalid, "Ed25519 verification failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    #[test]
    fn keyring_hex_insert_and_verify() {
        let signing = SigningKey::from_bytes(&[3u8; 32]);
        let pk = signing.verifying_key().to_bytes();
        let mut ring = KeyRing::new();
        ring.insert_public_hex("issuer-1", &hex::encode(pk))
            .unwrap();
        assert_eq!(ring.get("issuer-1"), Some(&pk));
        assert!(ring.insert_public_hex("bad", "zz").is_err());
        assert!(ring.insert_public_hex("short", "00").is_err());

        let payload = b"hello";
        let sig = signing.sign(payload).to_bytes();
        let b64 = crate::util::encode_ed25519_signature(&sig);
        assert!(verify_ed25519(&pk, payload, &b64).is_ok());
        assert!(verify_ed25519(&pk, b"other", &b64).is_err());
        let wrong = [0u8; 32];
        assert!(verify_ed25519(&wrong, payload, &b64).is_err());
    }
}
