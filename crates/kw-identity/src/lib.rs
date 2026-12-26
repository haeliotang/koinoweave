// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Boundaries for a future *anonymous* qualification.
//!
//! This is not the logical identity of protocol 0.2: that is KW-004, in `kw-contract::identity`
//! and `kw-contract::chain`. This crate signs nothing and holds no production key.
//!
//! # Gate G3 — NOT IMPLEMENTED
//!
//! Koinoweave does **not** implement anonymous membership proofs,
//! Semaphore/Groth16 circuits, Merkle membership admission, anonymous
//! reputation, or nullifier-based sybil resistance. This crate exists so the
//! kernel and CLI can share a stable vocabulary while the real mechanism is
//! researched behind Gate G3.
//!
//! What authorization actually relies on: KW-001 capability envelopes signed
//! by issuer identities that are locally trusted. That is authorization, not anonymity:
//! an issuer knows who it authorized, and a device holds a signing key that is
//! not anonymous.
//!
//! # Honest limits of ZK (for the future gate)
//!
//! - A membership proof shows "some admitted member", not "a real, unique human".
//! - A nullifier detects repeated use in a scope; it does not reveal a wrongdoer
//!   and must not be treated as an automatic guilt verdict.
//! - Small anonymity sets provide weak anonymity regardless of the cryptography.
//! - Two co-signers can still be one adversary or be coerced.
//!
//! [`DevNullifier`] is a *test-only* deterministic derivation for exercising
//! event-scoped dedupe plumbing. It provides no anonymity whatsoever and MUST NOT
//! be presented as Semaphore or as a production identity mechanism.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Stable error codes for identity operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityErrorCode {
    ZkNotImplemented,
    InvalidScope,
    ReusedScope,
}

impl IdentityErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZkNotImplemented => "KW-7001",
            Self::InvalidScope => "KW-7001",
            Self::ReusedScope => "KW-7002",
        }
    }
}

impl std::fmt::Display for IdentityErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("anonymous qualification proofs are not implemented (Gate G3)")]
    ZkNotImplemented,
    #[error("invalid event scope: {0}")]
    InvalidScope(String),
    #[error("event-scoped nullifier already used: {0}")]
    ReusedScope(String),
}

impl IdentityError {
    pub fn code(&self) -> IdentityErrorCode {
        match self {
            Self::ZkNotImplemented => IdentityErrorCode::ZkNotImplemented,
            Self::InvalidScope(_) => IdentityErrorCode::InvalidScope,
            Self::ReusedScope(_) => IdentityErrorCode::ReusedScope,
        }
    }
}

/// Event scope for a future nullifier. Scopes must be explicit and stable:
/// reusing a scope across different events would create an unwanted linkable
/// identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EventScope(String);

impl EventScope {
    pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
        let value = value.into();
        if value.is_empty() || value.chars().count() > 128 {
            return Err(IdentityError::InvalidScope(
                "event scope must be 1..=128 characters".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Boundary for an anonymous qualification verifier.
///
/// The kernel has no proof system, so [`NotImplementedZk`] is the only
/// implementation and always returns [`IdentityError::ZkNotImplemented`].
pub trait AnonymousQualification {
    /// Verify an anonymous proof for `scope`. Implementations must not log or
    /// persist raw proof material.
    fn verify(&self, proof: &[u8], scope: &EventScope) -> Result<(), IdentityError>;
}

/// The only qualification verifier shipped: refuses honestly.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotImplementedZk;

impl AnonymousQualification for NotImplementedZk {
    fn verify(&self, _proof: &[u8], _scope: &EventScope) -> Result<(), IdentityError> {
        Err(IdentityError::ZkNotImplemented)
    }
}

/// Test-only, deterministic event nullifier derivation.
///
/// This is `SHA-256("kw-dev-nullifier-v1" || secret || scope)` with
/// length-prefixing; it exists only so tests can exercise *scope separation and
/// dedupe bookkeeping*. It is not a zero-knowledge proof, is not Semaphore, does
/// not hide the secret from someone who steals it, and must not be used in the
/// field.
#[derive(Clone)]
pub struct DevNullifier {
    secret: [u8; 32],
}

impl DevNullifier {
    /// Construct from a fixed test secret. This API is intentionally blunt: it is
    /// not a key-generation facility.
    pub fn from_test_secret(secret: [u8; 32]) -> Self {
        Self { secret }
    }

    pub fn derive(&self, scope: &EventScope) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"kw-dev-nullifier-v1");
        hasher.update((self.secret.len() as u64).to_le_bytes());
        hasher.update(self.secret);
        hasher.update((scope.as_str().len() as u64).to_le_bytes());
        hasher.update(scope.as_str().as_bytes());
        hasher.finalize().into()
    }

    /// `sha256:<hex>` rendering of the test nullifier.
    pub fn derive_hex(&self, scope: &EventScope) -> String {
        format!("sha256:{}", hex::encode(self.derive(scope)))
    }
}

impl std::fmt::Debug for DevNullifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DevNullifier(<redacted test secret>)")
    }
}

/// In-memory nullifier scope registry for tests.
#[derive(Default)]
pub struct NullifierScopeRegistry {
    used: std::collections::BTreeSet<[u8; 32]>,
}

impl NullifierScopeRegistry {
    /// Record a nullifier for an event scope. Returns
    /// [`IdentityError::ReusedScope`] when the same nullifier is presented twice.
    pub fn observe(
        &mut self,
        scope: &EventScope,
        nullifier: [u8; 32],
    ) -> Result<(), IdentityError> {
        // The scope is folded into the nullifier by the deriver; the registry
        // intentionally stores only the derived value to avoid keeping scopes as
        // linkable identifiers.
        let _ = scope;
        if !self.used.insert(nullifier) {
            return Err(IdentityError::ReusedScope(
                "nullifier already observed".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.used.len()
    }

    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zk_verification_is_honestly_unimplemented() {
        let verifier = NotImplementedZk;
        let scope = EventScope::new("event-2026-11-07").unwrap();
        let error = verifier.verify(&[1, 2, 3], &scope).unwrap_err();
        assert_eq!(error.code().as_str(), "KW-7001");
        assert!(matches!(error, IdentityError::ZkNotImplemented));
    }

    #[test]
    fn dev_nullifier_is_deterministic_and_scope_separated() {
        let secret = [42u8; 32];
        let nullifier = DevNullifier::from_test_secret(secret);
        let scope_a = EventScope::new("event-a").unwrap();
        let scope_b = EventScope::new("event-b").unwrap();
        assert_eq!(nullifier.derive(&scope_a), nullifier.derive(&scope_a));
        assert_ne!(nullifier.derive(&scope_a), nullifier.derive(&scope_b));
        assert!(nullifier.derive_hex(&scope_a).starts_with("sha256:"));
        assert_ne!(
            DevNullifier::from_test_secret([43u8; 32]).derive(&scope_a),
            nullifier.derive(&scope_a)
        );
    }

    #[test]
    fn duplicate_nullifier_is_detected() {
        let nullifier = DevNullifier::from_test_secret([7u8; 32]);
        let scope = EventScope::new("event-a").unwrap();
        let value = nullifier.derive(&scope);
        let mut registry = NullifierScopeRegistry::default();
        registry.observe(&scope, value).unwrap();
        assert_eq!(registry.len(), 1);
        let error = registry.observe(&scope, value).unwrap_err();
        assert_eq!(error.code().as_str(), "KW-7002");
        // Different scope derivation is a different value.
        let other = nullifier.derive(&EventScope::new("event-b").unwrap());
        registry.observe(&scope, other).unwrap();
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn scopes_are_validated() {
        assert!(EventScope::new("").is_err());
        assert!(EventScope::new("abc").is_ok());
        assert!(EventScope::new("x".repeat(129)).is_err());
    }
}
