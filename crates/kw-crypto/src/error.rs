// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Errors and stable codes. Codes are append-only.

use crate::purpose::Purpose;
use crate::suite::Suite;

/// The stable codes this crate reports.
pub mod code {
    pub const SIGNATURE_INVALID: &str = "KW-1005";
    pub const SUITE_UNKNOWN: &str = "KW-8001";
    pub const NOT_PERMITTED: &str = "KW-8002";
    pub const PUBLIC_KEY_MALFORMED: &str = "KW-8003";
    pub const KEY_MISMATCH: &str = "KW-8004";
    pub const RANDOM_FAILURE: &str = "KW-8005";
    pub const SECRET_KEY_MALFORMED: &str = "KW-8006";
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Messages never contain key material or untrusted input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Any reason a signature does not verify. The reason is deliberately not reported.
    #[error("signature is invalid")]
    SignatureInvalid,
    #[error("unknown signature suite")]
    SuiteUnknown,
    #[error("policy does not permit {suite} for {purpose}")]
    NotPermitted { suite: Suite, purpose: Purpose },
    #[error("malformed public key: {0}")]
    PublicKeyMalformed(&'static str),
    #[error("key, suite and key id do not belong together")]
    KeyMismatch,
    /// Also reported when the backend cannot produce a signature with a valid key, because the
    /// only causes left there are entropy and memory.
    #[error("random source failure")]
    RandomFailure,
    #[error("malformed secret key: {0}")]
    SecretKeyMalformed(&'static str),
}

impl CryptoError {
    /// The stable code of this error.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::SignatureInvalid => code::SIGNATURE_INVALID,
            Self::SuiteUnknown => code::SUITE_UNKNOWN,
            Self::NotPermitted { .. } => code::NOT_PERMITTED,
            Self::PublicKeyMalformed(_) => code::PUBLIC_KEY_MALFORMED,
            Self::KeyMismatch => code::KEY_MISMATCH,
            Self::RandomFailure => code::RANDOM_FAILURE,
            Self::SecretKeyMalformed(_) => code::SECRET_KEY_MALFORMED,
        }
    }
}
