// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Kernel errors with stable `KW-*` codes.

use kw_contract::{ContractError, ErrorCode};
use kw_storage::StorageError;

/// A kernel operation failure. The code is the protocol-relevant part; the
/// detail is diagnostic only.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error(transparent)]
    Contract(#[from] ContractError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("allocation: {0}")]
    Allocation(#[from] kw_allocation::AllocationError),
    #[error("kernel {code}: {detail}")]
    Kernel { code: ErrorCode, detail: String },
}

impl KernelError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Contract(error) => error.code_str(),
            Self::Storage(error) => error.code(),
            Self::Allocation(error) => error.code(),
            Self::Kernel { code, .. } => code.as_str(),
        }
    }

    pub fn code_enum(&self) -> Option<ErrorCode> {
        match self {
            Self::Contract(error) => Some(error.code()),
            Self::Kernel { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::Contract(error) => error.detail().to_owned(),
            Self::Storage(error) => error.to_string(),
            Self::Allocation(error) => error.to_string(),
            Self::Kernel { detail, .. } => detail.clone(),
        }
    }

    /// Storage or its content failed (`KW-4xxx`), so nothing was found out about the input.
    pub(crate) fn is_local_failure(&self) -> bool {
        self.code().starts_with("KW-4")
    }

    /// For callbacks of kw-contract, which know only its error type.
    pub(crate) fn into_contract(self) -> ContractError {
        match self {
            Self::Contract(error) => error,
            other => ContractError::new(
                ErrorCode::from_code(other.code()).unwrap_or(ErrorCode::StorageCorrupt),
                other.detail(),
            ),
        }
    }

    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::Kernel {
            code,
            detail: detail.into(),
        }
    }

    pub fn invalid_state(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidStateTransition, detail)
    }

    pub fn quarantined(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::Quarantined, detail)
    }

    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::StateInvariantViolation, detail)
    }
}

impl From<kw_crypto::CryptoError> for KernelError {
    fn from(error: kw_crypto::CryptoError) -> Self {
        Self::Contract(error.into())
    }
}

impl From<kw_contract::CanonicalError> for KernelError {
    fn from(value: kw_contract::CanonicalError) -> Self {
        Self::new(ErrorCode::CanonicalizationFailed, value.to_string())
    }
}

impl From<serde_json::Error> for KernelError {
    fn from(value: serde_json::Error) -> Self {
        Self::internal(format!("JSON handling failed: {value}"))
    }
}
