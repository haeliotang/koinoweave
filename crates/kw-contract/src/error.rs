// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Stable error codes and the shared contract error type.
//!
//! Code strings are part of the protocol surface (CLI output, audit exports,
//! reconciliation reports). Codes are never renumbered or reused. See
//! `docs/protocols/error-codes.md` and `docs/protocols/error-codes-0.2.md`.

use std::fmt;

macro_rules! define_error_codes {
    ($( $(#[$meta:meta])* $variant:ident => $code:literal, $name:literal; )+) => {
        /// Stable Koinoweave error code.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ErrorCode {
            $( $(#[$meta])* $variant, )+
        }

        impl ErrorCode {
            /// The stable `KW-xxxx` string.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// The symbolic name of the code.
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Look up a code from its stable string.
            pub fn from_code(code: &str) -> Option<Self> {
                match code {
                    $( $code => Some(Self::$variant), )+
                    _ => None,
                }
            }

            /// Every registered code, in registry order.
            pub const ALL: &'static [ErrorCode] = &[ $( Self::$variant, )+ ];
        }
    };
}

define_error_codes! {
    // Validation (KW-1xxx)
    SchemaInvalid => "KW-1001", "SCHEMA_INVALID";
    UnsupportedProtocol => "KW-1002", "UNSUPPORTED_PROTOCOL";
    UnsupportedVersion => "KW-1003", "UNSUPPORTED_VERSION";
    CanonicalizationFailed => "KW-1004", "CANONICALIZATION_FAILED";
    SignatureInvalid => "KW-1005", "SIGNATURE_INVALID";
    SignatureKeyUnknown => "KW-1006", "SIGNATURE_KEY_UNKNOWN";
    UnsupportedSignatureAlgorithm => "KW-1010", "UNSUPPORTED_SIGNATURE_ALGORITHM";
    DuplicateWitnessKey => "KW-1011", "DUPLICATE_WITNESS_KEY";

    // Authorization and time (KW-11xx / KW-12xx)
    NotYetValid => "KW-1101", "NOT_YET_VALID";
    Expired => "KW-1102", "EXPIRED";
    TimeUnverified => "KW-1103", "TIME_UNVERIFIED";
    TimeBoundaryUncertain => "KW-1104", "TIME_BOUNDARY_UNCERTAIN";
    QuantityExceedsCapability => "KW-1201", "QUANTITY_EXCEEDS_CAPABILITY";
    QuantityZero => "KW-1202", "QUANTITY_ZERO";
    OfflineUseLimitReached => "KW-1203", "OFFLINE_USE_LIMIT_REACHED";
    ActionNotPermitted => "KW-1204", "ACTION_NOT_PERMITTED";
    ResourceClassUnknown => "KW-1205", "RESOURCE_CLASS_UNKNOWN";
    UnitUnknown => "KW-1206", "UNIT_UNKNOWN";
    IssuerNotTrusted => "KW-1207", "ISSUER_NOT_TRUSTED";
    PolicyNotAccepted => "KW-1208", "POLICY_NOT_ACCEPTED";
    EnvelopeReplayed => "KW-1209", "ENVELOPE_REPLAYED";
    IssuerKeyRevoked => "KW-1210", "ISSUER_KEY_REVOKED";
    AuthorityMismatch => "KW-1211", "AUTHORITY_MISMATCH";
    SourceAssuranceNotAccepted => "KW-1212", "SOURCE_ASSURANCE_NOT_ACCEPTED";

    // Allocation (KW-2xxx)
    StockUnknown => "KW-2001", "STOCK_UNKNOWN";
    InsufficientAvailableStock => "KW-2002", "INSUFFICIENT_AVAILABLE_STOCK";
    ReservationUnknown => "KW-2003", "RESERVATION_UNKNOWN";
    ReservationNotActive => "KW-2004", "RESERVATION_NOT_ACTIVE";
    QuantityOverflow => "KW-2005", "QUANTITY_OVERFLOW";
    AllocationInvariantViolation => "KW-2006", "ALLOCATION_INVARIANT_VIOLATION";
    DuplicateStockItem => "KW-2007", "DUPLICATE_STOCK_ITEM";
    DuplicateReservation => "KW-2008", "DUPLICATE_RESERVATION";

    // Settlement and receipts (KW-3xxx)
    CapabilityUnknown => "KW-3001", "CAPABILITY_UNKNOWN";
    ReceiptAlreadyIngested => "KW-3002", "RECEIPT_ALREADY_INGESTED";
    ReceiptUnknownCapability => "KW-3003", "RECEIPT_UNKNOWN_CAPABILITY";
    ReceiptSignatureInvalid => "KW-3004", "RECEIPT_SIGNATURE_INVALID";
    WitnessMinimumNotMet => "KW-3005", "WITNESS_MINIMUM_NOT_MET";
    ReceiptTimeAnomaly => "KW-3006", "RECEIPT_TIME_ANOMALY";
    ReceiptOverUse => "KW-3007", "RECEIPT_OVER_USE";
    ReceiptOverQuantity => "KW-3008", "RECEIPT_OVER_QUANTITY";
    ReceiptDuplicateOperation => "KW-3009", "RECEIPT_DUPLICATE_OPERATION";
    ReceiptDuplicateDigest => "KW-3010", "RECEIPT_DUPLICATE_DIGEST";
    ReceiptIdCollision => "KW-3013", "RECEIPT_ID_COLLISION";
    SettlementNotFinal => "KW-3011", "SETTLEMENT_NOT_FINAL";
    ReceiptResourceMismatch => "KW-3012", "RECEIPT_RESOURCE_MISMATCH";

    // Storage, ledger, replay (KW-4xxx)
    StorageIo => "KW-4001", "STORAGE_IO";
    StorageCorrupt => "KW-4002", "STORAGE_CORRUPT";
    StorageKeyUnavailable => "KW-4003", "STORAGE_KEY_UNAVAILABLE";
    SecretDecryptFailed => "KW-4004", "SECRET_DECRYPT_FAILED";
    EventChainBroken => "KW-4005", "EVENT_CHAIN_BROKEN";
    ReplayMismatch => "KW-4006", "REPLAY_MISMATCH";
    StateInvariantViolation => "KW-4007", "STATE_INVARIANT_VIOLATION";

    // Transport (KW-5xxx)
    FrameMalformed => "KW-5001", "FRAME_MALFORMED";
    FrameCrcMismatch => "KW-5002", "FRAME_CRC_MISMATCH";
    FrameOversize => "KW-5003", "FRAME_OVERSIZE";
    ReassemblyIncomplete => "KW-5004", "REASSEMBLY_INCOMPLETE";
    MessageExpired => "KW-5005", "MESSAGE_EXPIRED";
    UnsupportedFrameVersion => "KW-5006", "UNSUPPORTED_FRAME_VERSION";
    BundleMalformed => "KW-5007", "BUNDLE_MALFORMED";
    EmptyMessage => "KW-5008", "EMPTY_MESSAGE";
    FrameMetadataMismatch => "KW-5009", "FRAME_METADATA_MISMATCH";
    MessageIdMismatch => "KW-5010", "MESSAGE_ID_MISMATCH";
    QueueCapacityExceeded => "KW-5011", "QUEUE_CAPACITY_EXCEEDED";

    // Kernel / identity (KW-6xxx / KW-7xxx)
    InvalidStateTransition => "KW-6001", "INVALID_STATE_TRANSITION";
    Quarantined => "KW-6002", "QUARANTINED";
    DuplicateOperation => "KW-6003", "DUPLICATE_OPERATION";
    DeviceNotInitialized => "KW-6004", "DEVICE_NOT_INITIALIZED";
    UnsupportedAction => "KW-6005", "UNSUPPORTED_ACTION";
    ZkNotImplemented => "KW-7001", "ZK_NOT_IMPLEMENTED";
    NullifierScopeReused => "KW-7002", "NULLIFIER_SCOPE_REUSED";
    DevIssuerDisabled => "KW-7003", "DEV_ISSUER_DISABLED";

    // Cryptography and logical identity (KW-8xxx)
    SuiteUnknown => "KW-8001", "SUITE_UNKNOWN";
    CryptoPolicyRefused => "KW-8002", "CRYPTO_POLICY_REFUSED";
    PublicKeyMalformed => "KW-8003", "PUBLIC_KEY_MALFORMED";
    KeyMismatch => "KW-8004", "KEY_MISMATCH";
    RandomSourceFailed => "KW-8005", "RANDOM_SOURCE_FAILED";
    SecretKeyMalformed => "KW-8006", "SECRET_KEY_MALFORMED";
    IdentityRecordInvalid => "KW-8007", "IDENTITY_RECORD_INVALID";
    IdentityConflict => "KW-8008", "IDENTITY_CONFLICT";
    KeyEpochNotAccepted => "KW-8009", "KEY_EPOCH_NOT_ACCEPTED";
    IdentityRevoked => "KW-8010", "IDENTITY_REVOKED";
    KeyPurposeNotAllowed => "KW-8011", "KEY_PURPOSE_NOT_ALLOWED";
    LocalIdentityDiverged => "KW-8012", "LOCAL_IDENTITY_DIVERGED";
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.name(), self.as_str())
    }
}

/// A contract-layer failure: stable code plus human-readable detail.
///
/// `detail` is diagnostic only. Decisions (quarantine, rejection, audit
/// classification) must be based on `code`, never on parsing `detail`.
#[derive(Clone, PartialEq, Eq)]
pub struct ContractError {
    code: ErrorCode,
    detail: String,
}

impl ContractError {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub fn schema(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::SchemaInvalid, detail)
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn code_str(&self) -> &'static str {
        self.code.as_str()
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl fmt::Debug for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ContractError({}, {:?})",
            self.code.as_str(),
            self.detail
        )
    }
}

impl std::error::Error for ContractError {}

impl From<crate::canonical::CanonicalError> for ContractError {
    fn from(value: crate::canonical::CanonicalError) -> Self {
        Self::new(ErrorCode::CanonicalizationFailed, value.to_string())
    }
}

impl From<kw_crypto::CryptoError> for ContractError {
    fn from(error: kw_crypto::CryptoError) -> Self {
        use kw_crypto::CryptoError as E;
        let code = match error {
            E::SignatureInvalid => ErrorCode::SignatureInvalid,
            E::SuiteUnknown => ErrorCode::SuiteUnknown,
            E::NotPermitted { .. } => ErrorCode::CryptoPolicyRefused,
            E::PublicKeyMalformed(_) => ErrorCode::PublicKeyMalformed,
            E::KeyMismatch => ErrorCode::KeyMismatch,
            E::RandomFailure => ErrorCode::RandomSourceFailed,
            E::SecretKeyMalformed(_) => ErrorCode::SecretKeyMalformed,
        };
        Self::new(code, error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn codes_are_unique_and_reversible() {
        let mut seen = HashSet::new();
        for code in ErrorCode::ALL.iter().copied() {
            assert!(seen.insert(code.as_str()), "duplicate code {code}");
            assert_eq!(ErrorCode::from_code(code.as_str()), Some(code));
            assert!(!code.name().is_empty());
        }
        assert_eq!(seen.len(), ErrorCode::ALL.len());
        assert_eq!(seen.len(), 83);
        assert_eq!(ErrorCode::from_code("KW-9999"), None);
    }

    /// Codes are append-only: the 13 codes of 0.2 join the 70 of 0.1.
    #[test]
    fn codes_added_in_0_2() {
        for (code, name) in [
            ("KW-1212", "SOURCE_ASSURANCE_NOT_ACCEPTED"),
            ("KW-8001", "SUITE_UNKNOWN"),
            ("KW-8002", "CRYPTO_POLICY_REFUSED"),
            ("KW-8003", "PUBLIC_KEY_MALFORMED"),
            ("KW-8004", "KEY_MISMATCH"),
            ("KW-8005", "RANDOM_SOURCE_FAILED"),
            ("KW-8006", "SECRET_KEY_MALFORMED"),
            ("KW-8007", "IDENTITY_RECORD_INVALID"),
            ("KW-8008", "IDENTITY_CONFLICT"),
            ("KW-8009", "KEY_EPOCH_NOT_ACCEPTED"),
            ("KW-8010", "IDENTITY_REVOKED"),
            ("KW-8011", "KEY_PURPOSE_NOT_ALLOWED"),
            ("KW-8012", "LOCAL_IDENTITY_DIVERGED"),
        ] {
            assert_eq!(ErrorCode::from_code(code).unwrap().name(), name);
        }
    }

    #[test]
    fn crypto_errors_keep_their_code() {
        use kw_crypto::{CryptoError as E, Purpose, Suite};
        for error in [
            E::SignatureInvalid,
            E::SuiteUnknown,
            E::NotPermitted {
                suite: Suite::MlDsa65Ed25519,
                purpose: Purpose::CapabilityIssue,
            },
            E::PublicKeyMalformed("x"),
            E::KeyMismatch,
            E::RandomFailure,
            E::SecretKeyMalformed("x"),
        ] {
            assert_eq!(ContractError::from(error).code_str(), error.code());
        }
    }

    #[test]
    fn contract_error_display() {
        let err = ContractError::schema("missing `authority`");
        assert_eq!(err.code_str(), "KW-1001");
        assert!(err.to_string().starts_with("KW-1001"));
    }
}
