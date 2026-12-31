// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The closed set of signature purposes and their domain-separation contexts.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// What a signature is for. The context string is bound into every signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Purpose {
    CapabilityIssue,
    ReceiptExecute,
    ReceiptWitness,
    IdentityControl,
    IdentityProofOfPossession,
    IdentityRecovery,
    LedgerCheckpoint,
    InteropKeyBinding,
}

const PREFIX: &str = "koinoweave/2/";

impl Purpose {
    pub const ALL: [Self; 8] = [
        Self::CapabilityIssue,
        Self::ReceiptExecute,
        Self::ReceiptWitness,
        Self::IdentityControl,
        Self::IdentityProofOfPossession,
        Self::IdentityRecovery,
        Self::LedgerCheckpoint,
        Self::InteropKeyBinding,
    ];

    /// The exact ASCII context.
    pub const fn context(self) -> &'static str {
        match self {
            Self::CapabilityIssue => "koinoweave/2/capability-issue",
            Self::ReceiptExecute => "koinoweave/2/receipt-execute",
            Self::ReceiptWitness => "koinoweave/2/receipt-witness",
            Self::IdentityControl => "koinoweave/2/identity-control",
            Self::IdentityProofOfPossession => "koinoweave/2/identity-proof-of-possession",
            Self::IdentityRecovery => "koinoweave/2/identity-recovery",
            Self::LedgerCheckpoint => "koinoweave/2/ledger-checkpoint",
            Self::InteropKeyBinding => "koinoweave/2/interop-key-binding",
        }
    }

    /// The JSON name: the part of the context after the last `/`.
    pub fn name(self) -> &'static str {
        &self.context()[PREFIX.len()..]
    }

    /// Exact lookup by JSON name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|purpose| purpose.name() == name)
    }

    /// True for the three purposes that sign identity records.
    pub const fn signs_identity_records(self) -> bool {
        matches!(
            self,
            Self::IdentityControl | Self::IdentityProofOfPossession | Self::IdentityRecovery
        )
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Serialize for Purpose {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Purpose {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_name(&String::deserialize(deserializer)?)
            .ok_or_else(|| serde::de::Error::custom("unknown purpose"))
    }
}
