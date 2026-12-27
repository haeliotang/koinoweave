// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The closed set of signature suites. Adding one: `README.md` of this crate.

use crate::composite::Composite;
use crate::error::{CryptoError, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::RangeInclusive;
use std::str::FromStr;

/// A signature suite. There is no "other" variant: an unknown id is an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suite {
    /// `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073), the preferred suite.
    MlDsa87EcdsaP384,
    /// `id-MLDSA65-Ed25519-SHA512` (RFC 10073), smaller.
    MlDsa65Ed25519,
    /// `SLH-DSA-SHA2-192s` (FIPS 205), for the recovery key only.
    SlhDsaSha2_192s,
}

impl Suite {
    /// Every suite. The compiler does not notice a variant missing here; [`Suite::from_id`] would
    /// then refuse its id.
    pub const ALL: [Self; 3] = [
        Self::MlDsa87EcdsaP384,
        Self::MlDsa65Ed25519,
        Self::SlhDsaSha2_192s,
    ];

    /// The literal id used on the wire and in key ids.
    pub const fn id(self) -> &'static str {
        match self {
            Self::MlDsa87EcdsaP384 => "id-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa65Ed25519 => "id-MLDSA65-Ed25519-SHA512",
            Self::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
        }
    }

    /// Exact, case-sensitive lookup. Unknown ids are `KW-8001`.
    pub fn from_id(id: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|suite| suite.id() == id)
            .ok_or(CryptoError::SuiteUnknown)
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa87EcdsaP384 => 2689,
            Self::MlDsa65Ed25519 => 1984,
            Self::SlhDsaSha2_192s => 48,
        }
    }

    pub const fn secret_key_len(self) -> usize {
        match self {
            Self::MlDsa87EcdsaP384 | Self::SlhDsaSha2_192s => 96,
            Self::MlDsa65Ed25519 => 64,
        }
    }

    /// Allowed signature lengths. Only the P-384 suite varies (DER integers).
    pub const fn signature_len(self) -> RangeInclusive<usize> {
        match self {
            Self::MlDsa87EcdsaP384 => 4635..=4731,
            Self::MlDsa65Ed25519 => 3373..=3373,
            Self::SlhDsaSha2_192s => 16224..=16224,
        }
    }

    pub(crate) const fn composite(self) -> Option<Composite> {
        match self {
            Self::MlDsa87EcdsaP384 => Some(Composite::MlDsa87EcdsaP384),
            Self::MlDsa65Ed25519 => Some(Composite::MlDsa65Ed25519),
            Self::SlhDsaSha2_192s => None,
        }
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for Suite {
    type Err = CryptoError;
    fn from_str(id: &str) -> Result<Self> {
        Self::from_id(id)
    }
}

impl Serialize for Suite {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.id())
    }
}

/// Convenience for trusted, local data. Protocol artifacts must keep the id as a string and call
/// [`Suite::from_id`], otherwise `KW-8001` is lost in a generic parse error.
impl<'de> Deserialize<'de> for Suite {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        Self::from_id(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
