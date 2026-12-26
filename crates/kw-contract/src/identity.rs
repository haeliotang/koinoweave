// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-004 identity record 0.2.0: typed model and the checks that need only the record itself.
//! Ancestry, signatures and state are in [`crate::chain`].
//! See `docs/protocols/kw-004-identity-0.2.md`.

use crate::canonical::{Digest, canonicalize_bytes};
use crate::error::{ContractError, ErrorCode};
use crate::keys::{IdentityId, check_signature_value, check_suite_text};
use crate::time::Timestamp;
use crate::util::{
    MAX_IDENTITY_RECORD_BYTES, canonical_text, canonical_without, check_header, decode_base64,
    decode_base64_array, require, to_json_value, typed,
};
use kw_crypto::{KeyId, PublicKey, Purpose, Suite};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const IDENTITY_PROTOCOL: &str = "kw-identity-record";

const ID_DOMAIN: &str = "koinoweave/2/identity-id";
const RECORD_DOMAIN: &str = "koinoweave/2/identity-record";
const MAX_COMPROMISED_EPOCHS: usize = 256;

/// The purposes an operational key may be given, in the byte order `purposes` lists need.
pub const OPERATIONAL_PURPOSES: [Purpose; 6] = [
    Purpose::CapabilityIssue,
    Purpose::IdentityControl,
    Purpose::InteropKeyBinding,
    Purpose::LedgerCheckpoint,
    Purpose::ReceiptExecute,
    Purpose::ReceiptWitness,
];

/// A public key as written in a record. The suite may be unknown and the bytes malformed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireKey {
    pub suite: String,
    pub public_key: String,
}

impl From<&PublicKey> for WireKey {
    fn from(key: &PublicKey) -> Self {
        Self {
            suite: key.suite().id().to_owned(),
            public_key: key.to_base64(),
        }
    }
}

impl WireKey {
    fn check_structure(&self) -> Result<(), ContractError> {
        check_suite_text(&self.suite)?;
        require(
            (4..=4096).contains(&self.public_key.len()),
            "public_key length",
        )?;
        decode_base64(&self.public_key).map(drop)
    }
}

/// Why a `recover` was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecoverReason {
    DeviceLoss,
    KeyCompromise,
    AlgorithmFailure,
}

/// Why an identity was revoked. Information only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevokeReason {
    Ceased,
    DeviceLoss,
    KeyCompromise,
    AlgorithmFailure,
    Other,
}

/// Which key signs a `revoke`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevokeAuthority {
    /// The operational key: the identity is STOPPED until a later `recover`.
    Operational,
    /// The recovery key: the identity is REVOKED for ever.
    Recovery,
}

/// `type` and `body` of a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "kebab-case")]
pub enum RecordBody {
    Genesis {
        nonce: String,
        epoch: u32,
        key: WireKey,
        recovery_key: WireKey,
        purposes: Vec<Purpose>,
    },
    Rotate {
        epoch: u32,
        key: WireKey,
        purposes: Vec<Purpose>,
        accept_until: Timestamp,
    },
    Recover {
        epoch: u32,
        key: WireKey,
        purposes: Vec<Purpose>,
        /// `None` (JSON null) keeps the recovery key in force.
        recovery_key: Option<WireKey>,
        reason: RecoverReason,
        compromised_epochs: Vec<u32>,
    },
    Revoke {
        reason: RevokeReason,
        authority: RevokeAuthority,
    },
}

impl RecordBody {
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "genesis",
            Self::Rotate { .. } => "rotate",
            Self::Recover { .. } => "recover",
            Self::Revoke { .. } => "revoke",
        }
    }

    /// `(epoch, key, purposes)` of the key this record introduces.
    pub fn new_key(&self) -> Option<(u32, &WireKey, &[Purpose])> {
        match self {
            Self::Genesis {
                epoch,
                key,
                purposes,
                ..
            }
            | Self::Rotate {
                epoch,
                key,
                purposes,
                ..
            }
            | Self::Recover {
                epoch,
                key,
                purposes,
                ..
            } => Some((*epoch, key, purposes)),
            Self::Revoke { .. } => None,
        }
    }

    pub fn new_recovery_key(&self) -> Option<&WireKey> {
        match self {
            Self::Genesis { recovery_key, .. } => Some(recovery_key),
            Self::Recover { recovery_key, .. } => recovery_key.as_ref(),
            Self::Rotate { .. } | Self::Revoke { .. } => None,
        }
    }

    /// True for `recover` and for a `revoke` with authority `recovery`.
    pub const fn is_recovery_signed(&self) -> bool {
        matches!(
            self,
            Self::Recover { .. }
                | Self::Revoke {
                    authority: RevokeAuthority::Recovery,
                    ..
                }
        )
    }

    /// The signatures a record of this type carries, in order.
    pub fn required_signatures(&self) -> &'static [Purpose] {
        use Purpose::{IdentityControl, IdentityProofOfPossession, IdentityRecovery};
        match self {
            Self::Genesis { .. } => &[IdentityProofOfPossession, IdentityRecovery],
            Self::Rotate { .. } => &[IdentityControl, IdentityProofOfPossession],
            Self::Recover {
                recovery_key: None, ..
            } => &[IdentityRecovery, IdentityProofOfPossession],
            Self::Recover { .. } => &[
                IdentityRecovery,
                IdentityProofOfPossession,
                IdentityRecovery,
            ],
            Self::Revoke {
                authority: RevokeAuthority::Operational,
                ..
            } => &[IdentityControl],
            Self::Revoke { .. } => &[IdentityRecovery],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSignature {
    pub purpose: Purpose,
    pub key_id: KeyId,
    pub suite: String,
    pub value: String,
}

/// One KW-004 record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub protocol: String,
    pub version: String,
    pub identity_id: IdentityId,
    pub seq: u32,
    #[serde(flatten)]
    pub body: RecordBody,
    /// `None` (JSON null) exactly for genesis.
    pub previous_digest: Option<Digest>,
    /// Information only: never orders or accepts anything.
    pub issued_at: Timestamp,
    pub signatures: Vec<RecordSignature>,
}

impl IdentityRecord {
    /// The message of all signatures: KW-CJ of the record without `signatures`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[&["signatures"]])
    }

    /// `record_digest`. It does not cover signatures.
    pub fn digest(&self) -> Result<Digest, ContractError> {
        Ok(Digest::with_domain(RECORD_DOMAIN, &self.signing_bytes()?))
    }

    /// The identity id a genesis with this content has.
    pub fn genesis_identity_id(&self) -> Result<IdentityId, ContractError> {
        let content = canonical_without(self, &[&["identity_id"], &["signatures"]])?;
        Ok(IdentityId::from_digest(Digest::with_domain(
            ID_DOMAIN, &content,
        )))
    }

    /// Complete KW-CJ text, the form to store and export.
    pub fn to_canonical(&self) -> Result<String, ContractError> {
        canonical_text(self)
    }

    pub fn to_value(&self) -> Result<Value, ContractError> {
        to_json_value(self)
    }

    /// Step P4 beyond what the types guarantee.
    fn check_structure(&self) -> Result<(), ContractError> {
        let is_genesis = matches!(self.body, RecordBody::Genesis { .. });
        require(is_genesis == (self.seq == 0), "seq for this type")?;
        require(
            is_genesis == self.previous_digest.is_none(),
            "previous_digest for this type",
        )?;
        if let RecordBody::Genesis { nonce, epoch, .. } = &self.body {
            decode_base64_array::<32>(nonce)?;
            require(*epoch == 0, "genesis epoch")?;
        }
        if let RecordBody::Recover {
            compromised_epochs, ..
        } = &self.body
        {
            require(
                compromised_epochs.len() <= MAX_COMPROMISED_EPOCHS
                    && compromised_epochs.is_sorted_by(|a, b| a < b),
                "compromised_epochs",
            )?;
        }
        if let Some((_, key, purposes)) = self.body.new_key() {
            key.check_structure()?;
            require(
                purposes.is_sorted_by(|a, b| a.name() < b.name())
                    && purposes.iter().all(|p| OPERATIONAL_PURPOSES.contains(p))
                    && purposes.contains(&Purpose::IdentityControl),
                "purposes",
            )?;
        }
        if let Some(key) = self.body.new_recovery_key() {
            key.check_structure()?;
        }
        require((1..=3).contains(&self.signatures.len()), "signatures")?;
        for signature in &self.signatures {
            require(
                signature.purpose.signs_identity_records(),
                "signature purpose",
            )?;
            check_suite_text(&signature.suite)?;
            check_signature_value(&signature.value)?;
        }
        Ok(())
    }
}

/// A record that passed every check of the document itself (P1 to P5, I1, I2, P8). Its ancestry
/// and its signatures are not checked yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedRecord {
    record: IdentityRecord,
    digest: Digest,
    key: Option<PublicKey>,
    recovery_key: Option<PublicKey>,
}

impl CheckedRecord {
    /// `value` must come from [`crate::strict`] parsing of its whole file.
    pub fn new(value: &Value) -> Result<Self, ContractError> {
        require(value.is_object(), "identity record")?;
        let size = canonicalize_bytes(value)?.len();
        require(size <= MAX_IDENTITY_RECORD_BYTES, "identity record size")?;
        check_header(value, IDENTITY_PROTOCOL)?;
        let record: IdentityRecord = typed(value)?;
        record.check_structure()?;
        let wire_key = record.body.new_key().map(|(_, key, _)| key);
        let wire_recovery = record.body.new_recovery_key();
        let suites = wire_key.iter().chain(&wire_recovery).map(|k| &k.suite);
        for suite in suites.chain(record.signatures.iter().map(|s| &s.suite)) {
            Suite::from_id(suite)?;
        }
        let construct = |key: Option<&WireKey>| {
            key.map(|key| PublicKey::from_parts(&key.suite, &key.public_key))
                .transpose()
        };
        let key = construct(wire_key)?;
        let recovery_key = construct(wire_recovery)?;
        let is_recovery_suite = |key: &PublicKey| key.suite() == Suite::SlhDsaSha2_192s;
        if key.as_ref().is_some_and(is_recovery_suite)
            || recovery_key.as_ref().is_some_and(|k| !is_recovery_suite(k))
        {
            return Err(invalid("suite class of a key does not fit its place"));
        }
        if !record.signatures.iter().map(|s| s.purpose).eq(record
            .body
            .required_signatures()
            .iter()
            .copied())
        {
            return Err(invalid("signatures are not exactly the required ones"));
        }
        Ok(Self {
            digest: record.digest()?,
            record,
            key,
            recovery_key,
        })
    }

    pub fn record(&self) -> &IdentityRecord {
        &self.record
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// The operational key this record introduces.
    pub fn key(&self) -> Option<&PublicKey> {
        self.key.as_ref()
    }

    /// The recovery key this record introduces.
    pub fn recovery_key(&self) -> Option<&PublicKey> {
        self.recovery_key.as_ref()
    }

    /// Every introduced key: the operational key, then the recovery key.
    pub fn new_keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.key.iter().chain(&self.recovery_key)
    }
}

/// `KW-8007`.
pub(crate) fn invalid(detail: impl Into<String>) -> ContractError {
    ContractError::new(ErrorCode::IdentityRecordInvalid, detail)
}

/// What must never repeat across two different keys: the key id and each component digest.
pub fn key_fingerprints(key: &PublicKey) -> Vec<String> {
    let mut all = key.component_digests();
    all.push(key.key_id().as_str().to_owned());
    all
}

impl fmt::Display for RecordBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.type_name())
    }
}
