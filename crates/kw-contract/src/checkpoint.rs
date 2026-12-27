// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-005 ledger checkpoint 0.2.0: a device's signed statement of the length and head hash of its
//! own event ledger. See `docs/protocols/kw-005-ledger-checkpoint-0.2.md`.

use crate::canonical::Digest;
use crate::error::{ContractError, ErrorCode};
use crate::keys::{IdentityId, KeyRef, RegisteredKey, SignatureBlock, VerifyContext, sign_as};
use crate::strict;
use crate::time::Timestamp;
use crate::util::{
    MAX_ARTIFACT_BYTES, PROTOCOL_VERSION, canonical_text, canonical_without, check_header,
    check_typed_header, require, typed,
};
use kw_crypto::{Policy, Purpose, SecretKey};
use serde::{Deserialize, Serialize};

pub const CHECKPOINT_PROTOCOL: &str = "kw-ledger-checkpoint";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerCheckpoint {
    pub protocol: String,
    pub version: String,
    /// Owner of the ledger; must equal `signature.identity_id` (`KW-1211`).
    pub identity_id: IdentityId,
    pub first_event_hash: Digest,
    /// Number of the last covered event, from 1.
    pub seq: u64,
    /// Hash of event `seq`.
    pub head_hash: Digest,
    /// Information only.
    pub created_at: Timestamp,
    pub signature: SignatureBlock,
}

impl LedgerCheckpoint {
    /// Make and sign a checkpoint. `signer` names `key` (`KW-8004` otherwise).
    pub fn create(
        signer: KeyRef,
        first_event_hash: Digest,
        seq: u64,
        head_hash: Digest,
        created_at: Timestamp,
        key: &SecretKey,
        policy: &Policy,
    ) -> Result<Self, ContractError> {
        let mut checkpoint = Self {
            protocol: CHECKPOINT_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            identity_id: signer.identity_id.clone(),
            first_event_hash,
            seq,
            head_hash,
            created_at,
            signature: SignatureBlock::unsigned(signer),
        };
        checkpoint.signature.value = sign_as(
            &checkpoint.signature.signer,
            key,
            Purpose::LedgerCheckpoint,
            &checkpoint.signing_bytes()?,
            policy,
        )?;
        checkpoint.check()?;
        Ok(checkpoint)
    }

    /// Pipeline steps P1 to P7.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_ARTIFACT_BYTES)?;
        check_header(&document, CHECKPOINT_PROTOCOL)?;
        let checkpoint: Self = typed(&document)?;
        checkpoint.check()?;
        Ok(checkpoint)
    }

    /// [`Self::parse`], but a suite that is not in the closed set is no error yet: it is the
    /// result of [`Self::verify`], as [`CheckpointOutcome::NotVerifiable`].
    pub fn parse_to_check(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_ARTIFACT_BYTES)?;
        check_header(&document, CHECKPOINT_PROTOCOL)?;
        let checkpoint: Self = typed(&document)?;
        checkpoint.check_structure()?;
        check_owner(&checkpoint.identity_id, &checkpoint.signature)?;
        Ok(checkpoint)
    }

    /// Steps P2 to P7 on the typed value.
    fn check(&self) -> Result<(), ContractError> {
        self.check_structure()?;
        self.signature.signer.suite()?;
        check_owner(&self.identity_id, &self.signature)
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        check_typed_header(&self.protocol, &self.version, CHECKPOINT_PROTOCOL)?;
        require((1..=i64::MAX as u64).contains(&self.seq), "seq")?;
        self.signature.check_structure()
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[&["signature", "value"]])
    }

    /// Complete KW-CJ text, the form to store and export.
    pub fn to_canonical(&self) -> Result<String, ContractError> {
        canonical_text(self)
    }

    /// Steps P8 and P9. P2 to P7 run again, because a value need not come from [`Self::parse`].
    pub fn verify(&self, context: &VerifyContext) -> Result<RegisteredKey, ContractError> {
        self.check()?;
        context.verify(
            &self.signature.signer,
            &self.signature.value,
            Purpose::LedgerCheckpoint,
            &self.signing_bytes()?,
        )
    }

    /// Compare a *verified* checkpoint with the local ledger: `first_event_hash` is the hash of
    /// local event 1, `hash_at_seq` that of local event `self.seq` if it exists.
    pub fn compare(
        &self,
        first_event_hash: &Digest,
        hash_at_seq: Option<&Digest>,
    ) -> CheckpointOutcome {
        if self.first_event_hash != *first_event_hash {
            CheckpointOutcome::OtherLedger
        } else if hash_at_seq == Some(&self.head_hash) {
            CheckpointOutcome::Match
        } else {
            CheckpointOutcome::Mismatch
        }
    }
}

/// Result of checking an exported checkpoint. Only `Match` is success. If step P9 fails, see
/// [`Self::of_failure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointOutcome {
    Match,
    OtherLedger,
    /// `KW-4006`.
    Mismatch,
    /// Nobody can say here whether the signature is good, so the checkpoint shows nothing about
    /// the ledger. The code is that of the reason.
    NotVerifiable,
}

impl CheckpointOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Match => "MATCH",
            Self::OtherLedger => "OTHER_LEDGER",
            Self::Mismatch => "MISMATCH",
            Self::NotVerifiable => "NOT_VERIFIABLE",
        }
    }

    /// The outcome for a checkpoint that [`LedgerCheckpoint::verify`] refused with this code: a
    /// key that is not registered here (`KW-1006`) or a suite that is unknown (`KW-8001`) or not
    /// permitted (`KW-8002`) says nothing about the signature. Everything else speaks against it.
    pub const fn of_failure(code: ErrorCode) -> Self {
        match code {
            ErrorCode::SignatureKeyUnknown
            | ErrorCode::SuiteUnknown
            | ErrorCode::CryptoPolicyRefused => Self::NotVerifiable,
            _ => Self::Mismatch,
        }
    }
}

/// Pipeline step P7 for documents that name their owner at the top level.
pub(crate) fn check_owner(
    identity_id: &IdentityId,
    signature: &SignatureBlock,
) -> Result<(), ContractError> {
    if *identity_id == signature.signer.identity_id {
        Ok(())
    } else {
        Err(ContractError::new(
            ErrorCode::AuthorityMismatch,
            "identity_id differs from signature.identity_id",
        ))
    }
}
