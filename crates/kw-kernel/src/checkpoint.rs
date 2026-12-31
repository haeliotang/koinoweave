// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! KW-005 checkpoints: the device signs how long its event ledger is and what its last hash is.
//! A hash chain alone can be rewritten as a whole; a copy of a checkpoint kept elsewhere shows it.

use crate::context::{View, read, timestamp};
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use kw_contract::{
    CheckpointOutcome, ContractError, Digest, ErrorCode, KeyRef, KeyState, LedgerCheckpoint,
};
use kw_crypto::{Policy, SecretKey, Usage};
use kw_storage::{LedgerCheckpointRow, StorageError};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

/// Result of comparing an exported checkpoint with this device's ledger.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointReport {
    /// `MATCH`, `OTHER_LEDGER`, `MISMATCH` or `NOT_VERIFIABLE`. Only `MATCH` is success.
    pub outcome: String,
    /// `KW-4006` for `MISMATCH`. For `NOT_VERIFIABLE` why the signature cannot be judged here:
    /// `KW-1006`, `KW-8001` or `KW-8002`.
    pub code: Option<String>,
    pub detail: String,
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    /// State of the signing key now: `active`, `retired` or `compromised`, `none` for another key
    /// of an identity that is not ACTIVE, `unknown` if it is not registered here.
    pub key_state: String,
    /// The last event the checkpoint covers. It says nothing about later ones.
    pub seq: u64,
    pub local_events: u64,
}

impl Device {
    /// Sign a checkpoint over the whole ledger and store it as the next event. Returns its
    /// canonical text, to be kept somewhere else than on this device.
    pub fn create_checkpoint(&mut self) -> Result<String, KernelError> {
        self.write(|tx| {
            append(
                tx.conn,
                tx.now,
                &tx.policy,
                &tx.own.signer,
                tx.signing_key()?,
            )
        })
    }

    /// Canonical texts of all stored checkpoints, the newest last.
    pub fn list_checkpoints(&self) -> Result<Vec<String>, KernelError> {
        Ok(
            kw_storage::list_ledger_checkpoints(self.storage.connection())?
                .into_iter()
                .map(|row| row.canonical_json)
                .collect(),
        )
    }

    /// Compare an exported checkpoint with this device's ledger. An error means that nothing was
    /// compared: the file is not a checkpoint, or the local ledger is damaged in itself.
    pub fn check_checkpoint(&self, bytes: &[u8]) -> Result<CheckpointReport, KernelError> {
        let checkpoint = LedgerCheckpoint::parse_to_check(bytes)?;
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            check(view, &checkpoint)
        })
    }
}

pub(crate) fn check(
    view: &View,
    checkpoint: &LedgerCheckpoint,
) -> Result<CheckpointReport, KernelError> {
    let conn = view.conn;
    kw_storage::verify_event_chain(conn)?;
    let signer = &checkpoint.signature.signer;
    let first = event_digest(conn, 1)?.ok_or_else(empty_ledger)?;
    let covered = event_digest(conn, checkpoint.seq)?;
    let compared = checkpoint.compare(&first, covered.as_ref());
    let hashes = match (compared, covered) {
        (CheckpointOutcome::Match, _) => "the ledger holds everything it covers",
        (CheckpointOutcome::OtherLedger, _) => "it is about a ledger with another start",
        (_, None) => "the ledger ends before it: an old copy was restored or events lost",
        (_, Some(_)) => "the ledger holds other events than the ones it covers",
    };
    let (outcome, code, detail) = match checkpoint.verify(&view.verify_with(Usage::New)) {
        Ok(_) => {
            let mismatch = compared == CheckpointOutcome::Mismatch;
            let code = mismatch.then_some(ErrorCode::ReplayMismatch);
            (compared, code, hashes.to_owned())
        }
        Err(error) if KernelError::from(error.clone()).is_local_failure() => {
            return Err(error.into());
        }
        Err(error) => match CheckpointOutcome::of_failure(error.code()) {
            CheckpointOutcome::NotVerifiable => {
                let mut detail = format!(
                    "its signature cannot be judged here, so it shows nothing about the ledger: {error}"
                );
                // The other way round it would sound as if the ledger had passed.
                if compared != CheckpointOutcome::Match {
                    detail += &format!(". Its hashes contradict this ledger anyway: {hashes}");
                }
                (CheckpointOutcome::NotVerifiable, Some(error.code()), detail)
            }
            outcome => (outcome, Some(ErrorCode::ReplayMismatch), error.to_string()),
        },
    };
    let identity = view.identity(&signer.identity_id)?;
    let key = identity
        .as_ref()
        .and_then(|identity| identity.state.key(signer.key_epoch, &signer.key_id));
    let key_state = match key.map(|key| &key.state) {
        None => "unknown",
        Some(KeyState::Active) => "active",
        Some(KeyState::Retired { .. }) => "retired",
        Some(KeyState::Compromised) => "compromised",
        Some(KeyState::Inactive) => "none",
    };
    Ok(CheckpointReport {
        outcome: outcome.as_str().to_owned(),
        code: code.map(|code| code.as_str().to_owned()),
        detail,
        identity_id: signer.identity_id.to_string(),
        key_epoch: signer.key_epoch,
        key_id: signer.key_id.to_string(),
        key_state: key_state.to_owned(),
        seq: checkpoint.seq,
        local_events: kw_storage::event_count(conn)?,
    })
}

/// Sign and store a checkpoint over every event so far, also those of this transaction.
pub(crate) fn append(
    conn: &Connection,
    now: i64,
    policy: &Policy,
    signer: &KeyRef,
    key: &SecretKey,
) -> Result<String, KernelError> {
    // Never sign a ledger that was changed behind the kernel's back.
    kw_storage::verify_event_chain(conn)?;
    let last = kw_storage::last_event(conn)?.ok_or_else(empty_ledger)?;
    let checkpoint = LedgerCheckpoint::create(
        signer.clone(),
        event_digest(conn, 1)?.ok_or_else(empty_ledger)?,
        last.seq,
        digest(&last.hash)?,
        timestamp(now)?,
        key,
        policy,
    )?;
    let payload = events::LedgerCheckpointCreated {
        checkpoint: serde_json::to_value(&checkpoint)?,
    };
    let event = kw_storage::append_event(
        conn,
        kind::LEDGER_CHECKPOINT_CREATED,
        &events::payload(&payload)?,
        now,
    )?;
    let row = row(&checkpoint, event.seq, now)?;
    kw_storage::insert_ledger_checkpoint(conn, &row)?;
    Ok(row.canonical_json)
}

pub(crate) fn row(
    checkpoint: &LedgerCheckpoint,
    event_seq: u64,
    now: i64,
) -> Result<LedgerCheckpointRow, KernelError> {
    let signer = &checkpoint.signature.signer;
    Ok(LedgerCheckpointRow {
        event_seq,
        covered_seq: checkpoint.seq,
        head_hash: checkpoint.head_hash.to_prefixed_hex(),
        key_epoch: signer.key_epoch,
        key_id: signer.key_id.to_string(),
        canonical_json: checkpoint.to_canonical()?,
        created_at_unix: now,
    })
}

fn event_digest(conn: &Connection, seq: u64) -> Result<Option<Digest>, KernelError> {
    kw_storage::event_hash_at(conn, seq)?
        .map(|hash| digest(&hash))
        .transpose()
}

pub(crate) fn digest(hash: &str) -> Result<Digest, KernelError> {
    Digest::parse_prefixed(hash)
        .map_err(|_| StorageError::Corrupt("malformed event hash".to_owned()).into())
}

fn empty_ledger() -> KernelError {
    StorageError::Corrupt("the event ledger is empty".to_owned()).into()
}

pub(crate) fn mismatch(detail: impl Into<String>) -> KernelError {
    ContractError::new(ErrorCode::ReplayMismatch, detail).into()
}
