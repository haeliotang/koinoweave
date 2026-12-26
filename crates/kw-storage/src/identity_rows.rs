// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rows for identities, local authorization, crypto policy, checkpoints and interop bindings.
//!
//! Nothing here replaces a row. Records, keys, tightenings, checkpoints and bindings are insert
//! only; a trust, peer or role row changes once, when it is revoked. Inserting one that exists
//! is an error, so the caller compares first. Deciding what is valid, accepted or trusted is
//! the kernel's work.

use crate::StorageError;
use crate::rows::{json_list, json_text, purposes_text};
use kw_contract::{CheckedRecord, IdentityChain, IdentityId, IdentityState, KeyEntry, strict};
use kw_crypto::{Policy, PublicKey, Purpose, Status, Suite, Tightening};
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use std::collections::BTreeSet;

/// An invalid text in a column.
fn bad_column(column: usize, what: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, Type::Text, what.to_owned().into())
}

// ---------------------------------------------------------------------------
// identities and their records
// ---------------------------------------------------------------------------

/// The local identity or a pinned one. `state`, `head_digest` and `current_*` follow from the
/// records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRow {
    pub identity_id: String,
    pub is_local: bool,
    /// `ACTIVE`, `STOPPED`, `CONFLICT` or `REVOKED`.
    pub state: String,
    pub head_digest: Option<String>,
    /// The key in force; `None` unless the identity is ACTIVE and that key is not compromised.
    pub current_key_epoch: Option<u32>,
    pub current_key_id: Option<String>,
    pub pinned_at_unix: i64,
}

impl IdentityRow {
    pub fn new(
        id: &IdentityId,
        is_local: bool,
        state: &IdentityState,
        pinned_at_unix: i64,
    ) -> Self {
        let current: Option<&KeyEntry> = state.current_key();
        Self {
            identity_id: id.as_str().to_owned(),
            is_local,
            state: state.status.as_str().to_owned(),
            head_digest: state.head.map(|digest| digest.to_prefixed_hex()),
            current_key_epoch: current.map(|key| key.epoch),
            current_key_id: current.map(|key| key.key_id.to_string()),
            pinned_at_unix,
        }
    }

    fn map(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            identity_id: row.get(0)?,
            is_local: row.get(1)?,
            state: row.get(2)?,
            head_digest: row.get(3)?,
            current_key_epoch: row.get(4)?,
            current_key_id: row.get(5)?,
            pinned_at_unix: row.get(6)?,
        })
    }
}

const IDENTITY_COLUMNS: &str = "identity_id, is_local, state, head_digest, current_key_epoch, \
     current_key_id, pinned_at_unix";

/// Insert an identity, before its records and its trust or peer row.
pub fn insert_identity(conn: &Connection, row: &IdentityRow) -> Result<(), StorageError> {
    conn.execute(
        &format!("INSERT INTO identities({IDENTITY_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"),
        params![
            row.identity_id,
            row.is_local,
            row.state,
            row.head_digest,
            row.current_key_epoch,
            row.current_key_id,
            row.pinned_at_unix
        ],
    )?;
    Ok(())
}

/// Store the state that follows from the records held now.
pub fn update_identity_state(
    conn: &Connection,
    id: &IdentityId,
    state: &IdentityState,
) -> Result<(), StorageError> {
    let row = IdentityRow::new(id, false, state, 0);
    let changed = conn.execute(
        "UPDATE identities SET state = ?2, head_digest = ?3, current_key_epoch = ?4,
             current_key_id = ?5
         WHERE identity_id = ?1",
        params![
            row.identity_id,
            row.state,
            row.head_digest,
            row.current_key_epoch,
            row.current_key_id
        ],
    )?;
    if changed == 0 {
        return Err(StorageError::corrupt(format!(
            "identity {id} is not stored"
        )));
    }
    Ok(())
}

pub fn get_identity(
    conn: &Connection,
    identity_id: &str,
) -> Result<Option<IdentityRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!("SELECT {IDENTITY_COLUMNS} FROM identities WHERE identity_id = ?1"),
            [identity_id],
            IdentityRow::map,
        )
        .optional()?)
}

/// The identity of this device.
pub fn local_identity(conn: &Connection) -> Result<IdentityRow, StorageError> {
    conn.query_row(
        &format!("SELECT {IDENTITY_COLUMNS} FROM identities WHERE is_local = 1"),
        [],
        IdentityRow::map,
    )
    .optional()?
    .ok_or_else(|| StorageError::corrupt("the device has no identity"))
}

pub fn list_identities(conn: &Connection) -> Result<Vec<IdentityRow>, StorageError> {
    let mut statement = conn.prepare(&format!(
        "SELECT {IDENTITY_COLUMNS} FROM identities ORDER BY identity_id"
    ))?;
    let rows = statement.query_map([], IdentityRow::map)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Store a record that an import accepted (`ImportReport::added`, in that order), with the keys
/// it introduces.
pub fn insert_identity_record(
    conn: &Connection,
    checked: &CheckedRecord,
    stored_at_unix: i64,
) -> Result<(), StorageError> {
    let record = checked.record();
    let digest = checked.digest().to_prefixed_hex();
    let canonical = record
        .to_canonical()
        .map_err(|e| StorageError::corrupt(format!("identity record: {e}")))?;
    conn.execute(
        "INSERT INTO identity_records(record_digest, identity_id, seq, record_type,
             previous_digest, canonical_json, stored_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            digest,
            record.identity_id.as_str(),
            record.seq,
            record.body.type_name(),
            record
                .previous_digest
                .map(|digest| digest.to_prefixed_hex()),
            canonical,
            stored_at_unix
        ],
    )?;
    let (Some(key), Some((epoch, _, purposes))) = (checked.key(), record.body.new_key()) else {
        return Ok(());
    };
    let components = key.component_digests();
    let [component_1, component_2] = components.as_slice() else {
        return Err(StorageError::corrupt("operational key is not composite"));
    };
    let recovery = checked.recovery_key();
    conn.execute(
        "INSERT INTO identity_keys(identity_id, record_digest, key_epoch, key_id, suite,
             public_key, purposes, component_1, component_2, recovery_key_id,
             recovery_public_key, recovery_component)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            record.identity_id.as_str(),
            digest,
            epoch,
            key.key_id().as_str(),
            key.suite().id(),
            key.to_base64(),
            purposes_text(purposes),
            component_1,
            component_2,
            recovery.map(|key| key.key_id().to_string()),
            recovery.map(PublicKey::to_base64),
            recovery.and_then(|key| key.component_digests().pop()),
        ],
    )?;
    Ok(())
}

/// The stored records of an identity as canonical JSON, by (`seq`, digest).
pub fn list_identity_records(
    conn: &Connection,
    identity_id: &IdentityId,
) -> Result<Vec<String>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT canonical_json FROM identity_records WHERE identity_id = ?1
         ORDER BY seq, record_digest",
    )?;
    let rows = statement.query_map([identity_id.as_str()], |row| row.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Every stored record as (identity id, canonical JSON).
pub fn all_identity_records(conn: &Connection) -> Result<BTreeSet<(String, String)>, StorageError> {
    let mut statement = conn.prepare("SELECT identity_id, canonical_json FROM identity_records")?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Rebuild an identity from its stored records. Ancestry and signatures are checked again, so a
/// changed row is `KW-4002`. Empty if nothing is stored.
pub fn load_identity_chain(
    conn: &Connection,
    identity_id: &IdentityId,
) -> Result<IdentityChain, StorageError> {
    let stored = |e| StorageError::corrupt(format!("stored records of {identity_id}: {e}"));
    let records = list_identity_records(conn, identity_id)?
        .iter()
        .map(|text| strict::parse_value(text.as_bytes()).map_err(stored))
        .collect::<Result<Vec<_>, _>>()?;
    IdentityChain::load(identity_id.clone(), &records).map_err(stored)
}

/// Does another stored identity use this key or one half of it? For
/// `kw_contract::ForeignKeyCheck`; call it in the transaction that stores the records.
pub fn key_belongs_to_another_identity(
    conn: &Connection,
    identity_id: &IdentityId,
    key: &PublicKey,
) -> Result<bool, StorageError> {
    let mut statement = conn.prepare(
        "SELECT EXISTS (SELECT 1 FROM identity_keys
             WHERE identity_id <> ?1 AND (key_id = ?2 OR component_1 = ?2 OR component_2 = ?2
                 OR recovery_key_id = ?2 OR recovery_component = ?2))",
    )?;
    for fingerprint in kw_contract::key_fingerprints(key) {
        if statement.query_row([identity_id.as_str(), &fingerprint], |row| row.get(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// trusted issuers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustIssuerRow {
    pub identity_id: String,
    pub label: String,
    pub accepted_policy_digests: Vec<String>,
    /// Names of `SourceAssurance`.
    pub accepted_assurance: Vec<String>,
    pub valid_from_unix: Option<i64>,
    pub valid_until_unix: Option<i64>,
    pub revoked_at_unix: Option<i64>,
    pub revoke_reason: Option<String>,
    pub added_at_unix: i64,
}

impl TrustIssuerRow {
    fn map(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            identity_id: row.get(0)?,
            label: row.get(1)?,
            accepted_policy_digests: json_list(row, 2)?,
            accepted_assurance: json_list(row, 3)?,
            valid_from_unix: row.get(4)?,
            valid_until_unix: row.get(5)?,
            revoked_at_unix: row.get(6)?,
            revoke_reason: row.get(7)?,
            added_at_unix: row.get(8)?,
        })
    }
}

const TRUST_COLUMNS: &str = "identity_id, label, accepted_policy_digests, accepted_assurance, \
     valid_from_unix, valid_until_unix, revoked_at_unix, revoke_reason, added_at_unix";

pub fn insert_trust_issuer(conn: &Connection, row: &TrustIssuerRow) -> Result<(), StorageError> {
    conn.execute(
        &format!(
            "INSERT INTO trust_issuers({TRUST_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
        ),
        params![
            row.identity_id,
            row.label,
            json_text(&row.accepted_policy_digests)?,
            json_text(&row.accepted_assurance)?,
            row.valid_from_unix,
            row.valid_until_unix,
            row.revoked_at_unix,
            row.revoke_reason,
            row.added_at_unix
        ],
    )?;
    Ok(())
}

pub fn get_trust_issuer(
    conn: &Connection,
    identity_id: &str,
) -> Result<Option<TrustIssuerRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!("SELECT {TRUST_COLUMNS} FROM trust_issuers WHERE identity_id = ?1"),
            [identity_id],
            TrustIssuerRow::map,
        )
        .optional()?)
}

pub fn list_trust_issuers(conn: &Connection) -> Result<Vec<TrustIssuerRow>, StorageError> {
    let mut statement = conn.prepare(&format!(
        "SELECT {TRUST_COLUMNS} FROM trust_issuers ORDER BY identity_id"
    ))?;
    let rows = statement.query_map([], TrustIssuerRow::map)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Revoke for ever. `false` if there is no such row or it is revoked already; the first time
/// and reason stay.
pub fn revoke_trust_issuer(
    conn: &Connection,
    identity_id: &str,
    revoked_at_unix: i64,
    reason: &str,
) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE trust_issuers SET revoked_at_unix = ?2, revoke_reason = ?3
         WHERE identity_id = ?1 AND revoked_at_unix IS NULL",
        params![identity_id, revoked_at_unix, reason],
    )?;
    Ok(changed > 0)
}

// ---------------------------------------------------------------------------
// peers and their roles
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeerRole {
    Executor,
    Witness,
}

impl PeerRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Executor => "executor",
            Self::Witness => "witness",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "executor" => Some(Self::Executor),
            "witness" => Some(Self::Witness),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRow {
    pub identity_id: String,
    pub label: String,
    /// Revoking the peer ends every role, whatever the role rows say.
    pub revoked_at_unix: Option<i64>,
    pub revoke_reason: Option<String>,
    pub added_at_unix: i64,
}

impl PeerRow {
    fn map(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            identity_id: row.get(0)?,
            label: row.get(1)?,
            revoked_at_unix: row.get(2)?,
            revoke_reason: row.get(3)?,
            added_at_unix: row.get(4)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRoleRow {
    pub identity_id: String,
    pub role: PeerRole,
    pub revoked_at_unix: Option<i64>,
    pub revoke_reason: Option<String>,
    pub added_at_unix: i64,
}

const PEER_COLUMNS: &str = "identity_id, label, revoked_at_unix, revoke_reason, added_at_unix";

pub fn insert_peer(conn: &Connection, row: &PeerRow) -> Result<(), StorageError> {
    conn.execute(
        &format!("INSERT INTO peers({PEER_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5)"),
        params![
            row.identity_id,
            row.label,
            row.revoked_at_unix,
            row.revoke_reason,
            row.added_at_unix
        ],
    )?;
    Ok(())
}

pub fn get_peer(conn: &Connection, identity_id: &str) -> Result<Option<PeerRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!("SELECT {PEER_COLUMNS} FROM peers WHERE identity_id = ?1"),
            [identity_id],
            PeerRow::map,
        )
        .optional()?)
}

pub fn list_peers(conn: &Connection) -> Result<Vec<PeerRow>, StorageError> {
    let mut statement = conn.prepare(&format!(
        "SELECT {PEER_COLUMNS} FROM peers ORDER BY identity_id"
    ))?;
    let rows = statement.query_map([], PeerRow::map)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Revoke the peer for ever. `false` as in [`revoke_trust_issuer`].
pub fn revoke_peer(
    conn: &Connection,
    identity_id: &str,
    revoked_at_unix: i64,
    reason: &str,
) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE peers SET revoked_at_unix = ?2, revoke_reason = ?3
         WHERE identity_id = ?1 AND revoked_at_unix IS NULL",
        params![identity_id, revoked_at_unix, reason],
    )?;
    Ok(changed > 0)
}

pub fn insert_peer_role(conn: &Connection, row: &PeerRoleRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO peer_roles(identity_id, role, revoked_at_unix, revoke_reason, added_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            row.identity_id,
            row.role.as_str(),
            row.revoked_at_unix,
            row.revoke_reason,
            row.added_at_unix
        ],
    )?;
    Ok(())
}

/// Every role of a peer, or of all peers if `identity_id` is `None`, revoked ones included.
pub fn list_peer_roles(
    conn: &Connection,
    identity_id: Option<&str>,
) -> Result<Vec<PeerRoleRow>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT identity_id, role, revoked_at_unix, revoke_reason, added_at_unix FROM peer_roles
         WHERE ?1 IS NULL OR identity_id = ?1 ORDER BY identity_id, role",
    )?;
    let rows = statement.query_map([identity_id], |row| {
        let role: String = row.get(1)?;
        Ok(PeerRoleRow {
            identity_id: row.get(0)?,
            role: PeerRole::parse(&role).ok_or_else(|| bad_column(1, "role"))?,
            revoked_at_unix: row.get(2)?,
            revoke_reason: row.get(3)?,
            added_at_unix: row.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Does the peer hold this role now: role and peer present and neither revoked?
pub fn peer_has_role(
    conn: &Connection,
    identity_id: &str,
    role: PeerRole,
) -> Result<bool, StorageError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM peer_roles r JOIN peers p USING (identity_id)
             WHERE r.identity_id = ?1 AND r.role = ?2
               AND r.revoked_at_unix IS NULL AND p.revoked_at_unix IS NULL)",
        [identity_id, role.as_str()],
        |row| row.get(0),
    )?)
}

/// Revoke one role for ever. `false` as in [`revoke_trust_issuer`].
pub fn revoke_peer_role(
    conn: &Connection,
    identity_id: &str,
    role: PeerRole,
    revoked_at_unix: i64,
    reason: &str,
) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE peer_roles SET revoked_at_unix = ?3, revoke_reason = ?4
         WHERE identity_id = ?1 AND role = ?2 AND revoked_at_unix IS NULL",
        params![identity_id, role.as_str(), revoked_at_unix, reason],
    )?;
    Ok(changed > 0)
}

// ---------------------------------------------------------------------------
// crypto policy
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TighteningRow {
    /// The ledger event that recorded it.
    pub event_seq: u64,
    pub tightening: Tightening,
    pub created_at_unix: i64,
}

pub fn insert_tightening(conn: &Connection, row: &TighteningRow) -> Result<(), StorageError> {
    let status = serde_json::to_value(row.tightening.status)
        .map_err(|e| StorageError::corrupt(format!("policy status: {e}")))?;
    conn.execute(
        "INSERT INTO crypto_policy_tightening(event_seq, suite, purpose, status, created_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            row.event_seq as i64,
            row.tightening.suite.id(),
            row.tightening.purpose.map(Purpose::name),
            status.as_str(),
            row.created_at_unix
        ],
    )?;
    Ok(())
}

/// In ledger order.
pub fn list_tightenings(conn: &Connection) -> Result<Vec<TighteningRow>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT event_seq, suite, purpose, status, created_at_unix FROM crypto_policy_tightening
         ORDER BY event_seq",
    )?;
    let rows = statement.query_map([], |row| {
        let suite: String = row.get(1)?;
        let purpose: Option<String> = row.get(2)?;
        let status: String = row.get(3)?;
        // An unreadable purpose must not turn into "every purpose", nor be skipped.
        let purpose = purpose
            .map(|name| Purpose::from_name(&name).ok_or_else(|| bad_column(2, "purpose")))
            .transpose()?;
        Ok(TighteningRow {
            event_seq: row.get::<_, i64>(0)? as u64,
            tightening: Tightening {
                suite: Suite::from_id(&suite).map_err(|_| bad_column(1, "suite"))?,
                purpose,
                status: serde_json::from_value::<Status>(status.into())
                    .map_err(|_| bad_column(3, "status"))?,
            },
            created_at_unix: row.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The built-in policy with every stored tightening.
pub fn effective_policy(conn: &Connection) -> Result<Policy, StorageError> {
    let rows = list_tightenings(conn)?;
    Ok(Policy::with_tightenings(
        rows.iter().map(|row| &row.tightening),
    ))
}

// ---------------------------------------------------------------------------
// ledger checkpoints
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerCheckpointRow {
    /// The event that holds the checkpoint, always `covered_seq` + 1.
    pub event_seq: u64,
    pub covered_seq: u64,
    pub head_hash: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub canonical_json: String,
    pub created_at_unix: i64,
}

pub fn insert_ledger_checkpoint(
    conn: &Connection,
    row: &LedgerCheckpointRow,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO ledger_checkpoints(event_seq, covered_seq, head_hash, key_epoch, key_id,
             canonical_json, created_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.event_seq as i64,
            row.covered_seq as i64,
            row.head_hash,
            row.key_epoch,
            row.key_id,
            row.canonical_json,
            row.created_at_unix
        ],
    )?;
    Ok(())
}

/// In ledger order; the last one is the newest.
pub fn list_ledger_checkpoints(
    conn: &Connection,
) -> Result<Vec<LedgerCheckpointRow>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT event_seq, covered_seq, head_hash, key_epoch, key_id, canonical_json,
                created_at_unix
         FROM ledger_checkpoints ORDER BY event_seq",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(LedgerCheckpointRow {
            event_seq: row.get::<_, i64>(0)? as u64,
            covered_seq: row.get::<_, i64>(1)? as u64,
            head_hash: row.get(2)?,
            key_epoch: row.get(3)?,
            key_id: row.get(4)?,
            canonical_json: row.get(5)?,
            created_at_unix: row.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// ---------------------------------------------------------------------------
// interop bindings
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteropBindingRow {
    pub identity_id: String,
    /// `device` or `issuer`.
    pub role: String,
    pub wr_key_id: String,
    /// Epoch of the identity key that signed it.
    pub key_epoch: u32,
    pub canonical_json: String,
    pub stored_at_unix: i64,
}

/// Store a binding. The caller first checks [`wr_key_owner`].
pub fn insert_interop_binding(
    conn: &Connection,
    row: &InteropBindingRow,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO interop_bindings(identity_id, role, wr_key_id, key_epoch, canonical_json,
             stored_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            row.identity_id,
            row.role,
            row.wr_key_id,
            row.key_epoch,
            row.canonical_json,
            row.stored_at_unix
        ],
    )?;
    Ok(())
}

/// The bindings of an identity, by (role, WR key id, epoch).
pub fn list_interop_bindings(
    conn: &Connection,
    identity_id: &str,
) -> Result<Vec<InteropBindingRow>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT identity_id, role, wr_key_id, key_epoch, canonical_json, stored_at_unix
         FROM interop_bindings WHERE identity_id = ?1 ORDER BY role, wr_key_id, key_epoch",
    )?;
    let rows = statement.query_map([identity_id], |row| {
        Ok(InteropBindingRow {
            identity_id: row.get(0)?,
            role: row.get(1)?,
            wr_key_id: row.get(2)?,
            key_epoch: row.get(3)?,
            canonical_json: row.get(4)?,
            stored_at_unix: row.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The identity a WR key is bound to. A binding to another one is `KW-8004`.
pub fn wr_key_owner(conn: &Connection, wr_key_id: &str) -> Result<Option<String>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT identity_id FROM interop_bindings WHERE wr_key_id = ?1 LIMIT 1",
            [wr_key_id],
            |row| row.get(0),
        )
        .optional()?)
}
