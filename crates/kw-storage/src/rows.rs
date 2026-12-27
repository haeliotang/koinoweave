// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Typed persistence rows and CRUD.
//!
//! All functions take a `&rusqlite::Connection`, so they compose inside
//! [`Storage::transaction`](crate::Storage::transaction) (a `&Transaction`
//! dereferences to `&Connection`). The storage layer does not know domain state
//! machines; it stores rows and enforces uniqueness constraints.

use crate::StorageError;
use kw_crypto::Purpose;
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

/// A column with a JSON list of strings.
pub(crate) fn json_list(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Vec<String>> {
    let text: String = row.get(column)?;
    serde_json::from_str(&text)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(column, Type::Text, Box::new(e)))
}

pub(crate) fn json_text(list: &[String]) -> Result<String, StorageError> {
    serde_json::to_string(list).map_err(|e| StorageError::corrupt(format!("string list: {e}")))
}

/// A set of purposes as text: names in order, separated by commas. Names contain no comma.
pub fn purposes_text(purposes: &[Purpose]) -> String {
    let mut names: Vec<&str> = purposes.iter().map(|purpose| purpose.name()).collect();
    names.sort_unstable();
    names.dedup();
    names.join(",")
}

// ---------------------------------------------------------------------------
// meta
// ---------------------------------------------------------------------------

pub fn meta_get(conn: &Connection, key: &str) -> Result<Option<String>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn meta_set(conn: &Connection, key: &str, value: &str) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn meta_require(conn: &Connection, key: &str) -> Result<String, StorageError> {
    meta_get(conn, key)?.ok_or_else(|| StorageError::corrupt(format!("missing meta key `{key}`")))
}

// ---------------------------------------------------------------------------
// events
// ---------------------------------------------------------------------------

/// Append an event to the hash chain. Every call adds one event, also for content that was
/// recorded before: whether an operation may run twice is decided by its own key, before this.
/// If another connection took the position meanwhile, the insert fails and the transaction must
/// roll back.
pub fn append_event(
    conn: &Connection,
    kind: &str,
    payload_json: &str,
    created_at_unix: i64,
) -> Result<kw_ledger::EventRecord, StorageError> {
    let head = last_event(conn)?;
    let record = kw_ledger::next_event(head.as_ref(), kind, payload_json, created_at_unix);
    conn.execute(
        "INSERT INTO events(seq, event_id, prev_hash, kind, payload_json, created_at_unix, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            record.seq as i64,
            record.event_id,
            record.prev_hash,
            record.kind,
            record.payload_json,
            record.created_at_unix,
            record.hash
        ],
    )?;
    Ok(record)
}

pub fn last_event(conn: &Connection) -> Result<Option<kw_ledger::EventRecord>, StorageError> {
    let row = conn
        .query_row(
            "SELECT seq, event_id, prev_hash, kind, payload_json, created_at_unix, hash
             FROM events ORDER BY seq DESC LIMIT 1",
            [],
            map_event,
        )
        .optional()?;
    Ok(row)
}

/// The hash of event `seq`, for comparing a ledger checkpoint.
pub fn event_hash_at(conn: &Connection, seq: u64) -> Result<Option<String>, StorageError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    Ok(conn
        .query_row("SELECT hash FROM events WHERE seq = ?1", [seq], |row| {
            row.get(0)
        })
        .optional()?)
}

pub fn list_events(conn: &Connection) -> Result<Vec<kw_ledger::EventRecord>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT seq, event_id, prev_hash, kind, payload_json, created_at_unix, hash
         FROM events ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([], map_event)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn event_count(conn: &Connection) -> Result<u64, StorageError> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
    Ok(count as u64)
}

pub fn verify_event_chain(conn: &Connection) -> Result<(), StorageError> {
    let events = list_events(conn)?;
    kw_ledger::verify_chain(&events).map_err(StorageError::from)
}

fn map_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<kw_ledger::EventRecord> {
    Ok(kw_ledger::EventRecord {
        seq: row.get::<_, i64>(0)? as u64,
        event_id: row.get(1)?,
        prev_hash: row.get(2)?,
        kind: row.get(3)?,
        payload_json: row.get(4)?,
        created_at_unix: row.get(5)?,
        hash: row.get(6)?,
    })
}

// ---------------------------------------------------------------------------
// capabilities
// ---------------------------------------------------------------------------

/// Whether the authorization behind a capability stands. Separate from its `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityState {
    Active,
    /// Not usable now; may become ACTIVE again.
    Suspended,
    /// Final.
    Revoked,
}

impl AuthorityState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Suspended => "SUSPENDED",
            Self::Revoked => "REVOKED",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Active, Self::Suspended, Self::Revoked]
            .into_iter()
            .find(|state| state.as_str() == text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRow {
    pub envelope_id: String,
    pub content_digest: String,
    pub issuer_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub suite: String,
    pub assurance: String,
    pub policy_digest: String,
    pub protocol_version: String,
    pub action: String,
    pub resource_class: String,
    pub unit: String,
    pub maximum_quantity: u64,
    pub maximum_offline_uses: u32,
    pub minimum_witnesses: u32,
    pub allow_pending_review: bool,
    pub time_policy: String,
    pub not_before_unix: i64,
    pub expires_at_unix: i64,
    pub status: String,
    pub authority_state: AuthorityState,
    pub canonical_json: String,
    pub imported_at_unix: i64,
    /// When a signing key was first accepted for it; `None` while that is undecided.
    pub accepted_at_unix: Option<i64>,
    pub local_uses: u32,
    pub local_executed_quantity: u64,
    pub conflict_flag: bool,
}

const CAPABILITY_COLUMNS: &str = "envelope_id, content_digest, issuer_id, key_epoch, key_id, suite, assurance, policy_digest, \
     protocol_version, action, resource_class, unit, maximum_quantity, maximum_offline_uses, \
     minimum_witnesses, allow_pending_review, time_policy, not_before_unix, expires_at_unix, \
     status, authority_state, canonical_json, imported_at_unix, accepted_at_unix, local_uses, \
     local_executed_quantity, conflict_flag";

pub fn insert_capability(conn: &Connection, row: &CapabilityRow) -> Result<(), StorageError> {
    conn.execute(
        &format!(
            "INSERT INTO capabilities({CAPABILITY_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)"
        ),
        params![
            row.envelope_id,
            row.content_digest,
            row.issuer_id,
            row.key_epoch,
            row.key_id,
            row.suite,
            row.assurance,
            row.policy_digest,
            row.protocol_version,
            row.action,
            row.resource_class,
            row.unit,
            row.maximum_quantity as i64,
            row.maximum_offline_uses,
            row.minimum_witnesses,
            row.allow_pending_review,
            row.time_policy,
            row.not_before_unix,
            row.expires_at_unix,
            row.status,
            row.authority_state.as_str(),
            row.canonical_json,
            row.imported_at_unix,
            row.accepted_at_unix,
            row.local_uses,
            row.local_executed_quantity as i64,
            row.conflict_flag
        ],
    )?;
    Ok(())
}

/// Another issuer may have used the same `envelope_id`.
pub fn get_capability_by_envelope_id(
    conn: &Connection,
    issuer_id: &str,
    envelope_id: &str,
) -> Result<Option<CapabilityRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {CAPABILITY_COLUMNS} FROM capabilities
                 WHERE issuer_id = ?1 AND envelope_id = ?2"
            ),
            params![issuer_id, envelope_id],
            map_capability,
        )
        .optional()?)
}

pub fn get_capability_by_digest(
    conn: &Connection,
    content_digest: &str,
) -> Result<Option<CapabilityRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!("SELECT {CAPABILITY_COLUMNS} FROM capabilities WHERE content_digest = ?1"),
            params![content_digest],
            map_capability,
        )
        .optional()?)
}

pub fn list_capabilities(conn: &Connection) -> Result<Vec<CapabilityRow>, StorageError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CAPABILITY_COLUMNS} FROM capabilities ORDER BY content_digest"
    ))?;
    let rows = stmt.query_map([], map_capability)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Set the authority state. `false` if the row has this state already, or is REVOKED: that is
/// final, whatever is computed later.
pub fn update_capability_authority(
    conn: &Connection,
    content_digest: &str,
    state: AuthorityState,
) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE capabilities SET authority_state = ?2
         WHERE content_digest = ?1 AND authority_state NOT IN (?2, 'REVOKED')",
        params![content_digest, state.as_str()],
    )?;
    if changed == 0 && get_capability_by_digest(conn, content_digest)?.is_none() {
        return Err(StorageError::corrupt(format!(
            "capability {content_digest} not found for authority update"
        )));
    }
    Ok(changed > 0)
}

/// Record the first acceptance. `false` if there was one before; its time stays.
pub fn mark_capability_accepted(
    conn: &Connection,
    content_digest: &str,
    accepted_at_unix: i64,
) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE capabilities SET accepted_at_unix = ?2
         WHERE content_digest = ?1 AND accepted_at_unix IS NULL",
        params![content_digest, accepted_at_unix],
    )?;
    Ok(changed > 0)
}

pub fn update_capability_status(
    conn: &Connection,
    content_digest: &str,
    status: &str,
) -> Result<(), StorageError> {
    let changed = conn.execute(
        "UPDATE capabilities SET status = ?2 WHERE content_digest = ?1",
        params![content_digest, status],
    )?;
    if changed == 0 {
        return Err(StorageError::corrupt(format!(
            "capability {content_digest} not found for status update"
        )));
    }
    Ok(())
}

pub fn update_capability_usage(
    conn: &Connection,
    content_digest: &str,
    local_uses: u32,
    local_executed_quantity: u64,
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE capabilities SET local_uses = ?2, local_executed_quantity = ?3
         WHERE content_digest = ?1",
        params![
            content_digest,
            local_uses as i64,
            local_executed_quantity as i64
        ],
    )?;
    Ok(())
}

pub fn set_capability_conflict(
    conn: &Connection,
    content_digest: &str,
    conflict: bool,
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE capabilities SET conflict_flag = ?2 WHERE content_digest = ?1",
        params![content_digest, conflict as i64],
    )?;
    Ok(())
}

fn map_capability(row: &rusqlite::Row<'_>) -> rusqlite::Result<CapabilityRow> {
    let authority: String = row.get(20)?;
    let authority_state = AuthorityState::parse(&authority).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            20,
            Type::Text,
            format!("authority_state `{authority}`").into(),
        )
    })?;
    Ok(CapabilityRow {
        envelope_id: row.get(0)?,
        content_digest: row.get(1)?,
        issuer_id: row.get(2)?,
        key_epoch: row.get(3)?,
        key_id: row.get(4)?,
        suite: row.get(5)?,
        assurance: row.get(6)?,
        policy_digest: row.get(7)?,
        protocol_version: row.get(8)?,
        action: row.get(9)?,
        resource_class: row.get(10)?,
        unit: row.get(11)?,
        maximum_quantity: row.get::<_, i64>(12)? as u64,
        maximum_offline_uses: row.get(13)?,
        minimum_witnesses: row.get(14)?,
        allow_pending_review: row.get(15)?,
        time_policy: row.get(16)?,
        not_before_unix: row.get(17)?,
        expires_at_unix: row.get(18)?,
        status: row.get(19)?,
        authority_state,
        canonical_json: row.get(21)?,
        imported_at_unix: row.get(22)?,
        accepted_at_unix: row.get(23)?,
        local_uses: row.get(24)?,
        local_executed_quantity: row.get::<_, i64>(25)? as u64,
        conflict_flag: row.get(26)?,
    })
}

// ---------------------------------------------------------------------------
// stock and reservations
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StockRow {
    pub item_id: String,
    pub resource_class: String,
    pub unit: String,
    pub total: u64,
    pub reserved: u64,
    pub delivered: u64,
    pub registered_at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRow {
    pub reservation_id: String,
    pub item_id: String,
    pub capability_digest: String,
    pub quantity: u64,
    pub purpose: String,
    pub status: String,
    pub created_at_unix: i64,
}

pub fn load_stock(conn: &Connection) -> Result<Vec<StockRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT item_id, resource_class, unit, total, reserved, delivered, registered_at_unix
         FROM stock ORDER BY item_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(StockRow {
            item_id: row.get(0)?,
            resource_class: row.get(1)?,
            unit: row.get(2)?,
            total: row.get::<_, i64>(3)? as u64,
            reserved: row.get::<_, i64>(4)? as u64,
            delivered: row.get::<_, i64>(5)? as u64,
            registered_at_unix: row.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn load_reservations(conn: &Connection) -> Result<Vec<ReservationRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT reservation_id, item_id, capability_digest, quantity, purpose, status, created_at_unix
         FROM reservations ORDER BY reservation_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(ReservationRow {
            reservation_id: row.get(0)?,
            item_id: row.get(1)?,
            capability_digest: row.get(2)?,
            quantity: row.get::<_, i64>(3)? as u64,
            purpose: row.get(4)?,
            status: row.get(5)?,
            created_at_unix: row.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Make the complete allocation projection equal to these rows. Only
/// rows that differ are written: a device keeps every reservation, and one delivery changes one.
pub fn replace_allocation(
    conn: &Connection,
    stock: &[StockRow],
    reservations: &[ReservationRow],
) -> Result<(), StorageError> {
    let before: BTreeMap<String, StockRow> = load_stock(conn)?
        .into_iter()
        .map(|row| (row.item_id.clone(), row))
        .collect();
    let mut gone: BTreeSet<&String> = before.keys().collect();
    for row in stock {
        gone.remove(&row.item_id);
        if before.get(&row.item_id) == Some(row) {
            continue;
        }
        conn.execute(
            "INSERT OR REPLACE INTO stock(item_id, resource_class, unit, total, reserved, delivered,
                 registered_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.item_id,
                row.resource_class,
                row.unit,
                row.total as i64,
                row.reserved as i64,
                row.delivered as i64,
                row.registered_at_unix
            ],
        )?;
    }
    for item_id in gone {
        conn.execute("DELETE FROM stock WHERE item_id = ?1", [item_id])?;
    }

    let before: BTreeMap<String, ReservationRow> = load_reservations(conn)?
        .into_iter()
        .map(|row| (row.reservation_id.clone(), row))
        .collect();
    let mut gone: BTreeSet<&String> = before.keys().collect();
    for row in reservations {
        gone.remove(&row.reservation_id);
        if before.get(&row.reservation_id) == Some(row) {
            continue;
        }
        conn.execute(
            "INSERT OR REPLACE INTO reservations(reservation_id, item_id, capability_digest,
                 quantity, purpose, status, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.reservation_id,
                row.item_id,
                row.capability_digest,
                row.quantity as i64,
                row.purpose,
                row.status,
                row.created_at_unix
            ],
        )?;
    }
    for reservation_id in gone {
        conn.execute(
            "DELETE FROM reservations WHERE reservation_id = ?1",
            [reservation_id],
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// delivery proposals
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalRow {
    pub proposal_id: String,
    pub capability_digest: String,
    pub item_id: String,
    pub quantity: u64,
    pub reservation_id: String,
    pub receipt_id: String,
    pub operation_id: String,
    pub receipt_draft_json: String,
    pub status: String,
    pub created_at_unix: i64,
}

pub fn insert_proposal(conn: &Connection, row: &ProposalRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO proposals(proposal_id, capability_digest, item_id, quantity, reservation_id,
             receipt_id, operation_id, receipt_draft_json, status, created_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            row.proposal_id,
            row.capability_digest,
            row.item_id,
            row.quantity as i64,
            row.reservation_id,
            row.receipt_id,
            row.operation_id,
            row.receipt_draft_json,
            row.status,
            row.created_at_unix
        ],
    )?;
    Ok(())
}

pub fn get_proposal(
    conn: &Connection,
    proposal_id: &str,
) -> Result<Option<ProposalRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT proposal_id, capability_digest, item_id, quantity, reservation_id, receipt_id,
                    operation_id, receipt_draft_json, status, created_at_unix
             FROM proposals WHERE proposal_id = ?1",
            params![proposal_id],
            map_proposal,
        )
        .optional()?)
}

pub fn list_proposals(conn: &Connection) -> Result<Vec<ProposalRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT proposal_id, capability_digest, item_id, quantity, reservation_id, receipt_id,
                operation_id, receipt_draft_json, status, created_at_unix
         FROM proposals ORDER BY proposal_id",
    )?;
    let rows = stmt.query_map([], map_proposal)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn update_proposal_status(
    conn: &Connection,
    proposal_id: &str,
    status: &str,
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE proposals SET status = ?2 WHERE proposal_id = ?1",
        params![proposal_id, status],
    )?;
    Ok(())
}

fn map_proposal(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProposalRow> {
    Ok(ProposalRow {
        proposal_id: row.get(0)?,
        capability_digest: row.get(1)?,
        item_id: row.get(2)?,
        quantity: row.get::<_, i64>(3)? as u64,
        reservation_id: row.get(4)?,
        receipt_id: row.get(5)?,
        operation_id: row.get(6)?,
        receipt_draft_json: row.get(7)?,
        status: row.get(8)?,
        created_at_unix: row.get(9)?,
    })
}

// ---------------------------------------------------------------------------
// receipts
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRow {
    pub receipt_id: String,
    pub receipt_digest: String,
    pub capability_digest: String,
    pub operation_id: String,
    pub quantity: u64,
    pub resource_class: String,
    pub unit: String,
    pub executor_identity_id: String,
    pub executor_key_epoch: u32,
    pub executor_key_id: String,
    /// The executor's claim of when it signed.
    pub signed_at_unix: i64,
    pub executed_at_unix: i64,
    pub time_confidence: String,
    pub execution_status: String,
    pub witness_count: u32,
    /// Fixed at ingestion. Reconciliation computes its own number.
    pub verified_witness_count: u32,
    pub canonical_json: String,
    pub origin: String,
    pub received_at_unix: i64,
}

const RECEIPT_COLUMNS: &str = "receipt_id, receipt_digest, capability_digest, operation_id, quantity, resource_class, unit, \
     executor_identity_id, executor_key_epoch, executor_key_id, signed_at_unix, \
     executed_at_unix, time_confidence, execution_status, witness_count, \
     verified_witness_count, canonical_json, origin, received_at_unix";

/// Insert a receipt if its digest is not present. Returns `true` when a new row
/// was inserted and `false` for an idempotent duplicate. Another receipt of the same executor
/// with the same `receipt_id` is an error, never a duplicate.
pub fn insert_receipt(conn: &Connection, row: &ReceiptRow) -> Result<bool, StorageError> {
    if get_receipt_by_digest(conn, &row.receipt_digest)?.is_some() {
        return Ok(false);
    }
    conn.execute(
        &format!(
            "INSERT INTO receipts({RECEIPT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19)"
        ),
        params![
            row.receipt_id,
            row.receipt_digest,
            row.capability_digest,
            row.operation_id,
            row.quantity as i64,
            row.resource_class,
            row.unit,
            row.executor_identity_id,
            row.executor_key_epoch,
            row.executor_key_id,
            row.signed_at_unix,
            row.executed_at_unix,
            row.time_confidence,
            row.execution_status,
            row.witness_count,
            row.verified_witness_count,
            row.canonical_json,
            row.origin,
            row.received_at_unix
        ],
    )?;
    Ok(true)
}

pub fn get_receipt_by_digest(
    conn: &Connection,
    receipt_digest: &str,
) -> Result<Option<ReceiptRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!("SELECT {RECEIPT_COLUMNS} FROM receipts WHERE receipt_digest = ?1"),
            params![receipt_digest],
            map_receipt,
        )
        .optional()?)
}

/// Another executor may have used the same `receipt_id`.
pub fn get_receipt_by_id(
    conn: &Connection,
    executor_identity_id: &str,
    receipt_id: &str,
) -> Result<Option<ReceiptRow>, StorageError> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {RECEIPT_COLUMNS} FROM receipts
                 WHERE executor_identity_id = ?1 AND receipt_id = ?2"
            ),
            params![executor_identity_id, receipt_id],
            map_receipt,
        )
        .optional()?)
}

pub fn list_receipts(conn: &Connection) -> Result<Vec<ReceiptRow>, StorageError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {RECEIPT_COLUMNS} FROM receipts ORDER BY receipt_digest"
    ))?;
    let rows = stmt.query_map([], map_receipt)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn find_receipts_by_operation(
    conn: &Connection,
    capability_digest: &str,
    operation_id: &str,
) -> Result<Vec<ReceiptRow>, StorageError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {RECEIPT_COLUMNS} FROM receipts
         WHERE capability_digest = ?1 AND operation_id = ?2"
    ))?;
    let rows = stmt.query_map(params![capability_digest, operation_id], map_receipt)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn map_receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReceiptRow> {
    Ok(ReceiptRow {
        receipt_id: row.get(0)?,
        receipt_digest: row.get(1)?,
        capability_digest: row.get(2)?,
        operation_id: row.get(3)?,
        quantity: row.get::<_, i64>(4)? as u64,
        resource_class: row.get(5)?,
        unit: row.get(6)?,
        executor_identity_id: row.get(7)?,
        executor_key_epoch: row.get(8)?,
        executor_key_id: row.get(9)?,
        signed_at_unix: row.get(10)?,
        executed_at_unix: row.get(11)?,
        time_confidence: row.get(12)?,
        execution_status: row.get(13)?,
        witness_count: row.get(14)?,
        verified_witness_count: row.get(15)?,
        canonical_json: row.get(16)?,
        origin: row.get(17)?,
        received_at_unix: row.get(18)?,
    })
}

/// A receipt that a pinned identity signed and that was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedReceiptRow {
    pub receipt_digest: String,
    pub error_code: String,
    /// The capability that the receipt names, known here or not.
    pub capability_digest: String,
    pub executor_identity_id: String,
    pub receipt_id: String,
    pub quantity: u64,
    /// The event with the signed receipt.
    pub event_seq: u64,
}

pub fn insert_refused_receipt(
    conn: &Connection,
    row: &RefusedReceiptRow,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO refused_receipts(receipt_digest, error_code, capability_digest,
             executor_identity_id, receipt_id, quantity, event_seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.receipt_digest,
            row.error_code,
            row.capability_digest,
            row.executor_identity_id,
            row.receipt_id,
            row.quantity as i64,
            row.event_seq as i64
        ],
    )?;
    Ok(())
}

/// Was this receipt refused for this reason before?
pub fn is_receipt_refused(
    conn: &Connection,
    receipt_digest: &str,
    error_code: &str,
) -> Result<bool, StorageError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM refused_receipts
             WHERE receipt_digest = ?1 AND error_code = ?2)",
        params![receipt_digest, error_code],
        |row| row.get(0),
    )?)
}

/// By digest and code.
pub fn list_refused_receipts(conn: &Connection) -> Result<Vec<RefusedReceiptRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT receipt_digest, error_code, capability_digest, executor_identity_id, receipt_id,
                quantity, event_seq FROM refused_receipts ORDER BY receipt_digest, error_code",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(RefusedReceiptRow {
            receipt_digest: row.get(0)?,
            error_code: row.get(1)?,
            capability_digest: row.get(2)?,
            executor_identity_id: row.get(3)?,
            receipt_id: row.get(4)?,
            quantity: row.get::<_, i64>(5)? as u64,
            event_seq: row.get::<_, i64>(6)? as u64,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

// ---------------------------------------------------------------------------
// conflicts and reconciliation runs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictRow {
    pub conflict_id: String,
    pub capability_id: String,
    pub capability_digest: String,
    pub kind: String,
    pub severity: String,
    pub detail_json: String,
    pub detected_at_unix: i64,
}

pub fn insert_conflict(conn: &Connection, row: &ConflictRow) -> Result<bool, StorageError> {
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO conflicts(conflict_id, capability_id, capability_digest, kind,
             severity, detail_json, detected_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.conflict_id,
            row.capability_id,
            row.capability_digest,
            row.kind,
            row.severity,
            row.detail_json,
            row.detected_at_unix
        ],
    )?;
    Ok(inserted > 0)
}

pub fn clear_conflicts(conn: &Connection) -> Result<(), StorageError> {
    conn.execute("DELETE FROM conflicts", [])?;
    Ok(())
}

pub fn list_conflicts(conn: &Connection) -> Result<Vec<ConflictRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT conflict_id, capability_id, capability_digest, kind, severity, detail_json,
                detected_at_unix FROM conflicts ORDER BY conflict_id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(ConflictRow {
            conflict_id: row.get(0)?,
            capability_id: row.get(1)?,
            capability_digest: row.get(2)?,
            kind: row.get(3)?,
            severity: row.get(4)?,
            detail_json: row.get(5)?,
            detected_at_unix: row.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationRunRow {
    pub run_id: String,
    pub digest: String,
    pub generated_at_unix: i64,
    pub report_json: String,
    pub created_at_unix: i64,
}

pub fn insert_reconciliation_run(
    conn: &Connection,
    row: &ReconciliationRunRow,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO reconciliation_runs(run_id, digest, generated_at_unix, report_json, created_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            row.run_id,
            row.digest,
            row.generated_at_unix,
            row.report_json,
            row.created_at_unix
        ],
    )?;
    Ok(())
}

pub fn latest_reconciliation_run(
    conn: &Connection,
) -> Result<Option<ReconciliationRunRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT run_id, digest, generated_at_unix, report_json, created_at_unix
             FROM reconciliation_runs ORDER BY created_at_unix DESC, run_id DESC LIMIT 1",
            [],
            |row| {
                Ok(ReconciliationRunRow {
                    run_id: row.get(0)?,
                    digest: row.get(1)?,
                    generated_at_unix: row.get(2)?,
                    report_json: row.get(3)?,
                    created_at_unix: row.get(4)?,
                })
            },
        )
        .optional()?)
}

// ---------------------------------------------------------------------------
// outbox
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxRow {
    pub outbox_id: String,
    pub kind: String,
    pub payload_json: String,
    pub created_at_unix: i64,
    pub attempts: u32,
    pub delivered_at_unix: Option<i64>,
}

pub fn enqueue_outbox(conn: &Connection, row: &OutboxRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT OR IGNORE INTO outbox(outbox_id, kind, payload_json, created_at_unix, attempts,
             delivered_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            row.outbox_id,
            row.kind,
            row.payload_json,
            row.created_at_unix,
            row.attempts as i64,
            row.delivered_at_unix
        ],
    )?;
    Ok(())
}

pub fn pending_outbox(conn: &Connection, limit: u32) -> Result<Vec<OutboxRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT outbox_id, kind, payload_json, created_at_unix, attempts, delivered_at_unix
         FROM outbox WHERE delivered_at_unix IS NULL ORDER BY created_at_unix ASC, outbox_id ASC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], map_outbox)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn mark_outbox_attempt(conn: &Connection, outbox_id: &str) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE outbox SET attempts = attempts + 1 WHERE outbox_id = ?1",
        params![outbox_id],
    )?;
    Ok(())
}

pub fn mark_outbox_delivered(
    conn: &Connection,
    outbox_id: &str,
    delivered_at_unix: i64,
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE outbox SET delivered_at_unix = ?2 WHERE outbox_id = ?1",
        params![outbox_id, delivered_at_unix],
    )?;
    Ok(())
}

pub fn outbox_pending_count(conn: &Connection) -> Result<u64, StorageError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM outbox WHERE delivered_at_unix IS NULL",
        [],
        |row| row.get(0),
    )?;
    Ok(count as u64)
}

fn map_outbox(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxRow> {
    Ok(OutboxRow {
        outbox_id: row.get(0)?,
        kind: row.get(1)?,
        payload_json: row.get(2)?,
        created_at_unix: row.get(3)?,
        attempts: row.get::<_, i64>(4)? as u32,
        delivered_at_unix: row.get(5)?,
    })
}

// ---------------------------------------------------------------------------
// time anchors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeAnchorRow {
    pub anchor_id: i64,
    pub source: String,
    pub anchored_at_unix: i64,
    pub uncertainty_seconds: i64,
    pub recorded_at_unix: i64,
}

pub fn insert_time_anchor(conn: &Connection, row: &TimeAnchorRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO time_anchors(source, anchored_at_unix, uncertainty_seconds, recorded_at_unix)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            row.source,
            row.anchored_at_unix,
            row.uncertainty_seconds,
            row.recorded_at_unix
        ],
    )?;
    Ok(())
}

fn map_time_anchor(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimeAnchorRow> {
    Ok(TimeAnchorRow {
        anchor_id: row.get(0)?,
        source: row.get(1)?,
        anchored_at_unix: row.get(2)?,
        uncertainty_seconds: row.get(3)?,
        recorded_at_unix: row.get(4)?,
    })
}

pub fn latest_time_anchor(conn: &Connection) -> Result<Option<TimeAnchorRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT anchor_id, source, anchored_at_unix, uncertainty_seconds, recorded_at_unix
             FROM time_anchors ORDER BY anchor_id DESC LIMIT 1",
            [],
            map_time_anchor,
        )
        .optional()?)
}

/// All anchors, oldest first.
pub fn list_time_anchors(conn: &Connection) -> Result<Vec<TimeAnchorRow>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT anchor_id, source, anchored_at_unix, uncertainty_seconds, recorded_at_unix
         FROM time_anchors ORDER BY anchor_id",
    )?;
    let rows = statement.query_map([], map_time_anchor)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// ---------------------------------------------------------------------------
// allocation snapshot helpers used by replay/digest code
// ---------------------------------------------------------------------------

/// Human-readable count of each table, used in status output and replay reports.
pub fn table_counts(conn: &Connection) -> Result<BTreeMap<String, u64>, StorageError> {
    let tables = [
        "events",
        "capabilities",
        "stock",
        "reservations",
        "proposals",
        "receipts",
        "refused_receipts",
        "conflicts",
        "reconciliation_runs",
        "outbox",
        "time_anchors",
        "identities",
        "identity_records",
        "trust_issuers",
        "peers",
        "crypto_policy_tightening",
        "ledger_checkpoints",
        "interop_bindings",
    ];
    let mut counts = BTreeMap::new();
    for table in tables {
        let count: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        counts.insert(table.to_owned(), count as u64);
    }
    Ok(counts)
}

// ---------------------------------------------------------------------------
// weave-record/1 export state and persistent salts
// ---------------------------------------------------------------------------

/// Persisted per-origin, per-scope export-chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeaveExportState {
    pub origin_instance: String,
    pub scope: String,
    pub epoch: i64,
    pub last_manifest_digest: String,
    pub last_manifest_canonical: String,
    pub pending_manifest_digest: Option<String>,
    pub pending_manifest_canonical: Option<String>,
    pub pending_path: Option<String>,
    pub pending_temp_path: Option<String>,
    pub history_count: i64,
}

pub fn weave_salt_get(
    conn: &Connection,
    origin_instance: &str,
    record_kind: &str,
    record_id: &str,
) -> Result<Option<String>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT salt FROM weave_record_salts
             WHERE origin_instance = ?1 AND record_kind = ?2 AND record_id = ?3",
            params![origin_instance, record_kind, record_id],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn weave_salt_put(
    conn: &Connection,
    origin_instance: &str,
    record_kind: &str,
    record_id: &str,
    salt: &str,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO weave_record_salts(origin_instance, record_kind, record_id, salt)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(origin_instance, record_kind, record_id) DO NOTHING",
        params![origin_instance, record_kind, record_id, salt],
    )?;
    Ok(())
}

pub fn weave_export_state_get(
    conn: &Connection,
    origin_instance: &str,
    scope: &str,
) -> Result<Option<WeaveExportState>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT origin_instance, scope, epoch, last_manifest_digest,
                    last_manifest_canonical, pending_manifest_digest,
                    pending_manifest_canonical, pending_path, pending_temp_path,
                    history_count
             FROM weave_export_chain
             WHERE origin_instance = ?1 AND scope = ?2
             ORDER BY epoch DESC LIMIT 1",
            params![origin_instance, scope],
            |row| {
                Ok(WeaveExportState {
                    origin_instance: row.get(0)?,
                    scope: row.get(1)?,
                    epoch: row.get(2)?,
                    last_manifest_digest: row.get(3)?,
                    last_manifest_canonical: row.get(4)?,
                    pending_manifest_digest: row.get(5)?,
                    pending_manifest_canonical: row.get(6)?,
                    pending_path: row.get(7)?,
                    pending_temp_path: row.get(8)?,
                    history_count: row.get(9)?,
                })
            },
        )
        .optional()?)
}

pub fn weave_export_state_put(
    conn: &Connection,
    state: &WeaveExportState,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO weave_export_chain(
             origin_instance, scope, epoch, last_manifest_digest,
             last_manifest_canonical, pending_manifest_digest,
             pending_manifest_canonical, pending_path, pending_temp_path, history_count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(origin_instance, scope, epoch) DO UPDATE SET
             last_manifest_digest = excluded.last_manifest_digest,
             last_manifest_canonical = excluded.last_manifest_canonical,
             pending_manifest_digest = excluded.pending_manifest_digest,
             pending_manifest_canonical = excluded.pending_manifest_canonical,
             pending_path = excluded.pending_path,
             pending_temp_path = excluded.pending_temp_path,
             history_count = excluded.history_count",
        params![
            state.origin_instance,
            state.scope,
            state.epoch,
            state.last_manifest_digest,
            state.last_manifest_canonical,
            state.pending_manifest_digest,
            state.pending_manifest_canonical,
            state.pending_path,
            state.pending_temp_path,
            state.history_count
        ],
    )?;
    Ok(())
}

pub fn weave_export_new_epoch(
    conn: &Connection,
    origin_instance: &str,
    scope: &str,
) -> Result<i64, StorageError> {
    Ok(conn.query_row(
        "SELECT COALESCE(MAX(epoch), 0) + 1 FROM (
             SELECT epoch FROM weave_export_chain WHERE origin_instance = ?1 AND scope = ?2
             UNION ALL
             SELECT epoch FROM weave_export_chain_history WHERE origin_instance = ?1 AND scope = ?2
         )",
        params![origin_instance, scope],
        |row| row.get(0),
    )?)
}

#[allow(clippy::too_many_arguments)]
pub fn weave_export_history_append(
    conn: &Connection,
    origin_instance: &str,
    scope: &str,
    epoch: i64,
    seq: i64,
    manifest_digest: &str,
    manifest_canonical: &str,
    created_at_unix: i64,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO weave_export_chain_history(
             origin_instance, scope, epoch, seq, manifest_digest,
             manifest_canonical, created_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            origin_instance,
            scope,
            epoch,
            seq,
            manifest_digest,
            manifest_canonical,
            created_at_unix
        ],
    )?;
    Ok(())
}

pub fn weave_export_history_count(
    conn: &Connection,
    origin_instance: &str,
    scope: &str,
    epoch: i64,
) -> Result<i64, StorageError> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM weave_export_chain_history
         WHERE origin_instance = ?1 AND scope = ?2 AND epoch = ?3",
        params![origin_instance, scope, epoch],
        |row| row.get(0),
    )?)
}

pub fn weave_export_history_last_digest(
    conn: &Connection,
    origin_instance: &str,
    scope: &str,
    epoch: i64,
) -> Result<Option<String>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT manifest_digest FROM weave_export_chain_history
             WHERE origin_instance = ?1 AND scope = ?2 AND epoch = ?3
             ORDER BY seq DESC LIMIT 1",
            params![origin_instance, scope, epoch],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn weave_opaque_id_get(
    conn: &Connection,
    origin_instance: &str,
    record_kind: &str,
    record_id: &str,
) -> Result<Option<String>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT opaque_id FROM weave_record_opaque_ids
             WHERE origin_instance = ?1 AND record_kind = ?2 AND record_id = ?3",
            params![origin_instance, record_kind, record_id],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn weave_opaque_id_put(
    conn: &Connection,
    origin_instance: &str,
    record_kind: &str,
    record_id: &str,
    opaque_id: &str,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO weave_record_opaque_ids(origin_instance, record_kind, record_id, opaque_id)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(origin_instance, record_kind, record_id) DO NOTHING",
        params![origin_instance, record_kind, record_id, opaque_id],
    )?;
    Ok(())
}

pub fn weave_export_state_list(
    conn: &Connection,
    origin_instance: &str,
) -> Result<Vec<WeaveExportState>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT origin_instance, scope, epoch, last_manifest_digest,
                last_manifest_canonical, pending_manifest_digest,
                pending_manifest_canonical, pending_path, pending_temp_path, history_count
         FROM weave_export_chain WHERE origin_instance = ?1",
    )?;
    let rows = stmt.query_map(params![origin_instance], |row| {
        Ok(WeaveExportState {
            origin_instance: row.get(0)?,
            scope: row.get(1)?,
            epoch: row.get(2)?,
            last_manifest_digest: row.get(3)?,
            last_manifest_canonical: row.get(4)?,
            pending_manifest_digest: row.get(5)?,
            pending_manifest_canonical: row.get(6)?,
            pending_path: row.get(7)?,
            pending_temp_path: row.get(8)?,
            history_count: row.get(9)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device keeps every reservation, so an operation that wrote all of them again would take
    /// longer with every delivery.
    #[test]
    fn replace_allocation_writes_only_what_differs() {
        let storage = crate::Storage::open_in_memory().unwrap();
        let conn = storage.connection();
        let stock = |item_id: &str, reserved| StockRow {
            item_id: item_id.to_owned(),
            resource_class: "FOOD".to_owned(),
            unit: "RATION".to_owned(),
            total: 1000,
            reserved,
            delivered: 0,
            registered_at_unix: 1,
        };
        let reservation = |index: usize, status: &str| ReservationRow {
            reservation_id: format!("r-{index:03}"),
            item_id: "food".to_owned(),
            capability_digest: "sha256:00".to_owned(),
            quantity: 1,
            purpose: "delivery".to_owned(),
            status: status.to_owned(),
            created_at_unix: 1,
        };
        let written = |stock: &[StockRow], reservations: &[ReservationRow]| {
            let before = conn.total_changes();
            replace_allocation(conn, stock, reservations).unwrap();
            assert_eq!(load_stock(conn).unwrap(), stock);
            assert_eq!(load_reservations(conn).unwrap(), reservations);
            conn.total_changes() - before
        };
        let mut items = vec![stock("food", 100), stock("water", 0)];
        let mut all: Vec<_> = (0..100).map(|index| reservation(index, "ACTIVE")).collect();
        assert_eq!(written(&items, &all), 102);
        assert_eq!(written(&items, &all), 0);
        items[0] = stock("food", 101);
        all[7] = reservation(7, "RELEASED");
        all.push(reservation(100, "ACTIVE"));
        assert_eq!(written(&items, &all), 3);
        // Also rows that should not be there go away.
        items.pop();
        all.remove(3);
        assert_eq!(written(&items, &all), 2);
        assert_eq!(written(&[], &[]), 101);
    }
}
