// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Typed persistence rows and CRUD.
//!
//! All functions take a `&rusqlite::Connection`, so they compose inside
//! [`Storage::transaction`](crate::Storage::transaction) (a `&Transaction`
//! dereferences to `&Connection`). The storage layer does not know domain state
//! machines; it stores rows and enforces uniqueness constraints.

use crate::StorageError;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;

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

/// Append an event to the hash chain. Idempotent by `event_id`: if the exact
/// event content was already appended, the existing record is returned and no
/// new row is written.
pub fn append_event(
    conn: &Connection,
    kind: &str,
    payload_json: &str,
    created_at_unix: i64,
) -> Result<kw_ledger::EventRecord, StorageError> {
    let head = last_event(conn)?;
    let record = kw_ledger::next_event(head.as_ref(), kind, payload_json, created_at_unix);
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO events(seq, event_id, prev_hash, kind, payload_json, created_at_unix, hash)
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
    if inserted == 0 {
        return event_by_id(conn, &record.event_id)?
            .ok_or_else(|| StorageError::corrupt("event insert ignored but row not found"));
    }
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

pub fn event_by_id(
    conn: &Connection,
    event_id: &str,
) -> Result<Option<kw_ledger::EventRecord>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT seq, event_id, prev_hash, kind, payload_json, created_at_unix, hash
             FROM events WHERE event_id = ?1",
            params![event_id],
            map_event,
        )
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
// sealed secrets
// ---------------------------------------------------------------------------

pub fn put_secret(
    conn: &Connection,
    name: &str,
    sealed: &[u8],
    updated_at_unix: i64,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO secrets(name, sealed, updated_at_unix) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET sealed = excluded.sealed,
             updated_at_unix = excluded.updated_at_unix",
        params![name, sealed, updated_at_unix],
    )?;
    Ok(())
}

pub fn get_secret(conn: &Connection, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT sealed FROM secrets WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .optional()?)
}

pub fn list_secret_names(conn: &Connection) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn.prepare("SELECT name FROM secrets ORDER BY name")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

// ---------------------------------------------------------------------------
// trust issuers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustIssuerRow {
    pub issuer_id: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub accepted_policy_digests: Vec<String>,
    pub valid_from_unix: Option<i64>,
    pub valid_until_unix: Option<i64>,
    pub revoked_at_unix: Option<i64>,
    pub added_at_unix: i64,
}

pub fn upsert_trust_issuer(conn: &Connection, row: &TrustIssuerRow) -> Result<(), StorageError> {
    let policies = serde_json::to_string(&row.accepted_policy_digests)
        .map_err(|e| StorageError::corrupt(format!("policy list: {e}")))?;
    conn.execute(
        "INSERT INTO trust_issuers(issuer_id, key_id, public_key_hex, accepted_policy_digests,
             valid_from_unix, valid_until_unix, revoked_at_unix, added_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(key_id) DO UPDATE SET issuer_id = excluded.issuer_id,
             public_key_hex = excluded.public_key_hex,
             accepted_policy_digests = excluded.accepted_policy_digests,
             valid_from_unix = excluded.valid_from_unix,
             valid_until_unix = excluded.valid_until_unix,
             revoked_at_unix = excluded.revoked_at_unix,
             added_at_unix = excluded.added_at_unix",
        params![
            row.issuer_id,
            row.key_id,
            row.public_key_hex,
            policies,
            row.valid_from_unix,
            row.valid_until_unix,
            row.revoked_at_unix,
            row.added_at_unix
        ],
    )?;
    Ok(())
}

pub fn get_trust_issuer(
    conn: &Connection,
    key_id: &str,
) -> Result<Option<TrustIssuerRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT issuer_id, key_id, public_key_hex, accepted_policy_digests,
                    valid_from_unix, valid_until_unix, revoked_at_unix, added_at_unix
             FROM trust_issuers WHERE key_id = ?1",
            params![key_id],
            map_trust_issuer,
        )
        .optional()?)
}

pub fn list_trust_issuers(conn: &Connection) -> Result<Vec<TrustIssuerRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT issuer_id, key_id, public_key_hex, accepted_policy_digests,
                valid_from_unix, valid_until_unix, revoked_at_unix, added_at_unix
         FROM trust_issuers ORDER BY key_id",
    )?;
    let rows = stmt.query_map([], map_trust_issuer)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn map_trust_issuer(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrustIssuerRow> {
    let policies_json: String = row.get(3)?;
    let accepted_policy_digests: Vec<String> =
        serde_json::from_str(&policies_json).unwrap_or_default();
    Ok(TrustIssuerRow {
        issuer_id: row.get(0)?,
        key_id: row.get(1)?,
        public_key_hex: row.get(2)?,
        accepted_policy_digests,
        valid_from_unix: row.get(4)?,
        valid_until_unix: row.get(5)?,
        revoked_at_unix: row.get(6)?,
        added_at_unix: row.get(7)?,
    })
}

// ---------------------------------------------------------------------------
// peer keys
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerKeyRow {
    pub key_id: String,
    pub public_key_hex: String,
    pub label: String,
    pub added_at_unix: i64,
}

pub fn upsert_peer_key(conn: &Connection, row: &PeerKeyRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO peer_keys(key_id, public_key_hex, label, added_at_unix)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key_id) DO UPDATE SET public_key_hex = excluded.public_key_hex,
             label = excluded.label, added_at_unix = excluded.added_at_unix",
        params![row.key_id, row.public_key_hex, row.label, row.added_at_unix],
    )?;
    Ok(())
}

pub fn get_peer_key(conn: &Connection, key_id: &str) -> Result<Option<PeerKeyRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT key_id, public_key_hex, label, added_at_unix FROM peer_keys WHERE key_id = ?1",
            params![key_id],
            map_peer_key,
        )
        .optional()?)
}

pub fn list_peer_keys(conn: &Connection) -> Result<Vec<PeerKeyRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT key_id, public_key_hex, label, added_at_unix FROM peer_keys ORDER BY key_id",
    )?;
    let rows = stmt.query_map([], map_peer_key)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn map_peer_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<PeerKeyRow> {
    Ok(PeerKeyRow {
        key_id: row.get(0)?,
        public_key_hex: row.get(1)?,
        label: row.get(2)?,
        added_at_unix: row.get(3)?,
    })
}

// ---------------------------------------------------------------------------
// capabilities
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRow {
    pub envelope_id: String,
    pub canonical_digest: String,
    pub issuer_id: String,
    pub key_id: String,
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
    pub canonical_json: String,
    pub imported_at_unix: i64,
    pub local_uses: u32,
    pub local_executed_quantity: u64,
    pub conflict_flag: bool,
}

pub fn insert_capability(conn: &Connection, row: &CapabilityRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO capabilities(envelope_id, canonical_digest, issuer_id, key_id, policy_digest,
             protocol_version, action, resource_class, unit, maximum_quantity,
             maximum_offline_uses, minimum_witnesses, allow_pending_review, time_policy,
             not_before_unix, expires_at_unix, status, canonical_json, imported_at_unix,
             local_uses, local_executed_quantity, conflict_flag)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19, ?20, ?21, ?22)",
        params![
            row.envelope_id,
            row.canonical_digest,
            row.issuer_id,
            row.key_id,
            row.policy_digest,
            row.protocol_version,
            row.action,
            row.resource_class,
            row.unit,
            row.maximum_quantity as i64,
            row.maximum_offline_uses as i64,
            row.minimum_witnesses as i64,
            row.allow_pending_review as i64,
            row.time_policy,
            row.not_before_unix,
            row.expires_at_unix,
            row.status,
            row.canonical_json,
            row.imported_at_unix,
            row.local_uses as i64,
            row.local_executed_quantity as i64,
            row.conflict_flag as i64
        ],
    )?;
    Ok(())
}

pub fn get_capability_by_envelope_id(
    conn: &Connection,
    envelope_id: &str,
) -> Result<Option<CapabilityRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT envelope_id, canonical_digest, issuer_id, key_id, policy_digest,
                    protocol_version, action, resource_class, unit, maximum_quantity,
                    maximum_offline_uses, minimum_witnesses, allow_pending_review, time_policy,
                    not_before_unix, expires_at_unix, status, canonical_json, imported_at_unix,
                    local_uses, local_executed_quantity, conflict_flag
             FROM capabilities WHERE envelope_id = ?1",
            params![envelope_id],
            map_capability,
        )
        .optional()?)
}

pub fn get_capability_by_digest(
    conn: &Connection,
    canonical_digest: &str,
) -> Result<Option<CapabilityRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT envelope_id, canonical_digest, issuer_id, key_id, policy_digest,
                    protocol_version, action, resource_class, unit, maximum_quantity,
                    maximum_offline_uses, minimum_witnesses, allow_pending_review, time_policy,
                    not_before_unix, expires_at_unix, status, canonical_json, imported_at_unix,
                    local_uses, local_executed_quantity, conflict_flag
             FROM capabilities WHERE canonical_digest = ?1",
            params![canonical_digest],
            map_capability,
        )
        .optional()?)
}

pub fn list_capabilities(conn: &Connection) -> Result<Vec<CapabilityRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT envelope_id, canonical_digest, issuer_id, key_id, policy_digest,
                protocol_version, action, resource_class, unit, maximum_quantity,
                maximum_offline_uses, minimum_witnesses, allow_pending_review, time_policy,
                not_before_unix, expires_at_unix, status, canonical_json, imported_at_unix,
                local_uses, local_executed_quantity, conflict_flag
         FROM capabilities ORDER BY canonical_digest",
    )?;
    let rows = stmt.query_map([], map_capability)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn update_capability_status(
    conn: &Connection,
    canonical_digest: &str,
    status: &str,
) -> Result<(), StorageError> {
    let changed = conn.execute(
        "UPDATE capabilities SET status = ?2 WHERE canonical_digest = ?1",
        params![canonical_digest, status],
    )?;
    if changed == 0 {
        return Err(StorageError::corrupt(format!(
            "capability {canonical_digest} not found for status update"
        )));
    }
    Ok(())
}

pub fn update_capability_usage(
    conn: &Connection,
    canonical_digest: &str,
    local_uses: u32,
    local_executed_quantity: u64,
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE capabilities SET local_uses = ?2, local_executed_quantity = ?3
         WHERE canonical_digest = ?1",
        params![
            canonical_digest,
            local_uses as i64,
            local_executed_quantity as i64
        ],
    )?;
    Ok(())
}

pub fn set_capability_conflict(
    conn: &Connection,
    canonical_digest: &str,
    conflict: bool,
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE capabilities SET conflict_flag = ?2 WHERE canonical_digest = ?1",
        params![canonical_digest, conflict as i64],
    )?;
    Ok(())
}

fn map_capability(row: &rusqlite::Row<'_>) -> rusqlite::Result<CapabilityRow> {
    Ok(CapabilityRow {
        envelope_id: row.get(0)?,
        canonical_digest: row.get(1)?,
        issuer_id: row.get(2)?,
        key_id: row.get(3)?,
        policy_digest: row.get(4)?,
        protocol_version: row.get(5)?,
        action: row.get(6)?,
        resource_class: row.get(7)?,
        unit: row.get(8)?,
        maximum_quantity: row.get::<_, i64>(9)? as u64,
        maximum_offline_uses: row.get::<_, i64>(10)? as u32,
        minimum_witnesses: row.get::<_, i64>(11)? as u32,
        allow_pending_review: row.get::<_, i64>(12)? != 0,
        time_policy: row.get(13)?,
        not_before_unix: row.get(14)?,
        expires_at_unix: row.get(15)?,
        status: row.get(16)?,
        canonical_json: row.get(17)?,
        imported_at_unix: row.get(18)?,
        local_uses: row.get::<_, i64>(19)? as u32,
        local_executed_quantity: row.get::<_, i64>(20)? as u64,
        conflict_flag: row.get::<_, i64>(21)? != 0,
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

/// Replace the complete allocation projection in one transaction. The ledger
/// data volumes are small; wholesale replacement keeps persistence obviously
/// consistent with the in-memory `kw-allocation` model.
pub fn replace_allocation(
    conn: &Connection,
    stock: &[StockRow],
    reservations: &[ReservationRow],
) -> Result<(), StorageError> {
    conn.execute("DELETE FROM stock", [])?;
    conn.execute("DELETE FROM reservations", [])?;
    for row in stock {
        conn.execute(
            "INSERT INTO stock(item_id, resource_class, unit, total, reserved, delivered, registered_at_unix)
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
    for row in reservations {
        conn.execute(
            "INSERT INTO reservations(reservation_id, item_id, capability_digest, quantity, purpose,
                 status, created_at_unix)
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
    pub executor_key_id: String,
    pub executed_at_unix: i64,
    pub time_confidence: String,
    pub execution_status: String,
    pub witness_count: u32,
    pub verified_witness_count: u32,
    pub canonical_json: String,
    pub origin: String,
    pub received_at_unix: i64,
}

/// Insert a receipt if its digest is not present. Returns `true` when a new row
/// was inserted and `false` for an idempotent duplicate.
pub fn insert_receipt(conn: &Connection, row: &ReceiptRow) -> Result<bool, StorageError> {
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO receipts(receipt_id, receipt_digest, capability_digest, operation_id,
             quantity, resource_class, unit, executor_key_id, executed_at_unix, time_confidence,
             execution_status, witness_count, verified_witness_count, canonical_json, origin,
             received_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            row.receipt_id,
            row.receipt_digest,
            row.capability_digest,
            row.operation_id,
            row.quantity as i64,
            row.resource_class,
            row.unit,
            row.executor_key_id,
            row.executed_at_unix,
            row.time_confidence,
            row.execution_status,
            row.witness_count as i64,
            row.verified_witness_count as i64,
            row.canonical_json,
            row.origin,
            row.received_at_unix
        ],
    )?;
    Ok(inserted > 0)
}

pub fn get_receipt_by_digest(
    conn: &Connection,
    receipt_digest: &str,
) -> Result<Option<ReceiptRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT receipt_id, receipt_digest, capability_digest, operation_id, quantity,
                    resource_class, unit, executor_key_id, executed_at_unix, time_confidence,
                    execution_status, witness_count, verified_witness_count, canonical_json,
                    origin, received_at_unix
             FROM receipts WHERE receipt_digest = ?1",
            params![receipt_digest],
            map_receipt,
        )
        .optional()?)
}

pub fn get_receipt_by_id(
    conn: &Connection,
    receipt_id: &str,
) -> Result<Option<ReceiptRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT receipt_id, receipt_digest, capability_digest, operation_id, quantity,
                    resource_class, unit, executor_key_id, executed_at_unix, time_confidence,
                    execution_status, witness_count, verified_witness_count, canonical_json,
                    origin, received_at_unix
             FROM receipts WHERE receipt_id = ?1",
            params![receipt_id],
            map_receipt,
        )
        .optional()?)
}

pub fn list_receipts(conn: &Connection) -> Result<Vec<ReceiptRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT receipt_id, receipt_digest, capability_digest, operation_id, quantity,
                resource_class, unit, executor_key_id, executed_at_unix, time_confidence,
                execution_status, witness_count, verified_witness_count, canonical_json,
                origin, received_at_unix
         FROM receipts ORDER BY receipt_digest",
    )?;
    let rows = stmt.query_map([], map_receipt)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn find_receipts_by_operation(
    conn: &Connection,
    capability_digest: &str,
    operation_id: &str,
) -> Result<Vec<ReceiptRow>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT receipt_id, receipt_digest, capability_digest, operation_id, quantity,
                resource_class, unit, executor_key_id, executed_at_unix, time_confidence,
                execution_status, witness_count, verified_witness_count, canonical_json,
                origin, received_at_unix
         FROM receipts WHERE capability_digest = ?1 AND operation_id = ?2",
    )?;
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
        executor_key_id: row.get(7)?,
        executed_at_unix: row.get(8)?,
        time_confidence: row.get(9)?,
        execution_status: row.get(10)?,
        witness_count: row.get::<_, i64>(11)? as u32,
        verified_witness_count: row.get::<_, i64>(12)? as u32,
        canonical_json: row.get(13)?,
        origin: row.get(14)?,
        received_at_unix: row.get(15)?,
    })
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

pub fn latest_time_anchor(conn: &Connection) -> Result<Option<TimeAnchorRow>, StorageError> {
    Ok(conn
        .query_row(
            "SELECT anchor_id, source, anchored_at_unix, uncertainty_seconds, recorded_at_unix
             FROM time_anchors ORDER BY anchor_id DESC LIMIT 1",
            [],
            |row| {
                Ok(TimeAnchorRow {
                    anchor_id: row.get(0)?,
                    source: row.get(1)?,
                    anchored_at_unix: row.get(2)?,
                    uncertainty_seconds: row.get(3)?,
                    recorded_at_unix: row.get(4)?,
                })
            },
        )
        .optional()?)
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
        "conflicts",
        "reconciliation_runs",
        "outbox",
        "time_anchors",
        "trust_issuers",
        "peer_keys",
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
