// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the event ledger says about the things that decide whether this device may sign or
//! accept something. The tables hold the same, but whoever can write to the database can change
//! a row for a moment and change it back. So a decision is made only if the rows it reads are
//! those of the ledger, and everything else is `KW-4002`.
//!
//! This does not verify signatures: they were verified when the event was written, and the
//! rows with signed content are verified where they are used. Somebody who rewrites the whole
//! ledger is found only by a checkpoint kept elsewhere.

use crate::context::Tx;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::model::CapabilityStatus;
use kw_contract::{CapabilityEnvelope, canonicalize};
use kw_crypto::Policy;
use kw_ledger::EventRecord;
use kw_storage::{
    AuthorityState, CapabilityRow, PeerRole, PeerRoleRow, PeerRow, ReceiptRow, RefusedReceiptRow,
    StorageError, TighteningRow, TimeAnchorRow, TrustIssuerRow,
};
use rusqlite::Connection;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The local state of a capability.
struct Capability {
    status: String,
    authority_state: AuthorityState,
    accepted_at_unix: Option<i64>,
    uses: u32,
    quantity: u64,
    maximum_uses: u32,
    maximum_quantity: u64,
}

pub(crate) struct Receipt {
    canonical_json: String,
    origin: String,
    /// In force when the receipt was accepted.
    pub policy: Policy,
}

#[derive(Default)]
pub(crate) struct Recorded {
    issuers: BTreeMap<String, TrustIssuerRow>,
    peers: BTreeMap<String, PeerRow>,
    roles: BTreeMap<(String, PeerRole), PeerRoleRow>,
    tightenings: Vec<TighteningRow>,
    anchors: Vec<TimeAnchorRow>,
    /// Canonical text by identity.
    identity_records: BTreeSet<(String, String)>,
    capabilities: BTreeMap<String, Capability>,
    receipts: BTreeMap<String, Receipt>,
    /// See [`events::ReceiptRejected::own_capability_digest`].
    used_elsewhere: BTreeSet<String>,
    /// By digest and code.
    refused: BTreeMap<(String, String), RefusedReceiptRow>,
    policy: Policy,
}

fn differs(what: &str) -> KernelError {
    StorageError::Corrupt(format!(
        "{what} not as the event ledger says; nothing was signed or accepted"
    ))
    .into()
}

fn same(holds: bool, what: &str) -> Result<(), KernelError> {
    if holds { Ok(()) } else { Err(differs(what)) }
}

fn read<T: DeserializeOwned>(event: &EventRecord) -> Result<T, KernelError> {
    Ok(serde_json::from_str(&event.payload_json)?)
}

fn authority(text: &str) -> Result<AuthorityState, KernelError> {
    AuthorityState::parse(text).ok_or_else(|| differs("an authority state is"))
}

impl Recorded {
    /// Verify the hash chain, fold the ledger, and compare every row that an authorization reads:
    /// trust, roles, crypto policy, time anchors, identity records, and the refused receipts.
    pub fn checked(tx: &Tx) -> Result<Self, KernelError> {
        let mut recorded = Self::default();
        for event in &*tx.ledger()? {
            recorded.apply(event)?;
        }
        recorded.compare_authority(tx.conn)?;
        Ok(recorded)
    }

    fn apply(&mut self, event: &EventRecord) -> Result<(), KernelError> {
        let at = event.created_at_unix;
        match event.kind.as_str() {
            kind::DEVICE_INITIALIZED => {
                let payload: events::DeviceInitialized = read(event)?;
                self.records(&payload.identity_id, &payload.identity_records)?;
            }
            kind::IDENTITY_RECORDS_IMPORTED => {
                let payload: events::IdentityRecordsImported = read(event)?;
                self.records(&payload.identity_id, &payload.records)?;
            }
            kind::IDENTITY_ROTATED | kind::IDENTITY_RECOVERED => {
                let payload: events::IdentityKeyReplaced = read(event)?;
                self.records(&payload.identity_id, &payload.records)?;
            }
            kind::TRUST_ISSUER_ADDED => {
                let row = read::<events::TrustIssuerAdded>(event)?.into_row(at);
                self.issuers.insert(row.identity_id.clone(), row);
            }
            kind::TRUST_ISSUER_REVOKED => {
                let payload: events::TrustIssuerRevoked = read(event)?;
                if let Some(row) = self.issuers.get_mut(&payload.identity_id) {
                    row.revoked_at_unix = Some(at);
                    row.revoke_reason = Some(payload.reason);
                }
            }
            kind::PEER_ADDED => {
                let (peer, roles) = read::<events::PeerAdded>(event)?.into_rows(at)?;
                self.peers.insert(peer.identity_id.clone(), peer);
                for role in roles {
                    self.roles
                        .insert((role.identity_id.clone(), role.role), role);
                }
            }
            kind::PEER_REVOKED => self.peer_revoked(read(event)?, at),
            kind::CRYPTO_POLICY_TIGHTENED => {
                let payload: events::CryptoPolicyTightened = read(event)?;
                self.policy.tighten(&payload.tightening);
                self.tightenings.push(TighteningRow {
                    event_seq: event.seq,
                    tightening: payload.tightening,
                    created_at_unix: at,
                });
            }
            kind::TIME_ANCHOR_RECORDED => {
                let payload: events::TimeAnchorRecorded = read(event)?;
                self.anchors.push(TimeAnchorRow {
                    anchor_id: self.anchors.len() as i64 + 1,
                    source: payload.source,
                    anchored_at_unix: payload.anchored_at_unix,
                    uncertainty_seconds: payload.uncertainty_seconds,
                    recorded_at_unix: payload.recorded_at_unix,
                });
            }
            kind::CAPABILITY_ADMITTED | kind::CAPABILITY_QUARANTINED => {
                let payload: events::CapabilityDecision = read(event)?;
                let envelope = CapabilityEnvelope::parse(payload.canonical_json.as_bytes())?;
                let capability = Capability {
                    status: payload.status,
                    authority_state: authority(&payload.authority_state)?,
                    accepted_at_unix: payload.accepted_at_unix,
                    uses: 0,
                    quantity: 0,
                    maximum_uses: envelope.constraints.maximum_offline_uses,
                    maximum_quantity: envelope.capability.maximum_quantity,
                };
                self.capabilities.insert(payload.content_digest, capability);
            }
            kind::CAPABILITY_STATUS_CHANGED => {
                let payload: events::CapabilityStatusChanged = read(event)?;
                let capability = self.capability(&payload.content_digest)?;
                capability.status = payload.status;
                capability.accepted_at_unix =
                    capability.accepted_at_unix.or(payload.accepted_at_unix);
            }
            kind::CAPABILITY_AUTHORITY_CHANGED => {
                let payload: events::CapabilityAuthorityChanged = read(event)?;
                let state = authority(&payload.authority_state)?;
                let capability = self.capability(&payload.content_digest)?;
                if capability.authority_state != AuthorityState::Revoked {
                    capability.authority_state = state;
                }
            }
            kind::DELIVERY_COMMITTED => {
                let payload: events::DeliveryCommitted = read(event)?;
                let capability = self.capability(&payload.capability_digest)?;
                capability.uses = capability.uses.saturating_add(1);
                capability.quantity = capability.quantity.saturating_add(payload.quantity);
                if capability.uses >= capability.maximum_uses
                    || capability.quantity >= capability.maximum_quantity
                {
                    let status = CapabilityStatus::PendingReconciliation;
                    capability.status = status.as_str().to_owned();
                }
                self.receipt(
                    payload.receipt_digest,
                    payload.receipt_json,
                    "local".to_owned(),
                );
            }
            kind::RECEIPT_INGESTED => {
                let payload: events::ReceiptIngested = read(event)?;
                self.receipt(
                    payload.receipt_digest,
                    payload.canonical_json,
                    payload.origin,
                );
            }
            kind::RECEIPT_REJECTED => {
                let payload: events::ReceiptRejected = read(event)?;
                self.used_elsewhere.extend(payload.own_capability_digest);
                let row = RefusedReceiptRow {
                    receipt_digest: payload.receipt_digest,
                    error_code: payload.error_code,
                    capability_digest: payload.capability_digest,
                    executor_identity_id: payload.executor_identity_id,
                    receipt_id: payload.receipt_id,
                    quantity: payload.quantity,
                    event_seq: event.seq,
                };
                let key = (row.receipt_digest.clone(), row.error_code.clone());
                self.refused.insert(key, row);
            }
            kind::RECONCILIATION_COMPLETED => {
                let payload: events::ReconciliationCompleted = read(event)?;
                for (digest, status) in payload.capability_statuses {
                    self.capability(&digest)?.status = status;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn records(&mut self, identity_id: &str, records: &[Value]) -> Result<(), KernelError> {
        for record in records {
            self.identity_records
                .insert((identity_id.to_owned(), canonicalize(record)?));
        }
        Ok(())
    }

    fn peer_revoked(&mut self, payload: events::PeerRevoked, at: i64) {
        let id = payload.identity_id;
        match payload.role {
            None => {
                if let Some(row) = self.peers.get_mut(&id) {
                    row.revoked_at_unix = Some(at);
                    row.revoke_reason = Some(payload.reason);
                }
            }
            Some(role) => {
                let row = PeerRole::parse(&role).and_then(|role| self.roles.get_mut(&(id, role)));
                if let Some(row) = row {
                    row.revoked_at_unix = Some(at);
                    row.revoke_reason = Some(payload.reason);
                }
            }
        }
    }

    fn capability(&mut self, digest: &str) -> Result<&mut Capability, KernelError> {
        self.capabilities
            .get_mut(digest)
            .ok_or_else(|| KernelError::internal("an event is about an unknown capability"))
    }

    fn receipt(&mut self, digest: String, canonical_json: String, origin: String) {
        let receipt = Receipt {
            canonical_json,
            origin,
            policy: self.policy.clone(),
        };
        self.receipts.insert(digest, receipt);
    }

    fn compare_authority(&self, conn: &Connection) -> Result<(), KernelError> {
        same(
            self.issuers
                .values()
                .eq(&kw_storage::list_trust_issuers(conn)?),
            "the trusted issuers are",
        )?;
        same(
            self.peers.values().eq(&kw_storage::list_peers(conn)?),
            "the peers are",
        )?;
        same(
            self.roles
                .values()
                .eq(&kw_storage::list_peer_roles(conn, None)?),
            "the roles of peers are",
        )?;
        same(
            self.tightenings == kw_storage::list_tightenings(conn)?,
            "the crypto policy is",
        )?;
        same(
            self.anchors == kw_storage::list_time_anchors(conn)?,
            "the time anchors are",
        )?;
        same(
            self.identity_records == kw_storage::all_identity_records(conn)?,
            "the identity records are",
        )?;
        same(
            self.refused
                .values()
                .eq(&kw_storage::list_refused_receipts(conn)?),
            "the refused receipts are",
        )
    }

    /// Compare the columns that are not signed: status, authority, acceptance and use. Signed
    /// limits are read from the envelope, never from their columns.
    pub fn compare_capability(&self, row: &CapabilityRow) -> Result<(), KernelError> {
        let holds = self
            .capabilities
            .get(&row.content_digest)
            .is_some_and(|recorded| {
                recorded.status == row.status
                    && recorded.authority_state == row.authority_state
                    && recorded.accepted_at_unix == row.accepted_at_unix
                    && recorded.uses == row.local_uses
                    && recorded.quantity == row.local_executed_quantity
            });
        same(holds, "the state of a capability is")
    }

    /// [`Self::compare_capability`] for all of them; none may be missing.
    pub fn compare_capabilities(&self, rows: &[CapabilityRow]) -> Result<(), KernelError> {
        same(
            rows.len() == self.capabilities.len(),
            "the number of capabilities is",
        )?;
        rows.iter().try_for_each(|row| self.compare_capability(row))
    }

    /// The accepted receipts behind these rows, in the same order; none may be missing.
    pub fn receipts(&self, rows: &[ReceiptRow]) -> Result<Vec<&Receipt>, KernelError> {
        same(
            rows.len() == self.receipts.len(),
            "the number of receipts is",
        )?;
        rows.iter()
            .map(|row| {
                self.receipts
                    .get(&row.receipt_digest)
                    .filter(|recorded| {
                        recorded.canonical_json == row.canonical_json
                            && recorded.origin == row.origin
                    })
                    .ok_or_else(|| differs("a receipt is"))
            })
            .collect()
    }

    /// Has a receipt shown that this identity used the capability outside this ledger?
    pub fn is_used_elsewhere(&self, capability_digest: &str) -> bool {
        self.used_elsewhere.contains(capability_digest)
    }
}
