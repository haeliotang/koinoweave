// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable event payloads.
//!
//! Every state-changing kernel operation appends one or more events. Together they are enough to
//! rebuild the whole local state without any other source: signed artifacts and identity records
//! are included in full, and every local decision (trust, roles, revocations, crypto policy,
//! authority states) is recorded with its result. The event's own `created_at_unix` is the time
//! of the row it describes (`added_at_unix`, `revoked_at_unix`, `imported_at_unix` and so on).
//!
//! In one transaction the cause comes first: identity records before the trust or peer row that
//! needs them, and `capability_authority_changed` after what changed it.

use crate::error::KernelError;
use kw_crypto::Tightening;
use kw_settlement::ReconciliationReport;
use kw_storage::{PeerRole, PeerRoleRow, PeerRow, TrustIssuerRow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Event kind tags. These strings are stored in the ledger and must not change.
pub mod kind {
    pub const DEVICE_INITIALIZED: &str = "device_initialized";
    pub const IDENTITY_RECORDS_IMPORTED: &str = "identity_records_imported";
    pub const LOCAL_IDENTITY_DIVERGED: &str = "local_identity_diverged";
    pub const IDENTITY_ROTATED: &str = "identity_rotated";
    pub const IDENTITY_RECOVERED: &str = "identity_recovered";
    pub const LEDGER_CHECKPOINT_CREATED: &str = "ledger_checkpoint_created";
    pub const INTEROP_BINDING_STORED: &str = "interop_binding_stored";
    pub const TRUST_ISSUER_ADDED: &str = "trust_issuer_added";
    pub const TRUST_ISSUER_REVOKED: &str = "trust_issuer_revoked";
    pub const PEER_ADDED: &str = "peer_added";
    pub const PEER_REVOKED: &str = "peer_revoked";
    pub const CRYPTO_POLICY_TIGHTENED: &str = "crypto_policy_tightened";
    pub const TIME_ANCHOR_RECORDED: &str = "time_anchor_recorded";
    pub const STOCK_REGISTERED: &str = "stock_registered";
    pub const CAPABILITY_ADMITTED: &str = "capability_admitted";
    pub const CAPABILITY_QUARANTINED: &str = "capability_quarantined";
    pub const CAPABILITY_REJECTED: &str = "capability_rejected";
    pub const CAPABILITY_STATUS_CHANGED: &str = "capability_status_changed";
    pub const CAPABILITY_AUTHORITY_CHANGED: &str = "capability_authority_changed";
    pub const DELIVERY_PREPARED: &str = "delivery_prepared";
    pub const DELIVERY_CANCELLED: &str = "delivery_cancelled";
    pub const DELIVERY_REJECTED: &str = "delivery_rejected";
    pub const DELIVERY_COMMITTED: &str = "delivery_committed";
    pub const RECEIPT_INGESTED: &str = "receipt_ingested";
    pub const RECEIPT_REJECTED: &str = "receipt_rejected";
    pub const IMPORT_ITEMS_REJECTED: &str = "import_items_rejected";
    pub const RECONCILIATION_COMPLETED: &str = "reconciliation_completed";
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInitialized {
    pub identity_id: String,
    pub device_name: String,
    /// Complete KW-004 records, parents first: the genesis alone, or for an identity recovered
    /// into a new directory all its records up to the `recover`.
    pub identity_records: Vec<Value>,
    /// Complete binding of the device's WR key.
    pub interop_binding: Value,
}

/// Identity records that were stored: the first ones of a newly pinned identity, or more of a
/// known one. Trust and roles are not implied.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityRecordsImported {
    pub identity_id: String,
    pub newly_pinned: bool,
    /// Complete records, parents first; exactly those that were stored.
    pub records: Vec<Value>,
    /// State of the identity afterwards.
    pub state: String,
    pub head_digest: Option<String>,
}

/// Records of the device's own identity show that its key is no longer the one in force. The
/// records themselves are in the event before this one.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalIdentityDiverged {
    pub identity_id: String,
    pub state: String,
    pub own_key_epoch: u32,
    pub own_key_id: String,
}

/// `identity_rotated` and `identity_recovered`: the device replaced its own key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityKeyReplaced {
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    /// Complete records that were stored, parents first. The last one introduces the new key.
    pub records: Vec<Value>,
    /// Complete binding of the WR key by the new key.
    pub interop_binding: Value,
}

/// Complete KW-005 checkpoint over every event before this one.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerCheckpointCreated {
    pub checkpoint: Value,
}

/// Complete KW-006 binding of an issuer's WR key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InteropBindingStored {
    pub interop_binding: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustIssuerAdded {
    pub identity_id: String,
    pub label: String,
    pub accepted_policy_digests: Vec<String>,
    pub accepted_assurance: Vec<String>,
    pub valid_from_unix: Option<i64>,
    pub valid_until_unix: Option<i64>,
}

impl TrustIssuerAdded {
    /// The row this event, recorded at `at`, inserted.
    pub(crate) fn into_row(self, at: i64) -> TrustIssuerRow {
        TrustIssuerRow {
            identity_id: self.identity_id,
            label: self.label,
            accepted_policy_digests: self.accepted_policy_digests,
            accepted_assurance: self.accepted_assurance,
            valid_from_unix: self.valid_from_unix,
            valid_until_unix: self.valid_until_unix,
            revoked_at_unix: None,
            revoke_reason: None,
            added_at_unix: at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustIssuerRevoked {
    pub identity_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerAdded {
    pub identity_id: String,
    pub label: String,
    pub roles: Vec<String>,
}

impl PeerAdded {
    /// The rows this event, recorded at `at`, inserted.
    pub(crate) fn into_rows(self, at: i64) -> Result<(PeerRow, Vec<PeerRoleRow>), KernelError> {
        let role = |role: &String| {
            Ok(PeerRoleRow {
                identity_id: self.identity_id.clone(),
                role: PeerRole::parse(role)
                    .ok_or_else(|| KernelError::internal("refers to an unknown role"))?,
                revoked_at_unix: None,
                revoke_reason: None,
                added_at_unix: at,
            })
        };
        let roles = self
            .roles
            .iter()
            .map(role)
            .collect::<Result<_, KernelError>>()?;
        let peer = PeerRow {
            identity_id: self.identity_id,
            label: self.label,
            revoked_at_unix: None,
            revoke_reason: None,
            added_at_unix: at,
        };
        Ok((peer, roles))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerRevoked {
    pub identity_id: String,
    /// `None`: the peer with every role.
    pub role: Option<String>,
    pub reason: String,
}

/// The row's `event_seq` is the sequence number of this event.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CryptoPolicyTightened {
    pub tightening: Tightening,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimeAnchorRecorded {
    pub source: String,
    pub anchored_at_unix: i64,
    pub uncertainty_seconds: i64,
    pub recorded_at_unix: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StockRegistered {
    pub item_id: String,
    pub resource_class: String,
    pub unit: String,
    pub quantity: u64,
    pub registered_at_unix: i64,
}

/// Why a capability ended up admitted or quarantined.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdmissionDecision {
    pub time_confidence: String,
    pub earliest_unix: i64,
    pub latest_unix: i64,
    pub reason_code: Option<String>,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityDecision {
    pub envelope_id: String,
    pub content_digest: String,
    /// Complete canonical KW-001 envelope, so replay can verify it again.
    pub canonical_json: String,
    pub status: String,
    pub authority_state: String,
    /// Set if this was the first acceptance.
    pub accepted_at_unix: Option<i64>,
    pub decision: AdmissionDecision,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityRejected {
    pub envelope_id: Option<String>,
    pub content_digest: Option<String>,
    pub error_code: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityStatusChanged {
    pub content_digest: String,
    pub status: String,
    /// Set if this was the first acceptance.
    pub accepted_at_unix: Option<i64>,
    pub reason_code: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityAuthorityChanged {
    pub content_digest: String,
    pub authority_state: String,
    pub reason_code: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryPrepared {
    pub proposal_id: String,
    pub capability_digest: String,
    pub item_id: String,
    pub quantity: u64,
    pub reservation_id: String,
    pub receipt_id: String,
    pub operation_id: String,
    pub receipt_draft_json: String,
    pub receipt_draft_digest: String,
    pub executed_at_unix: i64,
    pub time_confidence: String,
    pub execution_status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryCancelled {
    pub proposal_id: String,
    pub reservation_id: String,
    pub item_id: String,
    pub quantity: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryRejected {
    pub error_code: String,
    pub detail: String,
    pub capability_digest: Option<String>,
    pub item_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryCommitted {
    pub proposal_id: String,
    pub capability_digest: String,
    pub item_id: String,
    pub quantity: u64,
    pub reservation_id: String,
    pub receipt_id: String,
    pub receipt_digest: String,
    /// Complete canonical KW-002 receipt; every other receipt column follows from it.
    pub receipt_json: String,
    pub verified_witness_count: u32,
    pub outbox_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptIngested {
    pub receipt_digest: String,
    pub canonical_json: String,
    pub origin: String,
    /// The bundle's unverified claim about who exported it.
    pub origin_identity_hint: Option<String>,
    pub verified_witness_count: u32,
}

/// A receipt that was refused although an identity pinned here signed it. It is evidence, so it
/// is kept in full, once for each digest and code. The members beside the receipt repeat it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptRejected {
    pub receipt_digest: String,
    /// The capability that the receipt names, known here or not.
    pub capability_digest: String,
    pub executor_identity_id: String,
    pub receipt_id: String,
    pub quantity: u64,
    pub error_code: String,
    pub detail: String,
    /// `KW-3013`: the receipt of the same executor that has this `receipt_id` here.
    pub stored_receipt_digest: Option<String>,
    pub origin_identity_hint: Option<String>,
    /// Set if the receipt carries a valid signature of this device's own identity: a delivery
    /// under this capability that is not in this ledger, made before a recovery or by somebody
    /// with the key. The use of the capability is unknown from then on.
    pub own_capability_digest: Option<String>,
    /// Complete canonical KW-002 receipt, so replay can judge it again.
    pub canonical_json: String,
}

/// Everything in one bundle whose signature could not be verified for an identity pinned here.
/// Anybody can make any number of such items, so there is one event for all of them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportItemsRejected {
    /// SHA-256 of the bundle as it was read.
    pub input_digest: String,
    pub origin_identity_hint: Option<String>,
    pub count: u64,
    /// Number of refused capabilities by code.
    pub capabilities: BTreeMap<String, u64>,
    /// Number of refused receipts by code.
    pub receipts: BTreeMap<String, u64>,
}

impl ImportItemsRejected {
    pub(crate) fn total(&self) -> u64 {
        let counts = self.capabilities.values().chain(self.receipts.values());
        counts.fold(0, |total, count| total.saturating_add(*count))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconciliationCompleted {
    pub run_id: String,
    pub report_digest: String,
    pub receipts_observed: u64,
    pub conflicts_total: u64,
    /// The complete report, from which the run and conflict rows follow. Of the unaccepted receipts
    /// it has only number and digest, because others decide how many there are.
    pub report: ReconciliationReport,
    /// All conflict ids after the run (rows were replaced by this run).
    pub conflict_ids: Vec<String>,
    /// New status by content digest, only of capabilities whose status this run changed.
    pub capability_statuses: BTreeMap<String, String>,
}

/// Serialize a payload to the compact JSON stored in the ledger.
pub(crate) fn payload<T: Serialize>(value: &T) -> Result<String, KernelError> {
    serde_json::to_string(value).map_err(KernelError::from)
}

/// Text that may quote refused input: the ledger only grows, so refusals must stay small.
pub(crate) fn bounded(text: &str) -> String {
    const MAX_CHARS: usize = 300;
    match text.char_indices().nth(MAX_CHARS) {
        None => text.to_owned(),
        Some((end, _)) => format!("{}...", &text[..end]),
    }
}
