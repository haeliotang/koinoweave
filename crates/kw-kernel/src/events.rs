// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable event payloads.
//!
//! Every state-changing kernel operation appends one or more events. Payloads
//! carry the full signed artifacts (canonical capability/receipt JSON) needed to
//! replay projections and re-verify signatures without consulting any remote
//! system. Event *semantics* are versioned by kind string; payload structs are
//! additive-only inside this crate.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Event kind tags. These strings are stored in the ledger and must not change.
pub mod kind {
    pub const DEVICE_INITIALIZED: &str = "device_initialized";
    pub const TRUST_ISSUER_ADDED: &str = "trust_issuer_added";
    pub const PEER_KEY_ADDED: &str = "peer_key_added";
    pub const TIME_ANCHOR_RECORDED: &str = "time_anchor_recorded";
    pub const STOCK_REGISTERED: &str = "stock_registered";
    pub const CAPABILITY_ADMITTED: &str = "capability_admitted";
    pub const CAPABILITY_QUARANTINED: &str = "capability_quarantined";
    pub const CAPABILITY_REJECTED: &str = "capability_rejected";
    pub const CAPABILITY_STATUS_CHANGED: &str = "capability_status_changed";
    pub const DELIVERY_PREPARED: &str = "delivery_prepared";
    pub const DELIVERY_CANCELLED: &str = "delivery_cancelled";
    pub const DELIVERY_REJECTED: &str = "delivery_rejected";
    pub const DELIVERY_COMMITTED: &str = "delivery_committed";
    pub const RECEIPT_INGESTED: &str = "receipt_ingested";
    pub const RECEIPT_REJECTED: &str = "receipt_rejected";
    pub const RECONCILIATION_COMPLETED: &str = "reconciliation_completed";
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInitialized {
    pub device_id: String,
    pub device_name: String,
    pub device_key_id: String,
    pub device_public_key_hex: String,
    pub created_at_unix: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustIssuerAdded {
    pub issuer_id: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub accepted_policy_digests: Vec<String>,
    pub valid_from_unix: Option<i64>,
    pub valid_until_unix: Option<i64>,
    pub added_at_unix: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerKeyAdded {
    pub key_id: String,
    pub public_key_hex: String,
    pub label: String,
    pub added_at_unix: i64,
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
    pub trust_ok: bool,
    pub policy_ok: bool,
    pub time_confidence: String,
    pub earliest_unix: i64,
    pub latest_unix: i64,
    pub reason_code: Option<String>,
    pub note: String,
    pub reevaluated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityDecision {
    pub envelope_id: String,
    pub canonical_digest: String,
    /// Complete canonical KW-001 envelope, so replay can re-verify it.
    pub canonical_json: String,
    pub status: String,
    pub decision: AdmissionDecision,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityRejected {
    pub envelope_id: Option<String>,
    pub claimed_digest: Option<String>,
    pub error_code: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityStatusChanged {
    pub canonical_digest: String,
    pub status: String,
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
    /// Complete canonical KW-002 receipt.
    pub receipt_json: String,
    pub executed_at_unix: i64,
    pub time_confidence: String,
    pub execution_status: String,
    pub witness_count: u32,
    pub verified_witness_count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptIngested {
    pub receipt_digest: String,
    pub canonical_json: String,
    pub origin: String,
    pub origin_device_hint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptRejected {
    pub receipt_digest: Option<String>,
    pub error_code: String,
    pub detail: String,
    pub origin_hint: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconciliationCompleted {
    pub run_id: String,
    pub report_digest: String,
    pub receipts_observed: u64,
    pub conflicts_total: u64,
    /// All conflict ids after the run (rows were replaced by this run).
    pub conflict_ids: Vec<String>,
    /// Final capability status by canonical digest, including unchanged ones.
    pub capability_statuses: BTreeMap<String, String>,
}

/// Serialize a payload to the compact JSON stored in the ledger.
pub(crate) fn payload<T: Serialize>(value: &T) -> Result<String, crate::error::KernelError> {
    serde_json::to_string(value).map_err(crate::error::KernelError::from)
}
