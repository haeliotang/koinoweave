// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Domain views, requests and reports returned by the kernel.

use crate::clock::TimeAssessment;
use crate::error::KernelError;
use kw_contract::{Action, Digest, EvidenceKind, ResourceClass, Unit};
use kw_settlement::ReconciliationReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Lifecycle status of a locally held capability.
///
/// There is deliberately no `SETTLED` status: offline acceptance is provisional
/// and final settlement belongs to an authorized process outside the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityStatus {
    /// Signature, trust, policy and time checks passed; the capability may be used.
    Admitted,
    /// Retained but not usable: time confidence or policy could not be established.
    Quarantined,
    /// At least one local delivery receipt exists; awaiting reconciliation.
    PendingReconciliation,
    /// Reconciliation found contradictions involving this capability. Preserved for review.
    Conflict,
    /// Reconciliation found no conflict in the observed set; still awaiting an
    /// authorized settlement decision. This is NOT final settlement.
    ReconciledPendingAuthority,
}

impl CapabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::Quarantined => "QUARANTINED",
            Self::PendingReconciliation => "PENDING_RECONCILIATION",
            Self::Conflict => "CONFLICT",
            Self::ReconciledPendingAuthority => "RECONCILED_PENDING_AUTHORITY",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ADMITTED" => Some(Self::Admitted),
            "QUARANTINED" => Some(Self::Quarantined),
            "PENDING_RECONCILIATION" => Some(Self::PendingReconciliation),
            "CONFLICT" => Some(Self::Conflict),
            "RECONCILED_PENDING_AUTHORITY" => Some(Self::ReconciledPendingAuthority),
            _ => None,
        }
    }
}

impl std::fmt::Display for CapabilityStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of ingesting a capability envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdmissionOutcome {
    Admitted,
    Quarantined,
    AlreadyIngested,
}

impl AdmissionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::Quarantined => "QUARANTINED",
            Self::AlreadyIngested => "ALREADY_INGESTED",
        }
    }
}

impl std::fmt::Display for AdmissionOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A capability as stored locally, with a record of local use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityView {
    pub envelope_id: String,
    pub canonical_digest: String,
    pub issuer_id: String,
    pub key_id: String,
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
    pub local_uses: u32,
    pub local_executed_quantity: u64,
    pub status: CapabilityStatus,
    pub conflict_flag: bool,
    pub imported_at_unix: i64,
}

/// Report returned by `import_capability`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub capability: CapabilityView,
    pub outcome: AdmissionOutcome,
    pub time: TimeAssessment,
    pub note: String,
}

/// Physical stock on hand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockView {
    pub item_id: String,
    pub resource_class: String,
    pub unit: String,
    pub total: u64,
    pub reserved: u64,
    pub delivered: u64,
    pub available: u64,
    pub registered_at_unix: i64,
}

/// Request to prepare a delivery from a capability and a stock item.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryRequest {
    /// `sha256:` digest of the admitted capability envelope.
    pub capability_digest: String,
    pub item_id: String,
    pub quantity: u64,
    /// Digest of the evidence object captured by the operator (photo/log hash).
    pub evidence_digest: Digest,
    pub evidence_kind: EvidenceKind,
    /// Declared witness key ids. Witness devices sign the prepared receipt draft
    /// independently; this list fixes the set before signing.
    pub witness_key_ids: Vec<String>,
}

/// A prepared (not yet committed) delivery. Witnesses sign
/// `receipt_draft` outside the kernel and return signatures for commit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryProposalView {
    pub proposal_id: String,
    pub capability_digest: String,
    pub item_id: String,
    pub quantity: u64,
    pub reservation_id: String,
    pub receipt_id: String,
    pub operation_id: String,
    pub status: String,
    pub receipt_draft: serde_json::Value,
    pub created_at_unix: i64,
}

/// A locally created or imported execution receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptView {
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
    pub origin: String,
    pub canonical_json: String,
    pub received_at_unix: i64,
}

/// One problem encountered while importing a bundle.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportIssue {
    pub item: String,
    pub code: String,
    pub detail: String,
}

/// Report returned by `import_receipt_bundle`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ImportReport {
    pub bundle_id: String,
    pub capabilities_imported: u32,
    pub capabilities_quarantined: u32,
    pub capabilities_already_ingested: u32,
    pub receipts_imported: u32,
    pub receipts_duplicate: u32,
    pub receipts_rejected: u32,
    pub issues: Vec<ImportIssue>,
}

/// Reconciliation summary. The `report` is provisional evidence, never a
/// settlement decision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconciliationSummary {
    pub report: ReconciliationReport,
    /// Conflict ids that were newly recorded by this reconciliation run.
    pub new_conflict_ids: Vec<String>,
    /// Capability digest -> status after reconciliation (known capabilities only).
    pub capability_statuses: BTreeMap<String, CapabilityStatus>,
}

/// Device status snapshot for CLI/daemon display.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub device_id: String,
    pub device_name: String,
    pub device_key_id: String,
    pub device_public_key_hex: String,
    pub data_dir: String,
    pub event_count: u64,
    pub last_event_seq: Option<u64>,
    pub pending_outbox: u64,
    pub time: TimeAssessment,
    pub table_counts: BTreeMap<String, u64>,
    pub capability_status_counts: BTreeMap<String, u32>,
}

/// Opt-in minimal audit snapshot for a Traceweave-style exporter.
///
/// Contains no secret material. Disclosure policy belongs to the operator; the
/// kernel never exports automatically.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditSnapshot {
    pub format: String,
    pub device_id: String,
    pub device_name: String,
    pub device_key_id: String,
    pub exported_at_unix: i64,
    pub chain_verified: bool,
    pub events: Vec<kw_ledger::EventRecord>,
    pub receipts: Vec<serde_json::Value>,
    pub capabilities: Vec<serde_json::Value>,
}

/// Parse a resource class from its wire string (`KW-1205` on failure).
pub fn parse_resource_class(value: &str) -> Result<ResourceClass, KernelError> {
    match value {
        "FOOD" => Ok(ResourceClass::Food),
        "WATER" => Ok(ResourceClass::Water),
        "MEDICAL" => Ok(ResourceClass::Medical),
        "SHELTER" => Ok(ResourceClass::Shelter),
        "COMMUNICATIONS" => Ok(ResourceClass::Communications),
        "OTHER" => Ok(ResourceClass::Other),
        _ => Err(KernelError::new(
            kw_contract::ErrorCode::ResourceClassUnknown,
            format!("unknown resource class `{value}`"),
        )),
    }
}

/// Parse a unit from its wire string (`KW-1206` on failure).
pub fn parse_unit(value: &str) -> Result<Unit, KernelError> {
    match value {
        "RATION" => Ok(Unit::Ration),
        "LITER" => Ok(Unit::Liter),
        "DOSE" => Ok(Unit::Dose),
        "BED_NIGHT" => Ok(Unit::BedNight),
        "UNIT" => Ok(Unit::Unit),
        _ => Err(KernelError::new(
            kw_contract::ErrorCode::UnitUnknown,
            format!("unknown unit `{value}`"),
        )),
    }
}

/// Parse a capability action from its wire string (`KW-6005` on failure).
pub fn parse_action(value: &str) -> Result<Action, KernelError> {
    match value {
        "RELEASE_RESOURCE" => Ok(Action::ReleaseResource),
        "PROVISION_SAFEHOUSE" => Ok(Action::ProvisionSafehouse),
        "DEPLOY_MEDICAL_SUPPORT" => Ok(Action::DeployMedicalSupport),
        _ => Err(KernelError::new(
            kw_contract::ErrorCode::UnsupportedAction,
            format!("unsupported capability action `{value}`"),
        )),
    }
}

/// Convenience bundle metadata type used by the CLI when listing receipts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundleHeader {
    pub bundle_id: String,
    pub created_at_unix: i64,
    pub origin_device_id: String,
}
