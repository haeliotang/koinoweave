// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Domain views, requests and reports returned by the kernel.

use crate::clock::TimeAssessment;
use crate::error::KernelError;
use kw_contract::{Action, Digest, EvidenceKind, ResourceClass, Unit};
use kw_settlement::{ReconciliationReport, UnacceptedReceipt};
use kw_storage::{CapabilityRow, ReceiptRow};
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
    pub content_digest: String,
    pub issuer_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub suite: String,
    /// `POST_QUANTUM`, `CLASSICAL_ONLY` or `NOT_ESTABLISHED`: the issuer's claim about the
    /// source record.
    pub assurance: String,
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
    /// `ACTIVE`, `SUSPENDED` or `REVOKED` (final): whether the authorization stood when it was
    /// last judged. Separate from `status`; a delivery needs `ADMITTED` and `ACTIVE`.
    pub authority_state: String,
    pub conflict_flag: bool,
    pub imported_at_unix: i64,
}

impl From<&CapabilityRow> for CapabilityView {
    fn from(row: &CapabilityRow) -> Self {
        Self {
            envelope_id: row.envelope_id.clone(),
            content_digest: row.content_digest.clone(),
            issuer_id: row.issuer_id.clone(),
            key_epoch: row.key_epoch,
            key_id: row.key_id.clone(),
            suite: row.suite.clone(),
            assurance: row.assurance.clone(),
            action: row.action.clone(),
            resource_class: row.resource_class.clone(),
            unit: row.unit.clone(),
            maximum_quantity: row.maximum_quantity,
            maximum_offline_uses: row.maximum_offline_uses,
            minimum_witnesses: row.minimum_witnesses,
            allow_pending_review: row.allow_pending_review,
            time_policy: row.time_policy.clone(),
            not_before_unix: row.not_before_unix,
            expires_at_unix: row.expires_at_unix,
            local_uses: row.local_uses,
            local_executed_quantity: row.local_executed_quantity,
            status: CapabilityStatus::parse(&row.status).unwrap_or(CapabilityStatus::Quarantined),
            authority_state: row.authority_state.as_str().to_owned(),
            conflict_flag: row.conflict_flag,
            imported_at_unix: row.imported_at_unix,
        }
    }
}

/// A trusted issuer. The key fields are those of the key in force and absent if the identity is
/// not ACTIVE; `state` is the state of the identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustIssuerView {
    pub identity_id: String,
    pub label: String,
    pub key_epoch: Option<u32>,
    pub key_id: Option<String>,
    pub suite: Option<String>,
    pub accepted_policy_digests: Vec<String>,
    pub accepted_assurance: Vec<String>,
    pub valid_from_unix: Option<i64>,
    pub valid_until_unix: Option<i64>,
    pub revoked_at_unix: Option<i64>,
    pub state: String,
    pub added_at_unix: i64,
}

/// A peer. Key fields and `state` as in [`TrustIssuerView`]; `roles` are the unrevoked ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerView {
    pub identity_id: String,
    pub label: String,
    pub key_epoch: Option<u32>,
    pub key_id: Option<String>,
    pub suite: Option<String>,
    pub roles: Vec<String>,
    pub revoked_at_unix: Option<i64>,
    pub state: String,
    pub added_at_unix: i64,
}

/// Result of importing identity records.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityImportReport {
    pub identity_id: String,
    /// State of the identity afterwards.
    pub state: String,
    pub records_added: u32,
    pub records_known: u32,
    pub issues: Vec<ImportIssue>,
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
    /// `sha256:` content digest of the admitted capability envelope.
    pub capability_digest: String,
    pub item_id: String,
    pub quantity: u64,
    /// Digest of the evidence object captured by the operator (photo/log hash).
    pub evidence_digest: Digest,
    pub evidence_kind: EvidenceKind,
    /// Identity ids of the witnesses. Their devices sign the prepared receipt draft
    /// independently; preparing fixes the set and the current key of each.
    pub witness_identity_ids: Vec<String>,
}

/// A prepared (not yet committed) delivery. Witnesses sign
/// `receipt_draft` outside the kernel and return signature blocks for commit.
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
    pub executor_identity_id: String,
    pub executor_key_epoch: u32,
    pub executor_key_id: String,
    /// Time of commit, claimed by the executor. `executed_at_unix` is the time of preparation.
    pub signed_at_unix: i64,
    pub executed_at_unix: i64,
    pub time_confidence: String,
    pub execution_status: String,
    pub witness_count: u32,
    /// Fixed when the receipt was stored. Reconciliation counts again.
    pub verified_witness_count: u32,
    pub origin: String,
    pub canonical_json: String,
    pub received_at_unix: i64,
}

impl From<&ReceiptRow> for ReceiptView {
    fn from(row: &ReceiptRow) -> Self {
        Self {
            receipt_id: row.receipt_id.clone(),
            receipt_digest: row.receipt_digest.clone(),
            capability_digest: row.capability_digest.clone(),
            operation_id: row.operation_id.clone(),
            quantity: row.quantity,
            resource_class: row.resource_class.clone(),
            unit: row.unit.clone(),
            executor_identity_id: row.executor_identity_id.clone(),
            executor_key_epoch: row.executor_key_epoch,
            executor_key_id: row.executor_key_id.clone(),
            signed_at_unix: row.signed_at_unix,
            executed_at_unix: row.executed_at_unix,
            time_confidence: row.time_confidence.clone(),
            execution_status: row.execution_status.clone(),
            witness_count: row.witness_count,
            verified_witness_count: row.verified_witness_count,
            origin: row.origin.clone(),
            canonical_json: row.canonical_json.clone(),
            received_at_unix: row.received_at_unix,
        }
    }
}

/// One refused part of an imported file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportIssue {
    /// `identity_record`, `capability` or `receipt`.
    pub kind: String,
    /// Index in the array of that kind.
    pub position: u64,
    /// The id that the item claims, if it has a readable one.
    pub item: Option<String>,
    pub code: String,
    pub detail: String,
}

impl ImportIssue {
    pub(crate) fn new(
        kind: &str,
        position: usize,
        item: Option<&str>,
        error: &KernelError,
    ) -> Self {
        Self {
            kind: kind.to_owned(),
            position: position as u64,
            item: item.map(crate::events::bounded),
            code: error.code().to_owned(),
            detail: crate::events::bounded(&error.detail()),
        }
    }
}

/// Report returned by `import_receipt_bundle`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ImportReport {
    pub bundle_id: String,
    pub identity_records_imported: u32,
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
    /// Receipts that a known identity signed and that are not accepted, sorted by digest. They are
    /// not counted and change no status, but they need review. The report has their number and
    /// digest.
    pub unaccepted_receipts: Vec<UnacceptedReceipt>,
    /// Conflict ids that were newly recorded by this reconciliation run.
    pub new_conflict_ids: Vec<String>,
    /// Capability digest -> status after reconciliation (known capabilities only).
    pub capability_statuses: BTreeMap<String, CapabilityStatus>,
}

/// Device status snapshot for CLI/daemon display. The key is the one this device holds; it is
/// the key in force only if `identity_diverged` is false.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub suite: String,
    pub public_key: String,
    pub wr_key_id: String,
    pub identity_state: String,
    /// All signing is stopped (`KW-8012`).
    pub identity_diverged: bool,
    /// What the key may sign now, by the names in the crypto policy. Empty if the identity is
    /// not ACTIVE or has diverged; a forbidden suite or purpose is missing too.
    #[serde(default)]
    pub signing_purposes: Vec<String>,
    pub device_name: String,
    pub data_dir: String,
    pub event_count: u64,
    pub last_event_seq: Option<u64>,
    pub pending_outbox: u64,
    pub time: TimeAssessment,
    pub table_counts: BTreeMap<String, u64>,
    pub capability_status_counts: BTreeMap<String, u32>,
    /// Receipts that a known identity signed and that are not accepted. They are not counted
    /// anywhere, but they need review.
    #[serde(default)]
    pub unaccepted_receipts: Vec<UnacceptedReceipt>,
}

/// Opt-in audit snapshot for a Traceweave-style exporter.
///
/// Contains no secret material. Disclosure policy belongs to the operator; the
/// kernel never exports automatically.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditSnapshot {
    /// `kw-audit-export/2`
    pub format: String,
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub suite: String,
    pub public_key: String,
    pub wr_key_id: String,
    pub device_name: String,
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
