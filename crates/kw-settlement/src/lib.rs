// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! # KW-Settlement — provisional receipt reconciliation for the Koinoweave offline protocol
//!
//! This crate reconciles an observed set of execution receipts against locally known capability
//! quotas. It is deliberately **not** a settlement engine:
//!
//! * Offline acceptance is provisional. A locally "consistent" observation set is never final
//!   settlement; it only means that *this set of observed receipts* contains no detectable
//!   conflict.
//! * Every conflict is preserved as a [`Conflict`] record that references the receipts involved.
//!   Reconciliation never deletes, rewrites, or silently resolves an earlier claim.
//! * Receipts that cannot be attributed to a known capability are not dropped. They are
//!   preserved under a synthetic capability entry keyed by digest, so a caller can tell
//!   "nothing observed" apart from "observed but unresolved".
//!
//! The report is a pure deterministic function of its inputs: no clock, no network, no random
//! state, no hash-map iteration order. Input order never affects the output or the digests.
//!
//! ## Status vocabulary
//!
//! [`ObservedSetStatus`] has exactly two variants and **no `Settled` variant**, by design.
//! Final settlement requires reconciliation evidence plus policy authority that an offline node
//! does not possess; see `docs/adr/0004-provisional-settlement.md`. In particular:
//!
//! * [`ObservedSetStatus::NoConflictDetected`] means "no conflict was found in this observed
//!   set". It does **not** mean the receipts are true, complete, or settled. A missing
//!   consumption record can still make an apparently clean set wrong.
//! * [`ObservedSetStatus::ConflictsPendingReview`] means at least one conflict was detected and
//!   preserved for human review.
//!
//! Any caller that needs to record final settlement must do so through a separate
//! policy-authority path (reserved and not implemented in v0.1). This crate never emits such a
//! state; if a caller attempts to treat a report as final, that is a protocol error
//! (`KW-3011 SETTLEMENT_NOT_FINAL`), not a result of this module.
//!
//! ## Reconciliation rules
//!
//! Receipts are grouped by [`ReceiptObservation::capability_digest`]. Each group is reconciled
//! against the quota with the same digest:
//!
//! | Detection | Kind | Severity |
//! | --- | --- | --- |
//! | Receipt digest appears more than once | [`ConflictKind::DuplicateReceiptDigest`] | Critical |
//! | One `operation_id` claimed by more than one receipt id | [`ConflictKind::DuplicateOperation`] | Critical |
//! | Sum of receipt quantities exceeds `maximum_quantity` | [`ConflictKind::OverQuantity`] | Critical |
//! | Receipt count exceeds `maximum_offline_uses` | [`ConflictKind::OverUse`] | Critical |
//! | Execution time outside the capability validity window | [`ConflictKind::TimeAnomaly`] | Warning |
//! | Effective (verified) witness count below `minimum_witnesses` | [`ConflictKind::WitnessShortfall`] | Warning |
//! | Resource class or unit differs from the quota | [`ConflictKind::ResourceMismatch`] | Critical |
//! | Receipt digest belongs to no supplied quota | [`ConflictKind::UnknownCapability`] | Critical |
//!
//! Time anomalies and witness shortfalls are Warning, not Critical: unreliable time or missing
//! corroboration is evidence for review, not proof of fraud or of a bad receipt.
//!
//! ## Determinism and hashing
//!
//! Two identical calls to [`reconcile`] (same contents, any input order) return exactly equal
//! reports, including all digests. Reports use these deterministic digests:
//!
//! * `conflict_id` = `"sha256:" + lowercase hex(SHA-256(s))` where `s` is the UTF-8 string
//!   `kw-conflict-v1|<capability_digest>|<kind>|<sorted receipt ids joined by ','>|<observed>|<limit>`.
//!   `<kind>` is the stable string from [`ConflictKind::as_str`]. The free-text `detail` is not
//!   part of the id.
//! * capability entry `digest` = SHA-256 over a length-prefixed field sequence: the domain tag
//!   `kw-reconciliation-capability-v1`, then `capability_id`, `capability_digest`,
//!   `receipts_observed`, `total_quantity`, the status string, then every conflict id sorted
//!   ascending. Each field is encoded as 8-byte little-endian byte length followed by its UTF-8
//!   bytes, which is unambiguous even for identifiers containing separators.
//! * report `digest` = the same length-prefixed encoding over `kw-reconciliation-report-v1`,
//!   `generated_at_unix`, `receipts_observed`, `conflicts_total`, then for each capability in
//!   report order: capability digest, capability id, receipts observed, total quantity, status,
//!   the capability entry digest, and the conflict count.
//!
//! Conflict ids are computed from sorted, deduplicated receipt ids so that receipt input order
//! never leaks into the protocol surface.
//!
//! ## Error codes
//!
//! [`conflict_code`] maps each [`ConflictKind`] to a stable code from
//! `docs/protocols/error-codes.md`:
//!
//! | Kind | Code |
//! | --- | --- |
//! | [`ConflictKind::UnknownCapability`] | `KW-3003` |
//! | [`ConflictKind::WitnessShortfall`] | `KW-3005` |
//! | [`ConflictKind::TimeAnomaly`] | `KW-3006` |
//! | [`ConflictKind::OverUse`] | `KW-3007` |
//! | [`ConflictKind::OverQuantity`] | `KW-3008` |
//! | [`ConflictKind::DuplicateOperation`] | `KW-3009` |
//! | [`ConflictKind::DuplicateReceiptDigest`] | `KW-3010` |
//! | [`ConflictKind::ResourceMismatch`] | `KW-3012` |

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

/// The authorization limits a capability places on offline use.
///
/// The quota is supplied by the kernel after validating the capability envelope. All
/// identifiers and digests are opaque strings; this crate does not verify signatures or
/// registry membership.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CapabilityQuota {
    /// Opaque capability identifier (kernel-validated).
    pub capability_id: String,
    /// Digest of the exact capability envelope this quota was derived from
    /// (`sha256:<lowercase hex>`).
    pub capability_digest: String,
    /// Resource class the capability authorizes, e.g. `FOOD`.
    pub resource_class: String,
    /// Unit the authorized quantity is counted in, e.g. `RATION`.
    pub unit: String,
    /// Maximum total quantity the capability authorizes across all uses.
    pub maximum_quantity: u64,
    /// Maximum number of offline uses (receipts) the capability authorizes.
    pub maximum_offline_uses: u32,
    /// Minimum number of witness signatures required for a receipt to be fully corroborated.
    /// Zero means no witness policy is enforced.
    pub minimum_witnesses: u32,
    /// Inclusive lower bound of the capability validity window (Unix seconds, UTC).
    pub not_before_unix: i64,
    /// Inclusive upper bound of the capability validity window (Unix seconds, UTC).
    pub expires_at_unix: i64,
}

/// Where a receipt observation came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReceiptSource {
    /// The receipt was produced on this device.
    Local,
    /// The receipt arrived from another device (bundle, file, carrier).
    Imported,
}

/// One observed execution receipt, reduced to the fields reconciliation needs.
///
/// A receipt is a device-signed claim that a delivery operation happened. It is evidence, not
/// proof that physical goods reached a person, and reconciliation treats it as a claim.
///
/// The string fields that are enums in the wire schema (`time_confidence`,
/// `execution_status`) are carried as opaque strings here because structural validation belongs
/// to `kw-contract` and the kernel. Recognized values are documented on each field.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReceiptObservation {
    /// Opaque receipt identifier (kernel-validated).
    pub receipt_id: String,
    /// Digest of the exact signed receipt (`sha256:<lowercase hex>`); the receipt's identity.
    pub receipt_digest: String,
    /// Digest of the capability the receipt was executed under.
    pub capability_digest: String,
    /// Identifier of the logical operation this receipt records.
    pub operation_id: String,
    /// Quantity claimed by this receipt.
    pub quantity: u64,
    /// Resource class claimed by the receipt.
    pub resource_class: String,
    /// Unit claimed by the receipt.
    pub unit: String,
    /// Key identifier of the executor that signed the receipt.
    pub executor_key_id: String,
    /// Claimed execution time (Unix seconds, UTC).
    pub executed_at_unix: i64,
    /// Time-confidence string as carried by the receipt:
    /// `TRUSTED_ANCHOR`, `DEGRADED`, or `UNVERIFIED`.
    pub time_confidence: String,
    /// Number of distinct witnesses that count now: verified under the kernel's rules, not the
    /// executor, key not compromised, holding an unrevoked witness role. It is not the number of
    /// witness entries the receipt carries; anyone can add entries.
    pub effective_witness_count: u32,
    /// Execution status string as carried by the receipt:
    /// `LOCALLY_COMPLETED` or `PENDING_REVIEW`.
    pub execution_status: String,
    /// Whether the receipt was observed locally or imported.
    pub source: ReceiptSource,
}

/// The kind of conflict detected between observed receipts and a capability quota.
///
/// Variants are ordered semantically, and the derived [`Ord`] is used only to sort conflicts
/// deterministically. The wire-facing string is [`ConflictKind::as_str`].
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum ConflictKind {
    /// The sum of observed receipt quantities exceeds `maximum_quantity`.
    OverQuantity,
    /// The number of observed receipts exceeds `maximum_offline_uses`.
    OverUse,
    /// Two different receipts claim the same `operation_id`.
    DuplicateOperation,
    /// The same receipt digest appears more than once in the observed set.
    DuplicateReceiptDigest,
    /// A receipt's execution time is outside the capability validity window.
    TimeAnomaly,
    /// A receipt has fewer effective (verified) witnesses than `minimum_witnesses` requires.
    WitnessShortfall,
    /// A receipt's resource class or unit differs from the capability quota.
    ResourceMismatch,
    /// A receipt references a capability digest that is not in the supplied quota set.
    UnknownCapability,
}

impl ConflictKind {
    /// Returns the stable protocol string for this conflict kind.
    ///
    /// These strings are part of every conflict id, so changing or reordering them is a
    /// protocol-breaking change. The values match the variant names in SCREAMING_SNAKE_CASE.
    pub fn as_str(self) -> &'static str {
        match self {
            ConflictKind::OverQuantity => "OVER_QUANTITY",
            ConflictKind::OverUse => "OVER_USE",
            ConflictKind::DuplicateOperation => "DUPLICATE_OPERATION",
            ConflictKind::DuplicateReceiptDigest => "DUPLICATE_RECEIPT_DIGEST",
            ConflictKind::TimeAnomaly => "TIME_ANOMALY",
            ConflictKind::WitnessShortfall => "WITNESS_SHORTFALL",
            ConflictKind::ResourceMismatch => "RESOURCE_MISMATCH",
            ConflictKind::UnknownCapability => "UNKNOWN_CAPABILITY",
        }
    }
}

/// How urgently a preserved conflict should be reviewed.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Severity {
    /// Informational observation; no policy breach.
    Info,
    /// Evidence for review, but not proof of fraud or a policy breach (for example unreliable
    /// time or missing corroborating witnesses).
    Warning,
    /// A limit or binding was contradicted (over quantity/use, duplicate claims, unknown
    /// capability, resource mismatch).
    Critical,
}

/// One preserved conflict between the observed receipt set and a capability quota.
///
/// A conflict is evidence for human review. It records what was observed and what limit it was
/// compared with; reconciliation never resolves it automatically and never removes it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Conflict {
    /// Deterministic conflict identity (`sha256:<lowercase hex>`); see the crate docs for the
    /// exact hashed format. The free-text `detail` is not part of the id.
    pub conflict_id: String,
    /// What kind of conflict was detected.
    pub kind: ConflictKind,
    /// How urgent the conflict is.
    pub severity: Severity,
    /// Capability id the conflict is attributed to. Unknown-capability entries use
    /// `unknown:<capability_digest>`.
    pub capability_id: String,
    /// Sorted, deduplicated ids of the receipts involved in this conflict.
    pub receipt_ids: Vec<String>,
    /// The measured quantity/count that contradicted the limit.
    pub observed: u64,
    /// The quota limit that was contradicted; `0` when the conflict is categorical rather than
    /// a limit comparison.
    pub limit: u64,
    /// Human-readable detail. This is descriptive evidence and is deliberately excluded from
    /// `conflict_id`.
    pub detail: String,
}

/// Provisional status of one capability's observed receipt set.
///
/// There is deliberately no `Settled` variant. See the crate docs: a status of
/// [`ObservedSetStatus::NoConflictDetected`] is a statement about *this observed set only*, not
/// final settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ObservedSetStatus {
    /// No conflict was detected in the observed receipt set. This is **not** settlement.
    NoConflictDetected,
    /// At least one conflict was detected and preserved for review.
    ConflictsPendingReview,
}

impl ObservedSetStatus {
    /// Returns the stable protocol string for this status.
    ///
    /// The strings are used in capability-entry and report digests, so changing them changes
    /// every digest that contains them.
    pub fn as_str(self) -> &'static str {
        match self {
            ObservedSetStatus::NoConflictDetected => "NO_CONFLICT_DETECTED",
            ObservedSetStatus::ConflictsPendingReview => "CONFLICTS_PENDING_REVIEW",
        }
    }
}

/// Provisional reconciliation result for one capability (or one unknown capability digest).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CapabilityReconciliation {
    /// Capability identifier, or `unknown:<capability_digest>` for receipts that could not be
    /// attributed to a supplied quota.
    pub capability_id: String,
    /// Capability digest the receipts were grouped under.
    pub capability_digest: String,
    /// Number of observed receipts in this group (saturating at `u32::MAX` for absurd inputs).
    pub receipts_observed: u32,
    /// Sum of observed receipt quantities (saturating on arithmetic overflow).
    pub total_quantity: u64,
    /// Provisional status of this capability's observed set.
    pub status: ObservedSetStatus,
    /// Preserved conflicts, sorted by `(kind, conflict_id)`.
    pub conflicts: Vec<Conflict>,
    /// Deterministic digest of this entry's fields and conflict ids; see the crate docs.
    pub digest: String,
}

/// Complete provisional reconciliation report over an observed receipt set.
///
/// The report is a pure deterministic value: equal inputs (in any order) produce equal reports.
/// It says what was observed and which conflicts were preserved. It does **not** settle
/// anything, and its `NoConflictDetected` status must never be presented as final settlement.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReconciliationReport {
    /// Caller-supplied generation time (Unix seconds, UTC); never read from the system clock
    /// inside this crate.
    pub generated_at_unix: i64,
    /// Total number of receipt observations processed (including duplicates and unknowns).
    pub receipts_observed: u64,
    /// Per-capability results, sorted by `(capability_digest, capability_id)`.
    pub capabilities: Vec<CapabilityReconciliation>,
    /// Total number of preserved conflicts across all capabilities.
    pub conflicts_total: u64,
    /// Deterministic digest of the whole report; see the crate docs.
    pub digest: String,
}

/// Returns the stable protocol error code for a conflict kind.
///
/// Codes come from the closed registry in `docs/protocols/error-codes.md` and are part of the
/// protocol surface.
pub fn conflict_code(kind: ConflictKind) -> &'static str {
    match kind {
        ConflictKind::OverQuantity => "KW-3008",
        ConflictKind::OverUse => "KW-3007",
        ConflictKind::DuplicateOperation => "KW-3009",
        ConflictKind::DuplicateReceiptDigest => "KW-3010",
        ConflictKind::TimeAnomaly => "KW-3006",
        ConflictKind::WitnessShortfall => "KW-3005",
        ConflictKind::ResourceMismatch => "KW-3012",
        ConflictKind::UnknownCapability => "KW-3003",
    }
}

/// Reconciles an observed receipt set against locally known capability quotas.
///
/// Every distinct capability digest in `quotas` produces one [`CapabilityReconciliation`] entry,
/// even when no receipts were observed for it (`receipts_observed == 0`, status
/// `NoConflictDetected`). This keeps an empty observation visible instead of silently absent.
/// Receipts whose capability digest is absent from `quotas` are preserved under synthetic
/// `unknown:<digest>` entries and produce a Critical [`ConflictKind::UnknownCapability`]; they
/// are never dropped.
///
/// The function is deterministic and pure: `generated_at_unix` is the only time value, it is
/// never read from the clock here, and permuting `quotas` or `receipts` does not change the
/// report. Within each capability, receipts are sorted by `(receipt_digest, receipt_id)` and all
/// receipt-id lists in conflicts are sorted and deduplicated before hashing.
///
/// If `quotas` contains more than one quota with the same `capability_digest` (the kernel
/// registry must prevent this), the deterministically first quota by
/// `(capability_digest, capability_id)` is used and the others are ignored; see the crate docs.
///
/// The returned report is provisional. `NoConflictDetected` does not mean settled.
pub fn reconcile(
    quotas: &[CapabilityQuota],
    receipts: &[ReceiptObservation],
    generated_at_unix: i64,
) -> ReconciliationReport {
    let mut receipts_by_digest: BTreeMap<&str, Vec<&ReceiptObservation>> = BTreeMap::new();
    for receipt in receipts {
        receipts_by_digest
            .entry(receipt.capability_digest.as_str())
            .or_default()
            .push(receipt);
    }

    // Select exactly one quota per capability digest, deterministically.
    let mut sorted_quotas: Vec<&CapabilityQuota> = quotas.iter().collect();
    sorted_quotas.sort_by(|a, b| {
        (a.capability_digest.as_str(), a.capability_id.as_str())
            .cmp(&(b.capability_digest.as_str(), b.capability_id.as_str()))
    });
    let mut quota_by_digest: BTreeMap<&str, &CapabilityQuota> = BTreeMap::new();
    for quota in sorted_quotas {
        quota_by_digest
            .entry(quota.capability_digest.as_str())
            .or_insert(quota);
    }

    let mut capabilities: Vec<CapabilityReconciliation> = Vec::new();
    for (digest, quota) in &quota_by_digest {
        let observed = receipts_by_digest.get(*digest).cloned().unwrap_or_default();
        capabilities.push(reconcile_known_capability(quota, observed));
    }
    for (digest, observed) in &receipts_by_digest {
        if quota_by_digest.contains_key(*digest) {
            continue;
        }
        capabilities.push(reconcile_unknown_capability(digest, observed));
    }
    capabilities.sort_by(|a, b| {
        (a.capability_digest.as_str(), a.capability_id.as_str())
            .cmp(&(b.capability_digest.as_str(), b.capability_id.as_str()))
    });

    let conflicts_total = capabilities
        .iter()
        .map(|capability| capability.conflicts.len() as u64)
        .sum::<u64>();
    let receipts_observed = receipts.len() as u64;

    let mut report_fields: Vec<String> = vec![
        "kw-reconciliation-report-v1".to_owned(),
        generated_at_unix.to_string(),
        receipts_observed.to_string(),
        conflicts_total.to_string(),
    ];
    for capability in &capabilities {
        report_fields.push(capability.capability_digest.clone());
        report_fields.push(capability.capability_id.clone());
        report_fields.push(capability.receipts_observed.to_string());
        report_fields.push(capability.total_quantity.to_string());
        report_fields.push(capability.status.as_str().to_owned());
        report_fields.push(capability.digest.clone());
        report_fields.push(capability.conflicts.len().to_string());
    }
    let field_refs: Vec<&str> = report_fields.iter().map(String::as_str).collect();
    let digest = hash_fields(&field_refs);

    ReconciliationReport {
        generated_at_unix,
        receipts_observed,
        capabilities,
        conflicts_total,
        digest,
    }
}

/// Reconciles one known capability group.
fn reconcile_known_capability(
    quota: &CapabilityQuota,
    mut observed: Vec<&ReceiptObservation>,
) -> CapabilityReconciliation {
    observed.sort_by(|a, b| {
        (a.receipt_digest.as_str(), a.receipt_id.as_str())
            .cmp(&(b.receipt_digest.as_str(), b.receipt_id.as_str()))
    });

    let mut conflicts: Vec<Conflict> = Vec::new();

    // Same receipt digest observed more than once.
    let mut by_receipt_digest: BTreeMap<&str, Vec<&ReceiptObservation>> = BTreeMap::new();
    for receipt in &observed {
        by_receipt_digest
            .entry(receipt.receipt_digest.as_str())
            .or_default()
            .push(receipt);
    }
    for (receipt_digest, group) in &by_receipt_digest {
        if group.len() > 1 {
            conflicts.push(build_conflict(
                &quota.capability_digest,
                &quota.capability_id,
                ConflictKind::DuplicateReceiptDigest,
                Severity::Critical,
                sorted_receipt_ids(group),
                group.len() as u64,
                1,
                format!(
                    "receipt digest {receipt_digest} appears {} times in the observed set; duplicate observations are preserved, not dropped",
                    group.len()
                ),
            ));
        }
    }

    // Same operation id claimed by more than one receipt id.
    let mut by_operation: BTreeMap<&str, Vec<&ReceiptObservation>> = BTreeMap::new();
    for receipt in &observed {
        by_operation
            .entry(receipt.operation_id.as_str())
            .or_default()
            .push(receipt);
    }
    for (operation_id, group) in &by_operation {
        let receipt_ids = sorted_receipt_ids(group);
        if receipt_ids.len() > 1 {
            let detail = format!(
                "operation_id {operation_id} is claimed by more than one receipt: {}",
                receipt_ids.join(", ")
            );
            conflicts.push(build_conflict(
                &quota.capability_digest,
                &quota.capability_id,
                ConflictKind::DuplicateOperation,
                Severity::Critical,
                receipt_ids,
                group.len() as u64,
                1,
                detail,
            ));
        }
    }

    let total_quantity = observed.iter().fold(0u64, |total, receipt| {
        total.saturating_add(receipt.quantity)
    });
    if total_quantity > quota.maximum_quantity {
        conflicts.push(build_conflict(
            &quota.capability_digest,
            &quota.capability_id,
            ConflictKind::OverQuantity,
            Severity::Critical,
            sorted_receipt_ids(&observed),
            total_quantity,
            quota.maximum_quantity,
            format!(
                "observed quantity {total_quantity} exceeds capability maximum_quantity {}",
                quota.maximum_quantity
            ),
        ));
    }

    let receipt_count = observed.len() as u64;
    let maximum_offline_uses = u64::from(quota.maximum_offline_uses);
    if receipt_count > maximum_offline_uses {
        conflicts.push(build_conflict(
            &quota.capability_digest,
            &quota.capability_id,
            ConflictKind::OverUse,
            Severity::Critical,
            sorted_receipt_ids(&observed),
            receipt_count,
            maximum_offline_uses,
            format!(
                "observed {receipt_count} receipts exceed maximum_offline_uses {}",
                quota.maximum_offline_uses
            ),
        ));
    }

    // Execution time outside the capability validity window.
    let anomalous: Vec<&ReceiptObservation> = observed
        .iter()
        .copied()
        .filter(|receipt| {
            receipt.executed_at_unix < quota.not_before_unix
                || receipt.executed_at_unix > quota.expires_at_unix
        })
        .collect();
    if !anomalous.is_empty() {
        conflicts.push(build_conflict(
            &quota.capability_digest,
            &quota.capability_id,
            ConflictKind::TimeAnomaly,
            Severity::Warning,
            sorted_receipt_ids(&anomalous),
            anomalous.len() as u64,
            0,
            format!(
                "{} receipt(s) executed outside the capability validity window [{}, {}]; reported as Warning, not as proven fraud",
                anomalous.len(),
                quota.not_before_unix,
                quota.expires_at_unix
            ),
        ));
    }

    // Fewer witnesses than the policy requires.
    if quota.minimum_witnesses > 0 {
        let short: Vec<&ReceiptObservation> = observed
            .iter()
            .copied()
            .filter(|receipt| receipt.effective_witness_count < quota.minimum_witnesses)
            .collect();
        if !short.is_empty() {
            let lowest = short
                .iter()
                .map(|receipt| receipt.effective_witness_count)
                .min()
                .unwrap_or(0);
            let pending_review = short
                .iter()
                .filter(|receipt| receipt.execution_status == "PENDING_REVIEW")
                .count();
            let pending_note = if pending_review > 0 {
                format!("; {pending_review} are already execution_status PENDING_REVIEW")
            } else {
                String::new()
            };
            conflicts.push(build_conflict(
                &quota.capability_digest,
                &quota.capability_id,
                ConflictKind::WitnessShortfall,
                Severity::Warning,
                sorted_receipt_ids(&short),
                u64::from(lowest),
                u64::from(quota.minimum_witnesses),
                format!(
                    "{} receipt(s) below minimum_witnesses {}; lowest effective witness count is {lowest}{pending_note}",
                    short.len(),
                    quota.minimum_witnesses
                ),
            ));
        }
    }

    // Resource class or unit differs from the capability quota.
    let mismatched: Vec<&ReceiptObservation> = observed
        .iter()
        .copied()
        .filter(|receipt| {
            receipt.resource_class != quota.resource_class || receipt.unit != quota.unit
        })
        .collect();
    if !mismatched.is_empty() {
        let mut variants: BTreeSet<(&str, &str)> = BTreeSet::new();
        for receipt in &mismatched {
            variants.insert((receipt.resource_class.as_str(), receipt.unit.as_str()));
        }
        let variant_list: Vec<String> = variants
            .iter()
            .map(|(resource_class, unit)| format!("{resource_class}/{unit}"))
            .collect();
        conflicts.push(build_conflict(
            &quota.capability_digest,
            &quota.capability_id,
            ConflictKind::ResourceMismatch,
            Severity::Critical,
            sorted_receipt_ids(&mismatched),
            mismatched.len() as u64,
            0,
            format!(
                "{} receipt(s) disagree with capability resource {}/{}; observed variants: {}",
                mismatched.len(),
                quota.resource_class,
                quota.unit,
                variant_list.join(", ")
            ),
        ));
    }

    conflicts
        .sort_by(|a, b| (a.kind, a.conflict_id.as_str()).cmp(&(b.kind, b.conflict_id.as_str())));
    let status = if conflicts.is_empty() {
        ObservedSetStatus::NoConflictDetected
    } else {
        ObservedSetStatus::ConflictsPendingReview
    };
    let receipts_observed = u32::try_from(observed.len()).unwrap_or(u32::MAX);
    let digest = capability_entry_digest(
        &quota.capability_id,
        &quota.capability_digest,
        receipts_observed,
        total_quantity,
        status,
        &conflicts,
    );

    CapabilityReconciliation {
        capability_id: quota.capability_id.clone(),
        capability_digest: quota.capability_digest.clone(),
        receipts_observed,
        total_quantity,
        status,
        conflicts,
        digest,
    }
}

/// Reconciles one unattributed capability-digest group into a synthetic entry.
fn reconcile_unknown_capability(
    capability_digest: &str,
    observed: &[&ReceiptObservation],
) -> CapabilityReconciliation {
    let capability_id = format!("unknown:{capability_digest}");
    let mut observed = observed.to_vec();
    observed.sort_by(|a, b| {
        (a.receipt_digest.as_str(), a.receipt_id.as_str())
            .cmp(&(b.receipt_digest.as_str(), b.receipt_id.as_str()))
    });

    let total_quantity = observed.iter().fold(0u64, |total, receipt| {
        total.saturating_add(receipt.quantity)
    });
    let receipts_observed = u32::try_from(observed.len()).unwrap_or(u32::MAX);
    let conflicts = vec![build_conflict(
        capability_digest,
        &capability_id,
        ConflictKind::UnknownCapability,
        Severity::Critical,
        sorted_receipt_ids(&observed),
        observed.len() as u64,
        0,
        format!(
            "{} receipt(s) reference capability digest {capability_digest}, which is not present in the supplied quota set; they are preserved as unresolved rather than dropped",
            observed.len()
        ),
    )];
    let status = ObservedSetStatus::ConflictsPendingReview;
    let digest = capability_entry_digest(
        &capability_id,
        capability_digest,
        receipts_observed,
        total_quantity,
        status,
        &conflicts,
    );

    CapabilityReconciliation {
        capability_id,
        capability_digest: capability_digest.to_owned(),
        receipts_observed,
        total_quantity,
        status,
        conflicts,
        digest,
    }
}

/// Builds a [`Conflict`], sorting and deduplicating its receipt ids and computing its id.
#[allow(clippy::too_many_arguments)]
fn build_conflict(
    capability_digest: &str,
    capability_id: &str,
    kind: ConflictKind,
    severity: Severity,
    mut receipt_ids: Vec<String>,
    observed: u64,
    limit: u64,
    detail: String,
) -> Conflict {
    receipt_ids.sort();
    receipt_ids.dedup();
    let conflict_id = conflict_id(capability_digest, kind, &receipt_ids, observed, limit);
    Conflict {
        conflict_id,
        kind,
        severity,
        capability_id: capability_id.to_owned(),
        receipt_ids,
        observed,
        limit,
        detail,
    }
}

/// Computes the deterministic conflict id from the documented pipe-delimited format.
fn conflict_id(
    capability_digest: &str,
    kind: ConflictKind,
    receipt_ids: &[String],
    observed: u64,
    limit: u64,
) -> String {
    let joined_ids = receipt_ids.join(",");
    let observed = observed.to_string();
    let limit = limit.to_string();
    let payload = format!(
        "kw-conflict-v1|{capability_digest}|{}|{joined_ids}|{observed}|{limit}",
        kind.as_str()
    );
    sha256_prefixed(payload.as_bytes())
}

/// Computes the deterministic digest of one capability reconciliation entry.
fn capability_entry_digest(
    capability_id: &str,
    capability_digest: &str,
    receipts_observed: u32,
    total_quantity: u64,
    status: ObservedSetStatus,
    conflicts: &[Conflict],
) -> String {
    let mut fields: Vec<String> = vec![
        "kw-reconciliation-capability-v1".to_owned(),
        capability_id.to_owned(),
        capability_digest.to_owned(),
        receipts_observed.to_string(),
        total_quantity.to_string(),
        status.as_str().to_owned(),
    ];
    let mut conflict_ids: Vec<&str> = conflicts
        .iter()
        .map(|conflict| conflict.conflict_id.as_str())
        .collect();
    conflict_ids.sort_unstable();
    for conflict_id in conflict_ids {
        fields.push(conflict_id.to_owned());
    }
    let field_refs: Vec<&str> = fields.iter().map(String::as_str).collect();
    hash_fields(&field_refs)
}

/// Returns the sorted, deduplicated receipt ids of a group.
fn sorted_receipt_ids(receipts: &[&ReceiptObservation]) -> Vec<String> {
    let mut receipt_ids: Vec<String> = receipts
        .iter()
        .map(|receipt| receipt.receipt_id.clone())
        .collect();
    receipt_ids.sort();
    receipt_ids.dedup();
    receipt_ids
}

/// Hashes a length-prefixed field sequence: for each part, 8-byte little-endian byte length
/// followed by the part's UTF-8 bytes.
///
/// Length prefixes make the encoding unambiguous even when identifiers contain separators or
/// empty strings. The result is `sha256:<lowercase hex>`.
fn hash_fields(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Returns `sha256:<lowercase hex>` over `bytes`.
fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests;
