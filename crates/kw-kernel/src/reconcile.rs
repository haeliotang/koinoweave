// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reconciliation of the observed receipts against the capabilities held here.

use crate::authorize::{Act, authorize};
use crate::context::Tx;
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::exchange::{receipt_of_same_id, receipt_row, stored_capability, stored_receipt};
use crate::model::{CapabilityStatus, ReconciliationSummary};
use crate::recorded::{self, Recorded};
use kw_contract::{ReceiptEnvelope, VerifyContext, new_uuid_v4};
use kw_crypto::Usage;
use kw_settlement::{
    CapabilityQuota, ConflictKind, ReceiptObservation, ReceiptSource, ReconciliationReport,
    RefusedReceipts, ReusedReceiptId, Severity, UnacceptedReceipt,
};
use kw_storage::{CapabilityRow, ConflictRow, PeerRole, ReceiptRow, ReconciliationRunRow};
use rusqlite::Connection;
use std::collections::{BTreeMap, BTreeSet};

impl Device {
    /// Reconcile the observed receipt set against locally known capabilities.
    /// Conflicts are preserved, never resolved automatically. Calling this
    /// repeatedly is deterministic for the same observed set.
    ///
    /// It changes the status of capabilities, never their authority state.
    pub fn reconcile(&mut self) -> Result<ReconciliationSummary, KernelError> {
        self.write(|tx| reconcile(tx))
    }

    /// Deterministic replay and projection verification.
    pub fn verify_replay(&self) -> Result<crate::replay::ReplayReport, KernelError> {
        crate::replay::verify_replay(self)
    }
}

/// Limits come from the signed envelope, not from the columns beside it.
fn quota(row: &CapabilityRow) -> Result<CapabilityQuota, KernelError> {
    let envelope = stored_capability(&row.content_digest, &row.canonical_json)?;
    let constraints = &envelope.constraints;
    Ok(CapabilityQuota {
        resource_class: envelope.capability.resource_class.as_str().to_owned(),
        unit: envelope.capability.unit.as_str().to_owned(),
        maximum_quantity: envelope.capability.maximum_quantity,
        maximum_offline_uses: constraints.maximum_offline_uses,
        minimum_witnesses: constraints.effective_minimum_witnesses(),
        not_before_unix: constraints.not_before.unix_seconds(),
        expires_at_unix: constraints.expires_at.unix_seconds(),
        capability_id: envelope.envelope_id,
        capability_digest: row.content_digest.clone(),
    })
}

fn observation(
    tx: &Tx,
    stored: &ReceiptRow,
    recorded: &recorded::Receipt,
) -> Result<ReceiptObservation, KernelError> {
    let receipt = stored_receipt(&stored.receipt_digest, &stored.canonical_json)?;
    // As at its acceptance: a later restriction of the policy does not undo it.
    let accepted = VerifyContext::new(&**tx, &recorded.policy, Usage::History);
    receipt.clone().verify(&accepted)?;
    let effective_witness_count = effective_witnesses(tx, &receipt)?;
    let row = receipt_row(&receipt, &stored.origin, 0, stored.received_at_unix)?;
    Ok(ReceiptObservation {
        receipt_id: row.receipt_id,
        receipt_digest: row.receipt_digest,
        capability_digest: row.capability_digest,
        operation_id: row.operation_id,
        quantity: row.quantity,
        resource_class: row.resource_class,
        unit: row.unit,
        executor_identity_id: row.executor_identity_id,
        executed_at_unix: row.executed_at_unix,
        time_confidence: row.time_confidence,
        effective_witness_count,
        execution_status: row.execution_status,
        source: if row.origin == "local" {
            ReceiptSource::Local
        } else {
            ReceiptSource::Imported
        },
    })
}

/// The witnesses that count now. They may be more than at import, when an identity was pinned
/// since, or fewer, after a revocation or a compromise.
fn effective_witnesses(tx: &Tx, receipt: &ReceiptEnvelope) -> Result<u32, KernelError> {
    let act = Act::Reconcile {
        role: PeerRole::Witness,
    };
    let mut identities = BTreeSet::new();
    for check in receipt.check_witnesses(&tx.verify_with(Usage::History))? {
        if !check.verified() || check.signer.identity_id == receipt.signature.signer.identity_id {
            continue;
        }
        match authorize(tx, &check.signer, act) {
            Ok(_) => {
                identities.insert(check.signer.identity_id);
            }
            Err(error) if error.is_local_failure() => return Err(error),
            Err(_) => {}
        }
    }
    Ok(identities.len() as u32)
}

fn reconcile(tx: &Tx) -> Result<ReconciliationSummary, KernelError> {
    let (conn, now) = (tx.conn, tx.now);
    let capabilities = kw_storage::list_capabilities(conn)?;
    let receipts = kw_storage::list_receipts(conn)?;
    // The report becomes part of the ledger, so it must not be about rows from anywhere else.
    let recorded = Recorded::checked(tx)?;
    recorded.compare_capabilities(&capabilities)?;
    let accepted = recorded.receipts(&receipts)?;
    let quotas = capabilities
        .iter()
        .map(quota)
        .collect::<Result<Vec<_>, _>>()?;
    let observations = receipts
        .iter()
        .zip(accepted)
        .map(|(row, recorded)| observation(tx, row, recorded))
        .collect::<Result<Vec<_>, _>>()?;

    let refused = refused_receipts(conn)?;
    let report = kw_settlement::reconcile(&quotas, &observations, &refused, now);
    let existing: BTreeSet<String> = kw_storage::list_conflicts(conn)?
        .into_iter()
        .map(|row| row.conflict_id)
        .collect();
    kw_storage::clear_conflicts(conn)?;
    let mut conflict_ids = Vec::new();
    let mut new_conflict_ids = Vec::new();
    for row in conflict_rows(&report, now)? {
        kw_storage::insert_conflict(conn, &row)?;
        if !existing.contains(&row.conflict_id) {
            new_conflict_ids.push(row.conflict_id.clone());
        }
        conflict_ids.push(row.conflict_id);
    }

    let changed = apply_statuses(conn, &report)?;
    let mut capability_statuses = BTreeMap::new();
    for cap in kw_storage::list_capabilities(conn)? {
        let status = CapabilityStatus::parse(&cap.status)
            .ok_or_else(|| KernelError::internal("unknown capability status"))?;
        capability_statuses.insert(cap.content_digest, status);
    }

    let run_id = new_uuid_v4()?;
    kw_storage::insert_reconciliation_run(conn, &run_row(&run_id, &report, now)?)?;
    let payload = events::ReconciliationCompleted {
        run_id,
        report_digest: report.digest.clone(),
        receipts_observed: report.receipts_observed,
        conflicts_total: report.conflicts_total,
        report: report.clone(),
        conflict_ids,
        capability_statuses: changed,
    };
    tx.event(kind::RECONCILIATION_COMPLETED, &payload)?;

    Ok(ReconciliationSummary {
        report,
        unaccepted_receipts: refused.unaccepted,
        new_conflict_ids,
        capability_statuses,
    })
}

/// The refused receipts as they stand now. A receipt that was accepted later is no longer one of
/// them, and one with a reused id is a conflict and not listed as unaccepted too.
pub(crate) fn refused_receipts(conn: &Connection) -> Result<RefusedReceipts, KernelError> {
    let rows = kw_storage::list_refused_receipts(conn)?;
    let mut refused = RefusedReceipts::default();
    let mut reused = BTreeSet::new();
    for row in &rows {
        let Some(digest) = receipt_of_same_id(conn, row)? else {
            continue;
        };
        let accepted = kw_storage::get_receipt_by_digest(conn, &digest)?
            .ok_or_else(|| KernelError::internal("a receipt vanished"))?;
        reused.insert(&row.receipt_digest);
        refused.reused.push(ReusedReceiptId {
            executor_identity_id: row.executor_identity_id.clone(),
            receipt_id: row.receipt_id.clone(),
            accepted_digest: digest,
            accepted_capability_digest: accepted.capability_digest,
            refused_digest: row.receipt_digest.clone(),
            refused_capability_digest: row.capability_digest.clone(),
            refused_quantity: row.quantity,
        });
    }
    // By digest, so all codes of one receipt come together.
    for row in &rows {
        if reused.contains(&row.receipt_digest) {
            continue;
        }
        if let Some(last) = refused.unaccepted.last_mut()
            && last.receipt_digest == row.receipt_digest
        {
            last.codes.push(row.error_code.clone());
            continue;
        }
        if kw_storage::get_receipt_by_digest(conn, &row.receipt_digest)?.is_some() {
            continue;
        }
        refused.unaccepted.push(UnacceptedReceipt {
            receipt_digest: row.receipt_digest.clone(),
            capability_digest: row.capability_digest.clone(),
            executor_identity_id: row.executor_identity_id.clone(),
            receipt_id: row.receipt_id.clone(),
            quantity: row.quantity,
            codes: vec![row.error_code.clone()],
        });
    }
    Ok(refused)
}

/// Does what a report says about refused receipts follow from the ones stored in `conn`?
pub(crate) fn reports_refused(
    conn: &Connection,
    report: &ReconciliationReport,
) -> Result<bool, KernelError> {
    let capabilities = kw_storage::list_capabilities(conn)?;
    let quotas = capabilities
        .iter()
        .map(quota)
        .collect::<Result<Vec<_>, _>>()?;
    let refused = refused_receipts(conn)?;
    let expected = kw_settlement::reconcile(&quotas, &[], &refused, report.generated_at_unix);
    let reuse = |report: &ReconciliationReport| {
        let mut found = Vec::new();
        for entry in &report.capabilities {
            for conflict in &entry.conflicts {
                if conflict.kind == ConflictKind::ReceiptIdReuse {
                    found.push((entry.capability_digest.clone(), conflict.clone()));
                }
            }
        }
        found
    };
    Ok(report.unaccepted_count == expected.unaccepted_count
        && report.unaccepted_digest == expected.unaccepted_digest
        && reuse(report) == reuse(&expected))
}

/// Set the status and conflict flag of every capability that follows from a report, and return
/// the statuses that changed. A capability without receipts keeps its status. Replay calls this
/// too, so an event cannot give a capability a status that its report does not support.
pub(crate) fn apply_statuses(
    conn: &Connection,
    report: &ReconciliationReport,
) -> Result<BTreeMap<String, String>, KernelError> {
    let mut entries = BTreeMap::new();
    for entry in &report.capabilities {
        entries.entry(&entry.capability_digest).or_insert(entry);
    }
    let mut changed = BTreeMap::new();
    for cap in kw_storage::list_capabilities(conn)? {
        let digest = cap.content_digest;
        let entry = entries.get(&digest);
        let has_conflict = entry.is_some_and(|entry| !entry.conflicts.is_empty());
        kw_storage::set_capability_conflict(conn, &digest, has_conflict)?;
        let status = if has_conflict {
            CapabilityStatus::Conflict
        } else if entry.is_some_and(|entry| entry.receipts_observed > 0) {
            CapabilityStatus::ReconciledPendingAuthority
        } else {
            continue;
        };
        if status.as_str() != cap.status {
            kw_storage::update_capability_status(conn, &digest, status.as_str())?;
            changed.insert(digest, status.as_str().to_owned());
        }
    }
    Ok(changed)
}

pub(crate) fn conflict_rows(
    report: &ReconciliationReport,
    now: i64,
) -> Result<Vec<ConflictRow>, KernelError> {
    let mut rows = Vec::new();
    for capability in &report.capabilities {
        for conflict in &capability.conflicts {
            rows.push(ConflictRow {
                conflict_id: conflict.conflict_id.clone(),
                capability_id: conflict.capability_id.clone(),
                capability_digest: capability.capability_digest.clone(),
                kind: conflict.kind.as_str().to_owned(),
                severity: severity_str(conflict.severity).to_owned(),
                detail_json: serde_json::to_string(conflict)?,
                detected_at_unix: now,
            });
        }
    }
    Ok(rows)
}

pub(crate) fn run_row(
    run_id: &str,
    report: &ReconciliationReport,
    now: i64,
) -> Result<ReconciliationRunRow, KernelError> {
    Ok(ReconciliationRunRow {
        run_id: run_id.to_owned(),
        digest: report.digest.clone(),
        generated_at_unix: now,
        report_json: serde_json::to_string(report)?,
        created_at_unix: now,
    })
}

fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "INFO",
        Severity::Warning => "WARNING",
        Severity::Critical => "CRITICAL",
    }
}
