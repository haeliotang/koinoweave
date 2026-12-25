// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Delivery workflow, offline bundle exchange, receipt reconciliation and audit
//! export.
//!
//! Delivery is two-phase so that witnesses can sign the receipt claim on their
//! own devices while the executor device is offline:
//!
//! 1. `prepare_delivery` validates the capability and stock, reserves inventory,
//!    and produces a receipt draft whose signature values are empty.
//! 2. Witness devices sign the draft's witness payload (all signature values
//!    excluded) and hand back signatures physically or over a local channel.
//! 3. `commit_delivery` verifies those signatures, signs the receipt as the
//!    executing device, consumes the reservation and stores the receipt.
//!
//! Cancelling a prepared delivery releases the reservation. Nothing in this
//! module contacts the network or declares settlement.

use crate::bundle::ReceiptBundle;
use crate::clock::{Clock, TimeAssessment, TimeDecision, decide_time, time_error};
use crate::device::{Device, load_allocation_from_events, persist_allocation, receipt_ring};
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::model::{
    CapabilityStatus, DeliveryProposalView, DeliveryRequest, ImportIssue, ImportReport,
    ReceiptView, ReconciliationSummary, parse_resource_class, parse_unit,
};
use ed25519_dalek::SigningKey;
use kw_contract::{
    Causality, Digest, DisclosurePolicy, ErrorCode, ExecutionRecord, ExecutionStatus,
    PrivacyRecord, RECEIPT_PROTOCOL, ReceiptEnvelope, ReceiptResource, ReceiptSignature,
    TimePolicy, WitnessSignature, canonicalize, parse_receipt, sign_receipt_executor,
    verify_witness_signatures,
};
use kw_settlement::{CapabilityQuota, ConflictKind, ReceiptObservation, ReceiptSource, Severity};
use kw_storage::rows::{
    self, ConflictRow, OutboxRow, ProposalRow, ReceiptRow, ReconciliationRunRow, append_event,
    clear_conflicts, get_capability_by_digest, get_proposal, get_receipt_by_digest,
    get_receipt_by_id, insert_conflict, insert_receipt, insert_reconciliation_run,
    latest_time_anchor, list_capabilities, list_conflicts, list_events, list_proposals,
    list_receipts, set_capability_conflict, update_capability_status, update_capability_usage,
    update_proposal_status,
};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use uuid::Uuid;

/// Result of storing one imported receipt; collisions are errors, not outcomes.
enum ReceiptInsertOutcome {
    Imported,
    Duplicate,
}

fn receipt_id_collision(existing: &str, incoming: &str, digest: &str) -> KernelError {
    KernelError::new(
        ErrorCode::ReceiptIdCollision,
        format!(
            "receipt_id reuse with different canonical content (incoming digest {digest}, stored {} bytes, incoming {} bytes)",
            existing.len(),
            incoming.len()
        ),
    )
}

/// Internal transaction outcome: success value or a rejected operation whose
/// audit event was already appended (the transaction must commit before the
/// caller turns it into an error, otherwise the rejection record would roll
/// back).
enum Flow<T> {
    Done(T),
    Rejected(KernelError),
}

impl<T> Flow<T> {
    fn into_result(self) -> Result<T, KernelError> {
        match self {
            Self::Done(value) => Ok(value),
            Self::Rejected(error) => Err(error),
        }
    }
}

impl Device {
    /// Phase 1: validate and reserve, producing an unsigned receipt draft.
    pub fn prepare_delivery(
        &mut self,
        request: DeliveryRequest,
    ) -> Result<DeliveryProposalView, KernelError> {
        let now = self.now();
        let device_key_id = self.device_key_id.clone();
        self.with_tx(|conn, _, clock| prepare_inner(conn, clock, &device_key_id, request, now))?
            .into_result()
    }

    /// Phase 3: verify witness signatures, sign as executor and consume stock.
    ///
    /// Calling this again for an already committed proposal returns the stored
    /// receipt (idempotent), not a second delivery.
    pub fn commit_delivery(
        &mut self,
        proposal_id: &str,
        witness_signatures: Vec<WitnessSignature>,
    ) -> Result<ReceiptView, KernelError> {
        let now = self.now();
        let device_key_id = self.device_key_id.clone();
        self.with_tx(|conn, signing_key, clock| {
            commit_inner(
                conn,
                signing_key,
                clock,
                &device_key_id,
                proposal_id,
                witness_signatures,
                now,
            )
        })?
        .into_result()
    }

    /// Release a prepared (not committed) delivery reservation.
    pub fn cancel_delivery(&mut self, proposal_id: &str) -> Result<(), KernelError> {
        let now = self.now();
        self.with_tx(|conn, _, _| cancel_inner(conn, proposal_id, now))?
            .into_result()
    }

    pub fn list_proposals(&self) -> Result<Vec<DeliveryProposalView>, KernelError> {
        let conn = self.storage.connection();
        let mut views = Vec::new();
        for row in list_proposals(conn)? {
            views.push(proposal_view(&row)?);
        }
        Ok(views)
    }

    pub fn get_proposal(
        &self,
        proposal_id: &str,
    ) -> Result<Option<DeliveryProposalView>, KernelError> {
        let conn = self.storage.connection();
        let Some(row) = get_proposal(conn, proposal_id)? else {
            return Ok(None);
        };
        Ok(Some(proposal_view(&row)?))
    }

    /// Export the local receipts (plus referenced capabilities) as an offline
    /// bundle. Only artifacts already signed are included; the bundle carrier is
    /// not signed.
    pub fn export_receipt_bundle(&self) -> Result<ReceiptBundle, KernelError> {
        let conn = self.storage.connection();
        let receipts = list_receipts(conn)?;
        let referenced: BTreeSet<&str> = receipts
            .iter()
            .map(|receipt| receipt.capability_digest.as_str())
            .collect();
        let mut capabilities = Vec::new();
        for capability in list_capabilities(conn)? {
            if referenced.contains(capability.canonical_digest.as_str()) {
                capabilities.push(serde_json::from_str(&capability.canonical_json)?);
            }
        }
        let mut receipt_values = Vec::new();
        for receipt in &receipts {
            receipt_values.push(serde_json::from_str(&receipt.canonical_json)?);
        }
        Ok(ReceiptBundle {
            format: crate::bundle::BUNDLE_FORMAT.to_owned(),
            bundle_id: Uuid::new_v4().to_string(),
            created_at_unix: self.now(),
            origin_device_id: self.device_id.clone(),
            origin_device_key_id: self.device_key_id.clone(),
            origin_public_key_hex: self.device_public_key_hex(),
            capabilities,
            receipts: receipt_values,
        })
    }

    pub fn export_receipt_bundle_json(&self) -> Result<String, KernelError> {
        Ok(serde_json::to_string_pretty(
            &self.export_receipt_bundle()?,
        )?)
    }

    /// Import a bundle: capabilities are admitted/quarantined with the same
    /// policy as direct ingestion; receipts are verified independently against
    /// known peer keys before they are stored.
    pub fn import_receipt_bundle(&mut self, bytes: &[u8]) -> Result<ImportReport, KernelError> {
        let bundle = ReceiptBundle::parse(bytes)?;
        let mut report = ImportReport {
            bundle_id: bundle.bundle_id.clone(),
            ..ImportReport::default()
        };
        for value in &bundle.capabilities {
            let capability_bytes = serde_json::to_vec(value)?;
            match self.import_capability(&capability_bytes) {
                Ok(result) => match result.outcome {
                    crate::model::AdmissionOutcome::Admitted => report.capabilities_imported += 1,
                    crate::model::AdmissionOutcome::Quarantined => {
                        report.capabilities_quarantined += 1;
                    }
                    crate::model::AdmissionOutcome::AlreadyIngested => {
                        report.capabilities_already_ingested += 1;
                    }
                },
                Err(error) => report.issues.push(ImportIssue {
                    item: value
                        .get("envelope_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("capability")
                        .to_owned(),
                    code: error.code().to_owned(),
                    detail: error.detail(),
                }),
            }
        }

        let local_public_key = self.signing_key.verifying_key().to_bytes();
        let ring = {
            let conn = self.storage.connection();
            receipt_ring(conn, &self.device_key_id, &local_public_key)?
        };
        for value in &bundle.receipts {
            let receipt_bytes = serde_json::to_vec(value)?;
            match parse_receipt(&receipt_bytes, &ring) {
                Err(contract_error) => {
                    let error: KernelError = contract_error.into();
                    report.receipts_rejected += 1;
                    report.issues.push(ImportIssue {
                        item: format!(
                            "sha256:{}",
                            hex::encode(kw_contract::sha256_bytes(&receipt_bytes))
                        ),
                        code: error.code().to_owned(),
                        detail: error.detail(),
                    });
                    self.log_receipt_rejection(&error, &bundle.origin_device_id)?;
                }
                Ok(verified) => {
                    let digest = verified.digest.to_prefixed_hex();
                    let verified_witness_count = verified.verified_witness_count();
                    let receipt = verified.receipt;
                    let canonical_json = verified.canonical_envelope;
                    let witness_count = receipt.witnesses.len() as u32;
                    let origin_hint = Some(bundle.origin_device_id.clone());
                    let now = self.now();
                    let receipt_id = receipt.receipt_id.clone();
                    let insertion = self.with_tx(|conn, _, _| {
                        // Identity is the canonical receipt content, not a
                        // caller-supplied digest alone. A digest match with
                        // different canonical bytes is a collision (defence in
                        // depth against hash collisions), and same id + same
                        // canonical content is an idempotent duplicate.
                        if let Some(existing) = get_receipt_by_digest(conn, &digest)? {
                            if existing.canonical_json == canonical_json {
                                return Ok(ReceiptInsertOutcome::Duplicate);
                            }
                            return Err(receipt_id_collision(
                                &existing.canonical_json,
                                &canonical_json,
                                &digest,
                            ));
                        }
                        if let Some(existing) = get_receipt_by_id(conn, &receipt.receipt_id)? {
                            if existing.canonical_json == canonical_json {
                                return Ok(ReceiptInsertOutcome::Duplicate);
                            }
                            return Err(receipt_id_collision(
                                &existing.canonical_json,
                                &canonical_json,
                                &digest,
                            ));
                        }
                        let row = ReceiptRow {
                            receipt_id: receipt.receipt_id.clone(),
                            receipt_digest: digest.clone(),
                            capability_digest: receipt.source_capability_digest.to_prefixed_hex(),
                            operation_id: receipt.operation_id.clone(),
                            quantity: receipt.resource.quantity,
                            resource_class: receipt.resource.resource_class.as_str().to_owned(),
                            unit: receipt.resource.unit.as_str().to_owned(),
                            executor_key_id: receipt.signature.key_id.clone(),
                            executed_at_unix: receipt.execution.executed_at.unix_seconds(),
                            time_confidence: receipt.execution.time_confidence.as_str().to_owned(),
                            execution_status: receipt.execution.status.as_str().to_owned(),
                            witness_count,
                            verified_witness_count,
                            canonical_json: canonical_json.clone(),
                            origin: "imported".to_owned(),
                            received_at_unix: now,
                        };
                        if !insert_receipt(conn, &row)? {
                            // The insert was declined by a uniqueness constraint.
                            // Reclassify without writing anything; never append a
                            // receipt-ingested event for a row that was not stored.
                            if let Some(existing) = get_receipt_by_id(conn, &receipt_id)? {
                                if existing.canonical_json == canonical_json {
                                    return Ok(ReceiptInsertOutcome::Duplicate);
                                }
                                return Err(receipt_id_collision(
                                    &existing.canonical_json,
                                    &canonical_json,
                                    &digest,
                                ));
                            }
                            if get_receipt_by_digest(conn, &digest)?.is_some() {
                                return Ok(ReceiptInsertOutcome::Duplicate);
                            }
                            return Err(KernelError::internal(
                                "receipt insert was declined without an identifiable existing row",
                            ));
                        }
                        let payload = events::ReceiptIngested {
                            receipt_digest: digest.clone(),
                            canonical_json,
                            origin: "imported".to_owned(),
                            origin_device_hint: origin_hint,
                        };
                        append_event(
                            conn,
                            kind::RECEIPT_INGESTED,
                            &events::payload(&payload)?,
                            now,
                        )?;
                        Ok(ReceiptInsertOutcome::Imported)
                    });
                    match insertion {
                        Ok(ReceiptInsertOutcome::Imported) => report.receipts_imported += 1,
                        Ok(ReceiptInsertOutcome::Duplicate) => report.receipts_duplicate += 1,
                        Err(error) => {
                            // Collision rejection is atomic: the transaction above
                            // rolled back, so no receipt row, no event and no
                            // outbox/projection side effect remains.
                            report.receipts_rejected += 1;
                            report.issues.push(ImportIssue {
                                item: receipt_id,
                                code: error.code().to_owned(),
                                detail: error.detail(),
                            });
                        }
                    }
                }
            }
        }
        Ok(report)
    }

    pub fn list_receipts(&self) -> Result<Vec<ReceiptView>, KernelError> {
        Ok(list_receipts(self.storage.connection())?
            .iter()
            .map(receipt_view)
            .collect())
    }

    /// Reconcile the observed receipt set against locally known capabilities.
    /// Conflicts are preserved, never resolved automatically. Calling this
    /// repeatedly is deterministic for the same observed set.
    pub fn reconcile(&mut self) -> Result<ReconciliationSummary, KernelError> {
        let now = self.now();
        self.with_tx(|conn, _, _| reconcile_inner(conn, now))
    }

    /// Deterministic replay and projection verification (chain, signatures,
    /// inventory accounting, receipt set).
    pub fn verify_replay(&self) -> Result<crate::replay::ReplayReport, KernelError> {
        crate::replay::verify_replay(self)
    }

    /// Opt-in minimal audit snapshot; the caller decides whether to export it.
    pub fn audit_snapshot(&self) -> Result<crate::model::AuditSnapshot, KernelError> {
        let conn = self.storage.connection();
        let events = list_events(conn)?;
        let chain_verified = kw_ledger::verify_chain(&events).is_ok();
        let mut receipts = Vec::new();
        for row in list_receipts(conn)? {
            receipts.push(serde_json::from_str(&row.canonical_json)?);
        }
        let mut capabilities = Vec::new();
        for row in list_capabilities(conn)? {
            capabilities.push(serde_json::from_str(&row.canonical_json)?);
        }
        Ok(crate::model::AuditSnapshot {
            format: "kw-audit-export/1".to_owned(),
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            device_key_id: self.device_key_id.clone(),
            exported_at_unix: self.now(),
            chain_verified,
            events,
            receipts,
            capabilities,
        })
    }

    pub fn pending_outbox(&self) -> Result<Vec<OutboxRow>, KernelError> {
        Ok(rows::pending_outbox(self.storage.connection(), 1000)?)
    }

    fn log_receipt_rejection(
        &mut self,
        error: &KernelError,
        hint: &str,
    ) -> Result<(), KernelError> {
        let now = self.now();
        let payload = events::ReceiptRejected {
            receipt_digest: None,
            error_code: error.code().to_owned(),
            detail: error.detail(),
            origin_hint: Some(hint.to_owned()),
        };
        self.with_tx(|conn, _, _| {
            append_event(
                conn,
                kind::RECEIPT_REJECTED,
                &events::payload(&payload)?,
                now,
            )?;
            Ok(())
        })
    }
}

fn reject<T>(
    conn: &rusqlite::Connection,
    error: KernelError,
    capability_digest: Option<String>,
    item_id: Option<String>,
    now: i64,
) -> Result<Flow<T>, KernelError> {
    let payload = events::DeliveryRejected {
        error_code: error.code().to_owned(),
        detail: error.detail(),
        capability_digest,
        item_id,
    };
    append_event(
        conn,
        kind::DELIVERY_REJECTED,
        &events::payload(&payload)?,
        now,
    )?;
    Ok(Flow::Rejected(error))
}

fn prepare_inner(
    conn: &rusqlite::Connection,
    clock: &dyn Clock,
    device_key_id: &str,
    request: DeliveryRequest,
    now: i64,
) -> Result<Flow<DeliveryProposalView>, KernelError> {
    let capability_digest = Digest::parse_prefixed(&request.capability_digest)
        .map_err(|e| KernelError::Contract(kw_contract::ContractError::schema(e.to_string())))?;
    let capability_digest_hex = capability_digest.to_prefixed_hex();
    let Some(cap) = get_capability_by_digest(conn, &capability_digest_hex)? else {
        return reject(
            conn,
            KernelError::new(
                ErrorCode::CapabilityUnknown,
                format!("capability {capability_digest_hex} is not ingested"),
            ),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    };
    if request.quantity == 0 {
        return reject(
            conn,
            KernelError::new(
                ErrorCode::QuantityZero,
                "delivery quantity must be positive",
            ),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    }
    if cap.status != CapabilityStatus::Admitted.as_str() {
        let error = if cap.status == CapabilityStatus::Quarantined.as_str() {
            KernelError::quarantined(
                "capability is quarantined; time confidence must improve first",
            )
        } else {
            KernelError::invalid_state(format!(
                "capability status `{}` does not permit new deliveries",
                cap.status
            ))
        };
        return reject(
            conn,
            error,
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    }

    let assessment = TimeAssessment::from_anchor(latest_time_anchor(conn)?.as_ref(), clock);
    let policy = if cap.time_policy == TimePolicy::AllowDegraded.as_str() {
        TimePolicy::AllowDegraded
    } else {
        TimePolicy::Strict
    };
    match decide_time(
        &assessment,
        cap.not_before_unix,
        cap.expires_at_unix,
        policy,
    ) {
        TimeDecision::Proceed | TimeDecision::ProceedDegraded => {}
        TimeDecision::Quarantine(code) => {
            return reject(
                conn,
                time_error(
                    code,
                    "cannot execute: local time confidence is insufficient",
                ),
                Some(capability_digest_hex),
                Some(request.item_id),
                now,
            );
        }
        TimeDecision::Reject(code) => {
            return reject(
                conn,
                time_error(code.as_str(), "capability is outside its validity window"),
                Some(capability_digest_hex),
                Some(request.item_id),
                now,
            );
        }
    }

    // Witness set: unique, known peer keys, and policy-consistent.
    let mut witness_keys = BTreeSet::new();
    for key_id in &request.witness_key_ids {
        if !witness_keys.insert(key_id.clone()) {
            return reject(
                conn,
                KernelError::new(
                    ErrorCode::DuplicateWitnessKey,
                    format!("witness key `{key_id}` listed more than once"),
                ),
                Some(capability_digest_hex),
                Some(request.item_id),
                now,
            );
        }
        if rows::get_peer_key(conn, key_id)?.is_none() {
            return reject(
                conn,
                KernelError::new(
                    ErrorCode::SignatureKeyUnknown,
                    format!("witness key `{key_id}` is not known on this device"),
                ),
                Some(capability_digest_hex),
                Some(request.item_id),
                now,
            );
        }
    }
    let witness_count = request.witness_key_ids.len() as u32;
    let execution_status = if witness_count < cap.minimum_witnesses {
        if cap.allow_pending_review {
            ExecutionStatus::PendingReview
        } else {
            return reject(
                conn,
                KernelError::new(
                    ErrorCode::WitnessMinimumNotMet,
                    format!(
                        "capability requires {} witnesses, {} provided, pending review not allowed",
                        cap.minimum_witnesses, witness_count
                    ),
                ),
                Some(capability_digest_hex),
                Some(request.item_id),
                now,
            );
        }
    } else {
        ExecutionStatus::LocallyCompleted
    };

    if cap.local_uses.saturating_add(1) > cap.maximum_offline_uses {
        return reject(
            conn,
            KernelError::new(
                ErrorCode::OfflineUseLimitReached,
                format!(
                    "local offline use budget exhausted ({} of {})",
                    cap.local_uses, cap.maximum_offline_uses
                ),
            ),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    }
    if cap.local_executed_quantity.saturating_add(request.quantity) > cap.maximum_quantity {
        return reject(
            conn,
            KernelError::new(
                ErrorCode::QuantityExceedsCapability,
                format!(
                    "quantity {} would exceed capability maximum {}",
                    request.quantity, cap.maximum_quantity
                ),
            ),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    }

    let (mut ledger, stock_created, reservation_created) = load_allocation_from_events(conn)?;
    let Some(item) = ledger.stock(&request.item_id) else {
        return reject(
            conn,
            KernelError::from(kw_allocation::AllocationError::UnknownItem {
                item_id: request.item_id.clone(),
            }),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    };
    if item.resource_class != cap.resource_class {
        return reject(
            conn,
            KernelError::new(
                ErrorCode::ResourceClassUnknown,
                format!(
                    "stock item class `{}` does not match capability class `{}`",
                    item.resource_class, cap.resource_class
                ),
            ),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    }
    if item.unit != cap.unit {
        return reject(
            conn,
            KernelError::new(
                ErrorCode::UnitUnknown,
                format!(
                    "stock item unit `{}` does not match capability unit `{}`",
                    item.unit, cap.unit
                ),
            ),
            Some(capability_digest_hex),
            Some(request.item_id),
            now,
        );
    }
    let reservation_id = Uuid::new_v4().to_string();
    ledger.reserve(
        &reservation_id,
        &request.item_id,
        request.quantity,
        &capability_digest_hex,
    )?;
    persist_allocation(conn, &ledger, &stock_created, &reservation_created, now)?;

    let executed_at = OffsetDateTime::from_unix_timestamp(now)
        .map(kw_contract::Timestamp::from_datetime_utc)
        .map_err(|e| KernelError::internal(format!("invalid execution timestamp: {e}")))?;
    let mut parent_digests = vec![capability_digest];
    if let Some(last) = rows::last_event(conn)?
        && let Ok(digest) = Digest::parse_prefixed(&last.hash)
        && !parent_digests.contains(&digest)
    {
        parent_digests.push(digest);
    }
    let receipt_id = Uuid::new_v4().to_string();
    let operation_id = Uuid::new_v4().to_string();
    let draft = ReceiptEnvelope {
        protocol: RECEIPT_PROTOCOL.to_owned(),
        version: "0.1.0".to_owned(),
        receipt_id: receipt_id.clone(),
        source_capability_digest: capability_digest,
        operation_id: operation_id.clone(),
        resource: ReceiptResource {
            resource_class: parse_resource_class(&cap.resource_class)?,
            quantity: request.quantity,
            unit: parse_unit(&cap.unit)?,
        },
        execution: ExecutionRecord {
            status: execution_status,
            evidence_digest: request.evidence_digest,
            evidence_kind: request.evidence_kind,
            time_confidence: assessment.confidence,
            executed_at,
        },
        privacy: Some(PrivacyRecord {
            disclosure_policy: DisclosurePolicy::Minimal,
            nullifier_scope: None,
            nullifier_hash: None,
        }),
        causality: Causality {
            parent_event_digests: parent_digests,
        },
        witnesses: request
            .witness_key_ids
            .iter()
            .map(|key_id| WitnessSignature::placeholder(key_id.clone()))
            .collect(),
        signature: ReceiptSignature {
            key_id: device_key_id.to_owned(),
            algorithm: "Ed25519".to_owned(),
            value: String::new(),
        },
    };
    let draft_json = serde_json::to_string(&draft)?;
    let draft_value = serde_json::to_value(&draft)?;
    let draft_digest = Digest::of_bytes(canonicalize(&draft_value)?.as_bytes());
    let proposal_id = Uuid::new_v4().to_string();

    let row = ProposalRow {
        proposal_id: proposal_id.clone(),
        capability_digest: capability_digest_hex.clone(),
        item_id: request.item_id.clone(),
        quantity: request.quantity,
        reservation_id: reservation_id.clone(),
        receipt_id: receipt_id.clone(),
        operation_id: operation_id.clone(),
        receipt_draft_json: draft_json.clone(),
        status: "PREPARED".to_owned(),
        created_at_unix: now,
    };
    rows::insert_proposal(conn, &row)?;
    let payload = events::DeliveryPrepared {
        proposal_id: proposal_id.clone(),
        capability_digest: capability_digest_hex.clone(),
        item_id: request.item_id.clone(),
        quantity: request.quantity,
        reservation_id,
        receipt_id,
        operation_id: operation_id.clone(),
        receipt_draft_json: draft_json,
        receipt_draft_digest: draft_digest.to_prefixed_hex(),
        executed_at_unix: now,
        time_confidence: assessment.confidence.as_str().to_owned(),
        execution_status: execution_status.as_str().to_owned(),
    };
    append_event(
        conn,
        kind::DELIVERY_PREPARED,
        &events::payload(&payload)?,
        now,
    )?;

    Ok(Flow::Done(DeliveryProposalView {
        proposal_id,
        capability_digest: capability_digest_hex,
        item_id: request.item_id,
        quantity: request.quantity,
        reservation_id: row.reservation_id,
        receipt_id: row.receipt_id,
        operation_id,
        status: "PREPARED".to_owned(),
        receipt_draft: draft_value,
        created_at_unix: now,
    }))
}

fn commit_inner(
    conn: &rusqlite::Connection,
    signing_key: &SigningKey,
    clock: &dyn Clock,
    device_key_id: &str,
    proposal_id: &str,
    witness_signatures: Vec<WitnessSignature>,
    now: i64,
) -> Result<Flow<ReceiptView>, KernelError> {
    let Some(proposal) = get_proposal(conn, proposal_id)? else {
        return Ok(Flow::Rejected(KernelError::invalid_state(format!(
            "unknown delivery proposal `{proposal_id}`"
        ))));
    };
    match proposal.status.as_str() {
        "COMMITTED" => {
            if let Some(row) = get_receipt_by_id(conn, &proposal.receipt_id)? {
                return Ok(Flow::Done(receipt_view(&row)));
            }
            return Ok(Flow::Rejected(KernelError::internal(
                "proposal committed but receipt row missing",
            )));
        }
        "CANCELLED" => {
            return Ok(Flow::Rejected(KernelError::invalid_state(
                "delivery proposal was cancelled",
            )));
        }
        _ => {}
    }

    let capability_digest = proposal.capability_digest.clone();
    let Some(cap) = get_capability_by_digest(conn, &capability_digest)? else {
        return Ok(Flow::Rejected(KernelError::new(
            ErrorCode::CapabilityUnknown,
            "capability for this proposal is missing",
        )));
    };
    if cap.status != CapabilityStatus::Admitted.as_str() {
        return Ok(Flow::Rejected(
            if cap.status == CapabilityStatus::Quarantined.as_str() {
                KernelError::quarantined("capability is quarantined")
            } else {
                KernelError::invalid_state(format!(
                    "capability status `{}` does not permit delivery commit",
                    cap.status
                ))
            },
        ));
    }
    let assessment = TimeAssessment::from_anchor(latest_time_anchor(conn)?.as_ref(), clock);
    let policy = if cap.time_policy == TimePolicy::AllowDegraded.as_str() {
        TimePolicy::AllowDegraded
    } else {
        TimePolicy::Strict
    };
    match decide_time(
        &assessment,
        cap.not_before_unix,
        cap.expires_at_unix,
        policy,
    ) {
        TimeDecision::Proceed | TimeDecision::ProceedDegraded => {}
        TimeDecision::Quarantine(code) => {
            return Ok(Flow::Rejected(time_error(
                code,
                "cannot commit: local time confidence is insufficient",
            )));
        }
        TimeDecision::Reject(code) => {
            return Ok(Flow::Rejected(time_error(
                code.as_str(),
                "cannot commit: capability is outside its validity window",
            )));
        }
    }
    if cap.local_uses.saturating_add(1) > cap.maximum_offline_uses {
        return Ok(Flow::Rejected(KernelError::new(
            ErrorCode::OfflineUseLimitReached,
            "local offline use budget exhausted before commit",
        )));
    }
    if cap
        .local_executed_quantity
        .saturating_add(proposal.quantity)
        > cap.maximum_quantity
    {
        return Ok(Flow::Rejected(KernelError::new(
            ErrorCode::QuantityExceedsCapability,
            "quantity would exceed capability maximum before commit",
        )));
    }

    let mut receipt: ReceiptEnvelope = serde_json::from_str(&proposal.receipt_draft_json)?;
    // The provided witness signatures must match exactly the prepared set.
    let mut provided: BTreeMap<String, String> = BTreeMap::new();
    for witness in witness_signatures {
        if provided
            .insert(witness.key_id.clone(), witness.value)
            .is_some()
        {
            return Ok(Flow::Rejected(KernelError::new(
                ErrorCode::DuplicateWitnessKey,
                "duplicate witness signature in commit request",
            )));
        }
    }
    let expected: BTreeSet<String> = receipt
        .witnesses
        .iter()
        .map(|witness| witness.key_id.clone())
        .collect();
    if provided.len() != expected.len() || !provided.keys().all(|key| expected.contains(key)) {
        return Ok(Flow::Rejected(KernelError::new(
            ErrorCode::ReceiptSignatureInvalid,
            "witness signature set does not match the prepared receipt",
        )));
    }
    for witness in &mut receipt.witnesses {
        if let Some(value) = provided.remove(&witness.key_id) {
            witness.algorithm = "Ed25519".to_owned();
            witness.value = value;
        }
    }
    let local_public_key = signing_key.verifying_key().to_bytes();
    let ring = receipt_ring(conn, device_key_id, &local_public_key)?;
    let checks = verify_witness_signatures(&receipt, &ring)?;
    for check in &checks {
        if let Some(error) = &check.error {
            return Ok(Flow::Rejected(KernelError::Contract(error.clone())));
        }
    }
    sign_receipt_executor(&mut receipt, signing_key)?;
    let receipt_digest = receipt.digest()?;
    let receipt_digest_hex = receipt_digest.to_prefixed_hex();
    let canonical_json = String::from_utf8(receipt.canonical_complete_bytes()?)
        .map_err(|e| KernelError::internal(format!("receipt canonical JSON is not UTF-8: {e}")))?;

    let (mut ledger, stock_created, reservation_created) = load_allocation_from_events(conn)?;
    ledger.commit_delivery(&proposal.reservation_id)?;
    persist_allocation(conn, &ledger, &stock_created, &reservation_created, now)?;

    let witness_count = receipt.witnesses.len() as u32;
    let verified_witness_count = checks.iter().filter(|check| check.verified).count() as u32;
    let row = ReceiptRow {
        receipt_id: receipt.receipt_id.clone(),
        receipt_digest: receipt_digest_hex.clone(),
        capability_digest: capability_digest.clone(),
        operation_id: receipt.operation_id.clone(),
        quantity: receipt.resource.quantity,
        resource_class: receipt.resource.resource_class.as_str().to_owned(),
        unit: receipt.resource.unit.as_str().to_owned(),
        executor_key_id: device_key_id.to_owned(),
        executed_at_unix: receipt.execution.executed_at.unix_seconds(),
        time_confidence: receipt.execution.time_confidence.as_str().to_owned(),
        execution_status: receipt.execution.status.as_str().to_owned(),
        witness_count,
        verified_witness_count,
        canonical_json: canonical_json.clone(),
        origin: "local".to_owned(),
        received_at_unix: now,
    };
    if !insert_receipt(conn, &row)? {
        return Ok(Flow::Rejected(KernelError::new(
            ErrorCode::DuplicateOperation,
            "receipt digest already stored; refusing a second delivery",
        )));
    }

    let new_uses = cap.local_uses.saturating_add(1);
    let new_quantity = cap
        .local_executed_quantity
        .saturating_add(proposal.quantity);
    update_capability_usage(conn, &capability_digest, new_uses, new_quantity)?;
    let new_status = if new_uses >= cap.maximum_offline_uses || new_quantity >= cap.maximum_quantity
    {
        CapabilityStatus::PendingReconciliation
    } else {
        CapabilityStatus::Admitted
    };
    update_capability_status(conn, &capability_digest, new_status.as_str())?;
    update_proposal_status(conn, proposal_id, "COMMITTED")?;

    let payload = events::DeliveryCommitted {
        proposal_id: proposal_id.to_owned(),
        capability_digest: capability_digest.clone(),
        item_id: proposal.item_id.clone(),
        quantity: proposal.quantity,
        reservation_id: proposal.reservation_id.clone(),
        receipt_id: receipt.receipt_id.clone(),
        receipt_digest: receipt_digest_hex.clone(),
        receipt_json: canonical_json,
        executed_at_unix: now,
        time_confidence: receipt.execution.time_confidence.as_str().to_owned(),
        execution_status: receipt.execution.status.as_str().to_owned(),
        witness_count,
        verified_witness_count,
    };
    append_event(
        conn,
        kind::DELIVERY_COMMITTED,
        &events::payload(&payload)?,
        now,
    )?;

    // Durable outbox entry for eventual upstream sync. v0.1 has no network
    // adapter: the entry stays pending and is visible in status output.
    let outbox = OutboxRow {
        outbox_id: Uuid::new_v4().to_string(),
        kind: "receipt_sync".to_owned(),
        payload_json: serde_json::json!({ "receipt_digest": receipt_digest_hex }).to_string(),
        created_at_unix: now,
        attempts: 0,
        delivered_at_unix: None,
    };
    rows::enqueue_outbox(conn, &outbox)?;

    Ok(Flow::Done(receipt_view(&row)))
}

fn cancel_inner(
    conn: &rusqlite::Connection,
    proposal_id: &str,
    now: i64,
) -> Result<Flow<()>, KernelError> {
    let Some(proposal) = get_proposal(conn, proposal_id)? else {
        return Ok(Flow::Rejected(KernelError::invalid_state(format!(
            "unknown delivery proposal `{proposal_id}`"
        ))));
    };
    match proposal.status.as_str() {
        "CANCELLED" => return Ok(Flow::Done(())),
        "COMMITTED" => {
            return Ok(Flow::Rejected(KernelError::invalid_state(
                "cannot cancel an already committed delivery",
            )));
        }
        _ => {}
    }
    let (mut ledger, stock_created, reservation_created) = load_allocation_from_events(conn)?;
    ledger.release(&proposal.reservation_id)?;
    persist_allocation(conn, &ledger, &stock_created, &reservation_created, now)?;
    update_proposal_status(conn, proposal_id, "CANCELLED")?;
    let payload = events::DeliveryCancelled {
        proposal_id: proposal_id.to_owned(),
        reservation_id: proposal.reservation_id,
        item_id: proposal.item_id,
        quantity: proposal.quantity,
        reason: "cancelled by operator".to_owned(),
    };
    append_event(
        conn,
        kind::DELIVERY_CANCELLED,
        &events::payload(&payload)?,
        now,
    )?;
    Ok(Flow::Done(()))
}

fn reconcile_inner(
    conn: &rusqlite::Connection,
    now: i64,
) -> Result<ReconciliationSummary, KernelError> {
    let capabilities = list_capabilities(conn)?;
    let receipt_rows = list_receipts(conn)?;
    let quotas: Vec<CapabilityQuota> = capabilities
        .iter()
        .map(|cap| CapabilityQuota {
            capability_id: cap.envelope_id.clone(),
            capability_digest: cap.canonical_digest.clone(),
            resource_class: cap.resource_class.clone(),
            unit: cap.unit.clone(),
            maximum_quantity: cap.maximum_quantity,
            maximum_offline_uses: cap.maximum_offline_uses,
            minimum_witnesses: cap.minimum_witnesses,
            not_before_unix: cap.not_before_unix,
            expires_at_unix: cap.expires_at_unix,
        })
        .collect();
    let observations: Vec<ReceiptObservation> = receipt_rows
        .iter()
        .map(|row| ReceiptObservation {
            receipt_id: row.receipt_id.clone(),
            receipt_digest: row.receipt_digest.clone(),
            capability_digest: row.capability_digest.clone(),
            operation_id: row.operation_id.clone(),
            quantity: row.quantity,
            resource_class: row.resource_class.clone(),
            unit: row.unit.clone(),
            executor_key_id: row.executor_key_id.clone(),
            executed_at_unix: row.executed_at_unix,
            time_confidence: row.time_confidence.clone(),
            witness_count: row.witness_count,
            execution_status: row.execution_status.clone(),
            source: if row.origin == "local" {
                ReceiptSource::Local
            } else {
                ReceiptSource::Imported
            },
        })
        .collect();

    let report = kw_settlement::reconcile(&quotas, &observations, now);
    let existing: BTreeSet<String> = list_conflicts(conn)?
        .into_iter()
        .map(|row| row.conflict_id)
        .collect();
    clear_conflicts(conn)?;
    let mut conflict_ids = Vec::new();
    let mut new_conflict_ids = Vec::new();
    for capability_report in &report.capabilities {
        for conflict in &capability_report.conflicts {
            let row = ConflictRow {
                conflict_id: conflict.conflict_id.clone(),
                capability_id: conflict.capability_id.clone(),
                capability_digest: capability_report.capability_digest.clone(),
                kind: conflict.kind.as_str().to_owned(),
                severity: severity_str(conflict.severity).to_owned(),
                detail_json: serde_json::to_string(conflict)?,
                detected_at_unix: now,
            };
            insert_conflict(conn, &row)?;
            conflict_ids.push(conflict.conflict_id.clone());
            if !existing.contains(&conflict.conflict_id) {
                new_conflict_ids.push(conflict.conflict_id.clone());
            }
        }
    }

    let mut status_strings: BTreeMap<String, String> = BTreeMap::new();
    for cap in &capabilities {
        let entry = report
            .capabilities
            .iter()
            .find(|entry| entry.capability_digest == cap.canonical_digest);
        let has_conflict = entry
            .map(|entry| !entry.conflicts.is_empty())
            .unwrap_or(false);
        let receipts_observed = entry.map(|entry| entry.receipts_observed).unwrap_or(0);
        let new_status = if has_conflict {
            CapabilityStatus::Conflict
        } else if receipts_observed > 0 {
            CapabilityStatus::ReconciledPendingAuthority
        } else {
            CapabilityStatus::parse(&cap.status).unwrap_or(CapabilityStatus::Admitted)
        };
        if new_status.as_str() != cap.status {
            update_capability_status(conn, &cap.canonical_digest, new_status.as_str())?;
        }
        set_capability_conflict(conn, &cap.canonical_digest, has_conflict)?;
        status_strings.insert(cap.canonical_digest.clone(), new_status.as_str().to_owned());
    }

    let run_id = Uuid::new_v4().to_string();
    insert_reconciliation_run(
        conn,
        &ReconciliationRunRow {
            run_id: run_id.clone(),
            digest: report.digest.clone(),
            generated_at_unix: now,
            report_json: serde_json::to_string(&report)?,
            created_at_unix: now,
        },
    )?;
    let payload = events::ReconciliationCompleted {
        run_id,
        report_digest: report.digest.clone(),
        receipts_observed: report.receipts_observed,
        conflicts_total: report.conflicts_total,
        conflict_ids,
        capability_statuses: status_strings.clone(),
    };
    append_event(
        conn,
        kind::RECONCILIATION_COMPLETED,
        &events::payload(&payload)?,
        now,
    )?;

    let capability_statuses: BTreeMap<String, CapabilityStatus> = status_strings
        .into_iter()
        .filter_map(|(digest, status)| {
            CapabilityStatus::parse(&status).map(|status| (digest, status))
        })
        .collect();
    Ok(ReconciliationSummary {
        report,
        new_conflict_ids,
        capability_statuses,
    })
}

fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "INFO",
        Severity::Warning => "WARNING",
        Severity::Critical => "CRITICAL",
    }
}

fn proposal_view(row: &ProposalRow) -> Result<DeliveryProposalView, KernelError> {
    Ok(DeliveryProposalView {
        proposal_id: row.proposal_id.clone(),
        capability_digest: row.capability_digest.clone(),
        item_id: row.item_id.clone(),
        quantity: row.quantity,
        reservation_id: row.reservation_id.clone(),
        receipt_id: row.receipt_id.clone(),
        operation_id: row.operation_id.clone(),
        status: row.status.clone(),
        receipt_draft: serde_json::from_str(&row.receipt_draft_json)?,
        created_at_unix: row.created_at_unix,
    })
}

pub(crate) fn receipt_view(row: &ReceiptRow) -> ReceiptView {
    ReceiptView {
        receipt_id: row.receipt_id.clone(),
        receipt_digest: row.receipt_digest.clone(),
        capability_digest: row.capability_digest.clone(),
        operation_id: row.operation_id.clone(),
        quantity: row.quantity,
        resource_class: row.resource_class.clone(),
        unit: row.unit.clone(),
        executor_key_id: row.executor_key_id.clone(),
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

// Keep the conflict-kind import referenced even if future ordering changes make
// the direct use conditional; the mapping lives in kw-settlement.
#[allow(dead_code)]
fn conflict_kind_code(kind: ConflictKind) -> &'static str {
    kw_settlement::conflict_code(kind)
}
