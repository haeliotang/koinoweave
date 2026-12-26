// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Delivery workflow.
//!
//! Delivery is two-phase so that witnesses can sign the receipt claim on their
//! own devices while the executor device is offline:
//!
//! 1. `prepare_delivery` validates the capability and stock, reserves inventory,
//!    and produces a receipt draft that names the executor's and each witness's
//!    current key.
//! 2. Witness devices sign the draft and hand back signature blocks physically or
//!    over a local channel.
//! 3. `commit_delivery` verifies those signatures, signs the receipt as the
//!    executing device, consumes the reservation and stores the receipt.
//!
//! Both device steps judge the stored capability again, from its signed bytes: limits
//! are never read from the columns beside them. What was used of them, and every local decision
//! that authorizes the delivery, must be as the event ledger says ([`crate::recorded`]). What is signed in step 3 is the draft of
//! the `delivery_prepared` event, not the copy in the proposals table.
//!
//! Cancelling a prepared delivery releases the reservation. Nothing in this
//! module contacts the network or declares settlement.

use crate::authorize::{Act, authorize, recheck};
use crate::context::{Flow, Tx, timestamp};
use crate::device::{Device, load_allocation_from_events, persist_allocation};
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::exchange::receipt_row;
use crate::model::{CapabilityStatus, DeliveryProposalView, DeliveryRequest, ReceiptView};
use crate::recorded::Recorded;
use kw_contract::{
    Causality, Digest, DisclosurePolicy, ErrorCode, ExecutionRecord, ExecutionStatus, IdentityId,
    KeyRef, PROTOCOL_VERSION, PrivacyRecord, RECEIPT_PROTOCOL, ReceiptDraft, ReceiptResource,
    SignatureBlock, VerifiedCapability, new_uuid_v4,
};
use kw_crypto::{Purpose, Usage};
use kw_storage::{
    CapabilityRow, OutboxRow, PeerRole, ProposalRow, get_capability_by_digest, get_receipt_by_id,
};
use std::collections::{BTreeMap, BTreeSet};

impl Device {
    /// Phase 1: validate and reserve, producing an unsigned receipt draft.
    pub fn prepare_delivery(
        &mut self,
        request: DeliveryRequest,
    ) -> Result<DeliveryProposalView, KernelError> {
        self.write(|tx| match check_request(tx, &request) {
            Ok(plan) => Ok(Flow::Done(prepare(tx, request, plan)?)),
            Err(error) if error.is_local_failure() => Err(error),
            Err(error) => {
                tx.event(
                    kind::DELIVERY_REJECTED,
                    &events::DeliveryRejected {
                        error_code: error.code().to_owned(),
                        detail: events::bounded(&error.detail()),
                        capability_digest: Some(events::bounded(&request.capability_digest)),
                        item_id: Some(events::bounded(&request.item_id)),
                    },
                )?;
                Ok(Flow::Rejected(error))
            }
        })?
        .into_result()
    }

    /// Phase 3: verify witness signatures, sign as executor and consume stock.
    ///
    /// `witnesses` are the complete signature blocks, in any order, of exactly the prepared
    /// witnesses. Calling this again for an already committed proposal returns the stored
    /// receipt (idempotent), not a second delivery.
    pub fn commit_delivery(
        &mut self,
        proposal_id: &str,
        witnesses: Vec<SignatureBlock>,
    ) -> Result<ReceiptView, KernelError> {
        // A refusal may have changed the authority state of the capability, which has to stay.
        // Everything else is written only after the last check.
        self.write(|tx| {
            let commit = match check_commit(tx, proposal_id, &witnesses) {
                Ok(commit) => commit,
                // Then a part of what was found out may be missing.
                Err(error) if error.is_local_failure() => return Err(error),
                Err(error) => return Ok(Flow::Rejected(error)),
            };
            Ok(Flow::Done(match commit {
                Commit::Stored(receipt) => *receipt,
                Commit::New(new) => finish(tx, *new)?,
            }))
        })?
        .into_result()
    }

    /// Release a prepared (not committed) delivery reservation.
    pub fn cancel_delivery(&mut self, proposal_id: &str) -> Result<(), KernelError> {
        self.write(|tx| {
            let proposal = find_proposal(tx, proposal_id)?;
            match proposal.status.as_str() {
                "CANCELLED" => return Ok(()),
                "COMMITTED" => {
                    return Err(KernelError::invalid_state(
                        "cannot cancel an already committed delivery",
                    ));
                }
                _ => {}
            }
            let prepared = find_prepared(tx, proposal_id)?;
            let (mut ledger, stock_created, reservation_created) =
                load_allocation_from_events(tx.conn)?;
            ledger.release(&prepared.reservation_id)?;
            persist_allocation(
                tx.conn,
                &ledger,
                &stock_created,
                &reservation_created,
                tx.now,
            )?;
            kw_storage::update_proposal_status(tx.conn, proposal_id, "CANCELLED")?;
            tx.event(
                kind::DELIVERY_CANCELLED,
                &events::DeliveryCancelled {
                    proposal_id: proposal_id.to_owned(),
                    reservation_id: prepared.reservation_id,
                    item_id: prepared.item_id,
                    quantity: prepared.quantity,
                    reason: "cancelled by operator".to_owned(),
                },
            )?;
            Ok(())
        })
    }

    pub fn list_proposals(&self) -> Result<Vec<DeliveryProposalView>, KernelError> {
        kw_storage::list_proposals(self.storage.connection())?
            .iter()
            .map(proposal_view)
            .collect()
    }

    pub fn get_proposal(
        &self,
        proposal_id: &str,
    ) -> Result<Option<DeliveryProposalView>, KernelError> {
        kw_storage::get_proposal(self.storage.connection(), proposal_id)?
            .as_ref()
            .map(proposal_view)
            .transpose()
    }
}

/// The capability, judged again and usable for one more delivery of `quantity`.
fn check_capability(
    tx: &Tx,
    digest: &str,
    quantity: u64,
) -> Result<(CapabilityRow, VerifiedCapability), KernelError> {
    let mut row = get_capability_by_digest(tx.conn, digest)?.ok_or_else(|| {
        KernelError::new(
            ErrorCode::CapabilityUnknown,
            format!("capability {digest} is not ingested"),
        )
    })?;
    let recorded = Recorded::checked(tx.conn)?;
    recorded.compare_capability(&row)?;
    if quantity == 0 {
        return Err(KernelError::new(
            ErrorCode::QuantityZero,
            "delivery quantity must be positive",
        ));
    }
    if row.status == CapabilityStatus::Quarantined.as_str() {
        return Err(KernelError::quarantined(
            "capability is quarantined; time confidence must improve first",
        ));
    }
    if row.status != CapabilityStatus::Admitted.as_str() {
        return Err(KernelError::invalid_state(format!(
            "capability status `{}` does not permit deliveries",
            row.status
        )));
    }
    if recorded.is_used_elsewhere(digest) {
        return Err(KernelError::invalid_state(
            "a receipt shows that this identity used the capability outside this ledger, so what \
             is left of it is unknown; have it issued again",
        ));
    }
    let verified = recheck(tx, &mut row)??;
    let maximum_uses = verified.maximum_offline_uses();
    if row.local_uses >= maximum_uses {
        return Err(KernelError::new(
            ErrorCode::OfflineUseLimitReached,
            format!(
                "local offline use budget exhausted ({} of {maximum_uses})",
                row.local_uses
            ),
        ));
    }
    let maximum = verified.maximum_quantity();
    if row.local_executed_quantity.saturating_add(quantity) > maximum {
        return Err(KernelError::new(
            ErrorCode::QuantityExceedsCapability,
            format!("quantity {quantity} would exceed capability maximum {maximum}"),
        ));
    }
    Ok((row, verified))
}

/// May this key take its slot in a receipt that is made now? For a witness also: does it hold
/// the role?
fn check_witness(tx: &Tx, signer: &KeyRef) -> Result<(), KernelError> {
    let act = Act::Receipt {
        role: PeerRole::Witness,
        signed_at: &timestamp(tx.now)?,
    };
    authorize(tx, signer, act).map(drop)
}

/// The witness's key in force, if it may be used for witnessing.
fn witness_key(tx: &Tx, id: &str) -> Result<KeyRef, KernelError> {
    let identity = tx.known_identity(&IdentityId::parse(id)?)?;
    let signer = identity.chain.current_signer()?;
    check_witness(tx, &signer)?;
    let may_witness = identity
        .state
        .current_key()
        .is_some_and(|key| key.purposes.contains(&Purpose::ReceiptWitness));
    if !may_witness {
        return Err(KernelError::new(
            ErrorCode::KeyPurposeNotAllowed,
            format!("the key of {id} may not witness receipts"),
        ));
    }
    tx.policy
        .check_verify(signer.suite()?, Purpose::ReceiptWitness, Usage::New)?;
    Ok(signer)
}

/// What `prepare_delivery` found out before it writes anything.
struct Plan {
    capability: VerifiedCapability,
    witnesses: Vec<KeyRef>,
    status: ExecutionStatus,
}

fn check_request(tx: &Tx, request: &DeliveryRequest) -> Result<Plan, KernelError> {
    // A draft that this device could not sign would only bind stock.
    tx.signing_key()?;
    let own = &tx.own.signer;
    tx.policy
        .check_sign(own.suite()?, Purpose::ReceiptExecute)?;

    let (_, capability) = check_capability(tx, &request.capability_digest, request.quantity)?;
    let mut seen = BTreeSet::from([own.identity_id.as_str()]);
    let mut witnesses = Vec::new();
    for id in &request.witness_identity_ids {
        if !seen.insert(id) {
            return Err(KernelError::new(
                ErrorCode::DuplicateWitnessKey,
                format!("{id} is the executor or listed twice"),
            ));
        }
        witnesses.push(witness_key(tx, id)?);
    }
    let minimum = capability.minimum_witnesses();
    let status = if witnesses.len() as u32 >= minimum {
        ExecutionStatus::LocallyCompleted
    } else if capability
        .envelope
        .constraints
        .effective_allow_pending_review()
    {
        ExecutionStatus::PendingReview
    } else {
        return Err(KernelError::new(
            ErrorCode::WitnessMinimumNotMet,
            format!(
                "capability requires {minimum} witnesses, {} provided, pending review not allowed",
                witnesses.len()
            ),
        ));
    };

    let (ledger, _, _) = load_allocation_from_events(tx.conn)?;
    let item = ledger.stock(&request.item_id).ok_or_else(|| {
        kw_allocation::AllocationError::UnknownItem {
            item_id: request.item_id.clone(),
        }
    })?;
    let (class, unit) = (capability.resource_class().as_str(), capability.unit());
    if item.resource_class != class {
        return Err(KernelError::new(
            ErrorCode::ResourceClassUnknown,
            format!(
                "stock item class `{}` does not match capability class `{class}`",
                item.resource_class
            ),
        ));
    }
    if item.unit != unit.as_str() {
        return Err(KernelError::new(
            ErrorCode::UnitUnknown,
            format!(
                "stock item unit `{}` does not match capability unit `{}`",
                item.unit,
                unit.as_str()
            ),
        ));
    }
    Ok(Plan {
        capability,
        witnesses,
        status,
    })
}

fn prepare(
    tx: &Tx,
    request: DeliveryRequest,
    plan: Plan,
) -> Result<DeliveryProposalView, KernelError> {
    let capability_digest = plan.capability.content_digest;
    let digest_text = capability_digest.to_prefixed_hex();
    let reservation_id = new_uuid_v4()?;
    let (mut ledger, stock_created, reservation_created) = load_allocation_from_events(tx.conn)?;
    ledger.reserve(
        &reservation_id,
        &request.item_id,
        request.quantity,
        &digest_text,
    )?;
    persist_allocation(
        tx.conn,
        &ledger,
        &stock_created,
        &reservation_created,
        tx.now,
    )?;

    let mut parent_event_digests = vec![capability_digest];
    if let Some(last) = kw_storage::last_event(tx.conn)?
        && let Ok(digest) = Digest::parse_prefixed(&last.hash)
        && digest != capability_digest
    {
        parent_event_digests.push(digest);
    }
    let draft = ReceiptDraft {
        protocol: RECEIPT_PROTOCOL.to_owned(),
        version: PROTOCOL_VERSION.to_owned(),
        receipt_id: new_uuid_v4()?,
        source_capability_digest: capability_digest,
        operation_id: new_uuid_v4()?,
        resource: ReceiptResource {
            resource_class: plan.capability.resource_class(),
            quantity: request.quantity,
            unit: plan.capability.unit(),
        },
        execution: ExecutionRecord {
            status: plan.status,
            evidence_digest: request.evidence_digest,
            evidence_kind: request.evidence_kind,
            time_confidence: tx.time.confidence,
            executed_at: timestamp(tx.now)?,
        },
        privacy: Some(PrivacyRecord {
            disclosure_policy: DisclosurePolicy::Minimal,
            nullifier_scope: None,
            nullifier_hash: None,
        }),
        causality: Causality {
            parent_event_digests,
        },
        witnesses: plan.witnesses,
        signature: tx.own.signer.clone(),
    };
    draft.check()?;
    let draft_json = String::from_utf8(draft.signing_bytes()?)
        .map_err(|_| KernelError::internal("canonical JSON is not UTF-8"))?;
    let row = ProposalRow {
        proposal_id: new_uuid_v4()?,
        capability_digest: digest_text,
        item_id: request.item_id,
        quantity: request.quantity,
        reservation_id,
        receipt_id: draft.receipt_id.clone(),
        operation_id: draft.operation_id.clone(),
        receipt_draft_json: draft_json,
        status: "PREPARED".to_owned(),
        created_at_unix: tx.now,
    };
    kw_storage::insert_proposal(tx.conn, &row)?;
    tx.event(
        kind::DELIVERY_PREPARED,
        &events::DeliveryPrepared {
            proposal_id: row.proposal_id.clone(),
            capability_digest: row.capability_digest.clone(),
            item_id: row.item_id.clone(),
            quantity: row.quantity,
            reservation_id: row.reservation_id.clone(),
            receipt_id: row.receipt_id.clone(),
            operation_id: row.operation_id.clone(),
            receipt_draft_json: row.receipt_draft_json.clone(),
            receipt_draft_digest: draft.digest()?.to_prefixed_hex(),
            executed_at_unix: tx.now,
            time_confidence: tx.time.confidence.as_str().to_owned(),
            execution_status: plan.status.as_str().to_owned(),
        },
    )?;
    proposal_view(&row)
}

fn find_proposal(tx: &Tx, proposal_id: &str) -> Result<ProposalRow, KernelError> {
    kw_storage::get_proposal(tx.conn, proposal_id)?.ok_or_else(|| {
        KernelError::invalid_state(format!(
            "unknown delivery proposal `{}`",
            events::bounded(proposal_id)
        ))
    })
}

/// The recorded preparation. The event log is what this device relies on, so its chain is
/// checked first; the proposals row is only a copy.
fn find_prepared(tx: &Tx, proposal_id: &str) -> Result<events::DeliveryPrepared, KernelError> {
    kw_storage::verify_event_chain(tx.conn)?;
    for event in kw_storage::list_events(tx.conn)? {
        if event.kind == kind::DELIVERY_PREPARED {
            let prepared: events::DeliveryPrepared = serde_json::from_str(&event.payload_json)?;
            if prepared.proposal_id == proposal_id {
                return Ok(prepared);
            }
        }
    }
    Err(KernelError::internal(
        "the proposal has no delivery_prepared event",
    ))
}

/// The draft in a `delivery_prepared` event, if the event does not contradict itself.
pub(crate) fn prepared_draft(
    prepared: &events::DeliveryPrepared,
) -> Result<ReceiptDraft, KernelError> {
    let draft = ReceiptDraft::parse(prepared.receipt_draft_json.as_bytes())?;
    let same = draft.digest()?.to_prefixed_hex() == prepared.receipt_draft_digest
        && draft.receipt_id == prepared.receipt_id
        && draft.operation_id == prepared.operation_id
        && draft.source_capability_digest.to_prefixed_hex() == prepared.capability_digest
        && draft.resource.quantity == prepared.quantity;
    if !same {
        return Err(KernelError::internal(
            "the preparation event does not match its draft",
        ));
    }
    Ok(draft)
}

/// The draft to sign, rebuilt from its event. A proposals row that says something else was
/// changed behind the kernel's back, and witnesses may have seen it: refuse.
fn rebuild_draft(
    proposal: &ProposalRow,
    prepared: &events::DeliveryPrepared,
) -> Result<ReceiptDraft, KernelError> {
    let draft = prepared_draft(prepared)?;
    let same = proposal.receipt_draft_json == prepared.receipt_draft_json
        && proposal.receipt_id == prepared.receipt_id
        && proposal.operation_id == prepared.operation_id
        && proposal.capability_digest == prepared.capability_digest
        && proposal.item_id == prepared.item_id
        && proposal.quantity == prepared.quantity
        && proposal.reservation_id == prepared.reservation_id;
    if !same {
        return Err(KernelError::internal(
            "the stored proposal is not the one that was prepared",
        ));
    }
    Ok(draft)
}

enum Commit {
    /// Committed before.
    Stored(Box<ReceiptView>),
    New(Box<NewReceipt>),
}

struct NewReceipt {
    prepared: events::DeliveryPrepared,
    draft: ReceiptDraft,
    witness_values: Vec<String>,
    capability: CapabilityRow,
    maximum_uses: u32,
    maximum_quantity: u64,
}

fn check_commit(
    tx: &Tx,
    proposal_id: &str,
    witnesses: &[SignatureBlock],
) -> Result<Commit, KernelError> {
    let proposal = find_proposal(tx, proposal_id)?;
    match proposal.status.as_str() {
        "COMMITTED" => {
            let row = get_receipt_by_id(tx.conn, &proposal.receipt_id)?.ok_or_else(|| {
                KernelError::internal("proposal committed but receipt row missing")
            })?;
            return Ok(Commit::Stored(Box::new(ReceiptView::from(&row))));
        }
        "CANCELLED" => {
            return Err(KernelError::invalid_state(
                "delivery proposal was cancelled",
            ));
        }
        _ => {}
    }
    let prepared = find_prepared(tx, proposal_id)?;
    let draft = rebuild_draft(&proposal, &prepared)?;
    let (row, capability) = check_capability(tx, &prepared.capability_digest, prepared.quantity)?;

    tx.signing_key()?;
    if draft.signature != tx.own.signer {
        return Err(rotated("the device key"));
    }
    for slot in &draft.witnesses {
        let identity = tx.known_identity(&slot.identity_id)?;
        if identity.chain.current_signer()? != *slot {
            return Err(rotated("a witness key"));
        }
        check_witness(tx, slot)?;
    }
    let witness_values = check_witness_signatures(tx, &draft, witnesses)?;
    Ok(Commit::New(Box::new(NewReceipt {
        prepared,
        draft,
        witness_values,
        capability: row,
        maximum_uses: capability.maximum_offline_uses(),
        maximum_quantity: capability.maximum_quantity(),
    })))
}

fn rotated(what: &str) -> KernelError {
    KernelError::new(
        ErrorCode::KeyMismatch,
        format!("{what} changed since the delivery was prepared; cancel it and prepare again"),
    )
}

/// The values in slot order, if the blocks are valid signatures of exactly the prepared
/// witnesses.
fn check_witness_signatures(
    tx: &Tx,
    draft: &ReceiptDraft,
    witnesses: &[SignatureBlock],
) -> Result<Vec<String>, KernelError> {
    let mut provided = BTreeMap::new();
    for block in witnesses {
        if provided.insert(&block.signer.identity_id, block).is_some() {
            return Err(KernelError::new(
                ErrorCode::DuplicateWitnessKey,
                "duplicate witness signature in commit request",
            ));
        }
    }
    let mismatch = || {
        KernelError::new(
            ErrorCode::ReceiptSignatureInvalid,
            "witness signature set does not match the prepared receipt",
        )
    };
    if provided.len() != draft.witnesses.len() {
        return Err(mismatch());
    }
    let context = tx.verify_with(Usage::New);
    let mut values = Vec::new();
    for (index, slot) in draft.witnesses.iter().enumerate() {
        let block = provided.get(&slot.identity_id).ok_or_else(mismatch)?;
        if block.signer != *slot {
            return Err(KernelError::new(
                ErrorCode::KeyMismatch,
                "a witness signed with another key than the prepared one",
            ));
        }
        draft.verify_witness(index, &block.value, &context)?;
        values.push(block.value.clone());
    }
    Ok(values)
}

fn finish(tx: &Tx, new: NewReceipt) -> Result<ReceiptView, KernelError> {
    let NewReceipt {
        prepared,
        draft,
        witness_values,
        capability,
        maximum_uses,
        maximum_quantity,
    } = new;
    let receipt = draft.complete(
        &witness_values,
        timestamp(tx.now)?,
        tx.signing_key()?,
        &tx.policy,
    )?;
    let row = receipt_row(&receipt, "local", receipt.witnesses.len() as u32, tx.now)?;

    let (mut ledger, stock_created, reservation_created) = load_allocation_from_events(tx.conn)?;
    ledger.commit_delivery(&prepared.reservation_id)?;
    persist_allocation(
        tx.conn,
        &ledger,
        &stock_created,
        &reservation_created,
        tx.now,
    )?;
    if !kw_storage::insert_receipt(tx.conn, &row)? {
        return Err(KernelError::new(
            ErrorCode::DuplicateOperation,
            "receipt digest already stored; refusing a second delivery",
        ));
    }

    let digest = &prepared.capability_digest;
    let uses = capability.local_uses.saturating_add(1);
    let quantity = capability
        .local_executed_quantity
        .saturating_add(prepared.quantity);
    kw_storage::update_capability_usage(tx.conn, digest, uses, quantity)?;
    if uses >= maximum_uses || quantity >= maximum_quantity {
        let status = CapabilityStatus::PendingReconciliation;
        kw_storage::update_capability_status(tx.conn, digest, status.as_str())?;
    }
    kw_storage::update_proposal_status(tx.conn, &prepared.proposal_id, "COMMITTED")?;
    let outbox = outbox_row(new_uuid_v4()?, &row.receipt_digest, tx.now);
    kw_storage::enqueue_outbox(tx.conn, &outbox)?;
    tx.event(
        kind::DELIVERY_COMMITTED,
        &events::DeliveryCommitted {
            proposal_id: prepared.proposal_id,
            capability_digest: prepared.capability_digest,
            item_id: prepared.item_id,
            quantity: prepared.quantity,
            reservation_id: prepared.reservation_id,
            receipt_id: row.receipt_id.clone(),
            receipt_digest: row.receipt_digest.clone(),
            receipt_json: row.canonical_json.clone(),
            verified_witness_count: row.verified_witness_count,
            outbox_id: outbox.outbox_id.clone(),
        },
    )?;
    Ok(ReceiptView::from(&row))
}

/// Durable outbox entry for eventual upstream sync. There is no network adapter: the entry stays
/// pending and is visible in status output.
pub(crate) fn outbox_row(outbox_id: String, receipt_digest: &str, now: i64) -> OutboxRow {
    OutboxRow {
        outbox_id,
        kind: "receipt_sync".to_owned(),
        payload_json: serde_json::json!({ "receipt_digest": receipt_digest }).to_string(),
        created_at_unix: now,
        attempts: 0,
        delivered_at_unix: None,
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
