// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic replay and projection verification.
//!
//! `verify_replay` performs three checks without any network access:
//!
//! 1. the event log hash chain verifies;
//! 2. every signed artifact in an event verifies again, with the identities and the crypto
//!    policy as they were at that event, so a later rotation or revocation does not matter;
//! 3. folding the event log gives exactly the rows of the live database, in every column of every
//!    table that follows from the ledger. The secrets cannot follow from it, but which keys they
//!    are does. The `weave_*` tables are kept by the weave crates and not part of the ledger.
//!
//! Replay re-applies *recorded decisions*, not new policy: it is an integrity
//! check over the local history, not a re-adjudication of remote authorization.

use crate::capability::new_row;
use crate::checkpoint;
use crate::context::Pinned;
use crate::delivery::{outbox_row, prepared_draft};
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::exchange::{admit_receipt, receipt_of_same_id, receipt_row, refused_row};
use crate::identity::{DEVICE_KEY, META_DEVICE_NAME, WEAVE_KEY, binding_row};
use crate::reconcile::{apply_statuses, conflict_rows, reports_refused, run_row};
use kw_contract::{
    BindingRole, Digest, ErrorCode, IdentityId, IdentityRegistry, InteropKeyBinding, KeyRef,
    LedgerCheckpoint, ReceiptDraft, ReceiptEnvelope, RecordBody, VerifyContext, WitnessCheck,
    parse_capability, parse_receipt, parse_receipt_strict,
};
use kw_crypto::{Policy, Usage};
use kw_ledger::EventRecord;
use kw_storage::{
    AuthorityState, CapabilityRow, IdentityRow, LedgerRows, PeerRole, ProposalRow, ReceiptRow,
    RefusedReceiptRow, ReservationRow, SecretLabel, StockRow, Storage, StorageError, TighteningRow,
    TimeAnchorRow, ledger_rows,
};
use rusqlite::Connection;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Outcome of a replay verification run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayReport {
    pub chain_ok: bool,
    pub events: u64,
    /// Capabilities and receipts, also refused ones, whose signatures were verified again.
    pub artifacts_verified: u64,
    pub digest_live: String,
    pub digest_replayed: String,
    pub projections_match: bool,
    /// Human-readable mismatch descriptions. Empty means all checks passed.
    pub mismatches: Vec<String>,
}

pub(crate) fn verify_replay(device: &Device) -> Result<ReplayReport, KernelError> {
    verify_replay_under(device, Policy::builtin())
}

/// `policy` is the built-in one of the running build. It may be stricter than that of the build
/// which wrote the ledger, so everything recorded is judged as history.
fn verify_replay_under(device: &Device, policy: Policy) -> Result<ReplayReport, KernelError> {
    let conn = device
        .storage()
        .connection()
        .unchecked_transaction()
        .map_err(StorageError::from)?;
    let events = kw_storage::list_events(&conn)?;
    let chain_ok = kw_ledger::verify_chain(&events).is_ok();
    let mut mismatches = Vec::new();
    if !chain_ok {
        mismatches.push("event hash chain does not verify".to_owned());
    }
    let mut replay = Replay::new(policy)?;
    for event in &events {
        if let Err(error) = replay.apply(event) {
            mismatches.push(format!("event {} ({}): {error}", event.seq, event.kind));
        }
    }
    let artifacts_verified = replay.artifacts_verified;
    let replayed = replay.finish()?;
    let mut live = ledger_rows(&conn)?;
    add_secrets(&mut live, kw_storage::list_secret_labels(&conn)?);
    describe_differences(&live, &replayed, &mut mismatches);
    Ok(ReplayReport {
        chain_ok,
        events: events.len() as u64,
        artifacts_verified,
        digest_live: digest(&live)?,
        digest_replayed: digest(&replayed)?,
        projections_match: mismatches.is_empty(),
        mismatches,
    })
}

/// The state after the events applied so far.
struct Replay {
    /// An empty database, filled by the same functions that write the live one.
    storage: Storage,
    registry: IdentityRegistry,
    policy: Policy,
    /// Rows that change often; written to the database at the end.
    stock: BTreeMap<String, StockRow>,
    reservations: BTreeMap<String, ReservationRow>,
    secrets: BTreeMap<String, (SecretLabel, i64)>,
    /// Capabilities that this identity used outside this ledger.
    used_elsewhere: BTreeSet<String>,
    first_event_hash: String,
    artifacts_verified: u64,
}

fn unknown(what: &str) -> KernelError {
    KernelError::internal(format!("refers to an unknown {what}"))
}

/// The members of a payload that repeat what others in it say must agree with them.
fn require(holds: bool, what: &str) -> Result<(), KernelError> {
    if holds {
        return Ok(());
    }
    Err(KernelError::internal(format!("contradicts itself: {what}")))
}

fn read<T: DeserializeOwned>(event: &EventRecord) -> Result<T, KernelError> {
    Ok(serde_json::from_str(&event.payload_json)?)
}

impl Replay {
    fn new(policy: Policy) -> Result<Self, KernelError> {
        Ok(Self {
            storage: Storage::open_in_memory()?,
            registry: IdentityRegistry::new(),
            policy,
            stock: BTreeMap::new(),
            reservations: BTreeMap::new(),
            secrets: BTreeMap::new(),
            used_elsewhere: BTreeSet::new(),
            first_event_hash: String::new(),
            artifacts_verified: 0,
        })
    }

    fn finish(self) -> Result<LedgerRows, KernelError> {
        let conn = self.storage.connection();
        let stock: Vec<StockRow> = self.stock.into_values().collect();
        let reservations: Vec<ReservationRow> = self.reservations.into_values().collect();
        kw_storage::replace_allocation(conn, &stock, &reservations)?;
        let mut rows = ledger_rows(conn)?;
        add_secrets(&mut rows, self.secrets.into_values());
        Ok(rows)
    }

    fn conn(&self) -> &Connection {
        self.storage.connection()
    }

    /// What this device accepted once stays valid, under the policy it had at that event.
    fn history(&self) -> VerifyContext<'_> {
        VerifyContext::new(&self.registry, &self.policy, Usage::History)
    }

    fn apply(&mut self, event: &EventRecord) -> Result<(), KernelError> {
        if event.seq == 1 {
            self.first_event_hash.clone_from(&event.hash);
        }
        let at = event.created_at_unix;
        match event.kind.as_str() {
            kind::DEVICE_INITIALIZED => self.device_initialized(read(event)?, at),
            kind::IDENTITY_RECORDS_IMPORTED => self.records_imported(read(event)?, at),
            kind::IDENTITY_ROTATED => self.key_replaced(read(event)?, false, at),
            kind::IDENTITY_RECOVERED => self.key_replaced(read(event)?, true, at),
            kind::LEDGER_CHECKPOINT_CREATED => self.checkpoint(read(event)?, event),
            kind::INTEROP_BINDING_STORED => {
                let payload: events::InteropBindingStored = read(event)?;
                let binding: InteropKeyBinding = serde_json::from_value(payload.interop_binding)?;
                require(binding.role == BindingRole::Issuer, "role")?;
                binding.verify(&self.history())?;
                kw_storage::insert_interop_binding(self.conn(), &binding_row(&binding, at)?)?;
                Ok(())
            }
            kind::TRUST_ISSUER_ADDED => {
                let row = read::<events::TrustIssuerAdded>(event)?.into_row(at);
                Ok(kw_storage::insert_trust_issuer(self.conn(), &row)?)
            }
            kind::TRUST_ISSUER_REVOKED => {
                let payload: events::TrustIssuerRevoked = read(event)?;
                let id = &payload.identity_id;
                match kw_storage::revoke_trust_issuer(self.conn(), id, at, &payload.reason)? {
                    true => Ok(()),
                    false => Err(unknown("issuer")),
                }
            }
            kind::PEER_ADDED => self.peer_added(read(event)?, at),
            kind::PEER_REVOKED => {
                let payload: events::PeerRevoked = read(event)?;
                let (id, reason) = (&payload.identity_id, &payload.reason);
                let revoked = match payload.role {
                    None => kw_storage::revoke_peer(self.conn(), id, at, reason)?,
                    Some(role) => {
                        let role = PeerRole::parse(&role).ok_or_else(|| unknown("role"))?;
                        kw_storage::revoke_peer_role(self.conn(), id, role, at, reason)?
                    }
                };
                revoked.then_some(()).ok_or_else(|| unknown("peer or role"))
            }
            kind::CRYPTO_POLICY_TIGHTENED => {
                let payload: events::CryptoPolicyTightened = read(event)?;
                self.policy.tighten(&payload.tightening);
                let row = TighteningRow {
                    event_seq: event.seq,
                    tightening: payload.tightening,
                    created_at_unix: at,
                };
                Ok(kw_storage::insert_tightening(self.conn(), &row)?)
            }
            kind::TIME_ANCHOR_RECORDED => {
                let payload: events::TimeAnchorRecorded = read(event)?;
                let row = TimeAnchorRow {
                    anchor_id: 0,
                    source: payload.source,
                    anchored_at_unix: payload.anchored_at_unix,
                    uncertainty_seconds: payload.uncertainty_seconds,
                    recorded_at_unix: payload.recorded_at_unix,
                };
                Ok(kw_storage::insert_time_anchor(self.conn(), &row)?)
            }
            kind::STOCK_REGISTERED => {
                let payload: events::StockRegistered = read(event)?;
                let row = StockRow {
                    item_id: payload.item_id.clone(),
                    resource_class: payload.resource_class,
                    unit: payload.unit,
                    total: payload.quantity,
                    reserved: 0,
                    delivered: 0,
                    registered_at_unix: payload.registered_at_unix,
                };
                self.stock.insert(payload.item_id, row);
                Ok(())
            }
            kind::CAPABILITY_ADMITTED | kind::CAPABILITY_QUARANTINED => {
                self.capability(read(event)?, at)
            }
            kind::CAPABILITY_STATUS_CHANGED => {
                let payload: events::CapabilityStatusChanged = read(event)?;
                let digest = &payload.content_digest;
                let row = self.capability_row(digest)?;
                require(
                    row.status == "QUARANTINED"
                        && row.authority_state == AuthorityState::Active
                        && payload.status == "ADMITTED",
                    "only a quarantine that is lifted changes the status here",
                )?;
                kw_storage::update_capability_status(self.conn(), digest, &payload.status)?;
                if let Some(accepted_at) = payload.accepted_at_unix {
                    kw_storage::mark_capability_accepted(self.conn(), digest, accepted_at)?;
                }
                Ok(())
            }
            kind::CAPABILITY_AUTHORITY_CHANGED => {
                let payload: events::CapabilityAuthorityChanged = read(event)?;
                let state = authority(&payload.authority_state)?;
                let digest = &payload.content_digest;
                let changed = kw_storage::update_capability_authority(self.conn(), digest, state)?;
                require(
                    changed,
                    "the state was the same, or REVOKED, which is final",
                )
            }
            kind::DELIVERY_PREPARED => self.delivery_prepared(read(event)?, at),
            kind::DELIVERY_CANCELLED => {
                let payload: events::DeliveryCancelled = read(event)?;
                self.end_delivery(
                    &payload.reservation_id,
                    "RELEASED",
                    &payload.proposal_id,
                    "CANCELLED",
                )
            }
            kind::DELIVERY_COMMITTED => self.delivery_committed(read(event)?, at),
            kind::RECEIPT_INGESTED => {
                let payload: events::ReceiptIngested = read(event)?;
                let verified = parse_receipt(payload.canonical_json.as_bytes(), &self.history())?;
                let row = receipt_row(
                    &verified.receipt,
                    &payload.origin,
                    payload.verified_witness_count,
                    at,
                )?;
                self.receipt(&row, &payload.receipt_digest)
            }
            kind::RECONCILIATION_COMPLETED => self.reconciled(read(event)?, at),
            kind::RECEIPT_REJECTED => self.receipt_rejected(read(event)?, event.seq),
            kind::IMPORT_ITEMS_REJECTED => {
                let payload: events::ImportItemsRejected = read(event)?;
                require(
                    payload.count > 0 && payload.count == payload.total(),
                    "count",
                )
            }
            // Other refusals and the note about a divergence change no row.
            kind::CAPABILITY_REJECTED | kind::DELIVERY_REJECTED | kind::LOCAL_IDENTITY_DIVERGED => {
                Ok(())
            }
            _ => Err(KernelError::internal("unknown kind of event")),
        }
    }

    fn device_initialized(
        &mut self,
        payload: events::DeviceInitialized,
        at: i64,
    ) -> Result<(), KernelError> {
        let id = IdentityId::parse(&payload.identity_id)?;
        self.records(&id, &payload.identity_records, true, at)?;
        self.own_binding(&id, payload.interop_binding, at)?;
        kw_storage::meta_set(self.conn(), META_DEVICE_NAME, &payload.device_name)?;
        Ok(())
    }

    fn records_imported(
        &mut self,
        payload: events::IdentityRecordsImported,
        at: i64,
    ) -> Result<(), KernelError> {
        let id = IdentityId::parse(&payload.identity_id)?;
        let new = kw_storage::get_identity(self.conn(), id.as_str())?.is_none();
        require(new == payload.newly_pinned, "newly_pinned")?;
        let identity = self.records(&id, &payload.records, false, at)?;
        let head = identity.state.head.map(|digest| digest.to_prefixed_hex());
        require(identity.state.status.as_str() == payload.state, "state")?;
        require(head == payload.head_digest, "head_digest")
    }

    fn key_replaced(
        &mut self,
        payload: events::IdentityKeyReplaced,
        recovered: bool,
        at: i64,
    ) -> Result<(), KernelError> {
        let id = IdentityId::parse(&payload.identity_id)?;
        require(
            kw_storage::local_identity(self.conn())?.identity_id == payload.identity_id,
            "not the device's identity",
        )?;
        let identity = self.records(&id, &payload.records, false, at)?;
        let head = identity
            .state
            .head
            .and_then(|digest| identity.chain.record(&digest))
            .ok_or_else(|| unknown("record"))?;
        let as_named = match head.record().body {
            RecordBody::Rotate { .. } => !recovered,
            RecordBody::Recover { .. } => recovered,
            _ => false,
        };
        require(as_named, "type of the record")?;
        let signer = self.own_binding(&id, payload.interop_binding, at)?;
        require(
            signer.key_epoch == payload.key_epoch && signer.key_id.as_str() == payload.key_id,
            "key",
        )
    }

    /// Store new records and derive the state of the identity.
    fn records(
        &mut self,
        id: &IdentityId,
        records: &[Value],
        is_local: bool,
        at: i64,
    ) -> Result<Pinned, KernelError> {
        self.registry.pin(id);
        let report = self.registry.import_recorded(id, records, &self.policy)?;
        if let Some(issue) = report.issues.into_iter().next() {
            return Err(issue.error.into());
        }
        require(report.known.is_empty(), "a record was stored before")?;
        let chain = self.registry.chain(id).ok_or_else(|| unknown("identity"))?;
        let identity = Pinned::new(chain.clone())?;
        let conn = self.storage.connection();
        if kw_storage::get_identity(conn, id.as_str())?.is_some() {
            kw_storage::update_identity_state(conn, id, &identity.state)?;
        } else {
            let row = IdentityRow::new(id, is_local, &identity.state, at);
            kw_storage::insert_identity(conn, &row)?;
        }
        for digest in &report.added {
            let record = chain.record(digest).ok_or_else(|| unknown("record"))?;
            kw_storage::insert_identity_record(conn, record, at)?;
        }
        Ok(identity)
    }

    /// The device binds its WR key with each new key of its own, and from then on it holds the
    /// secrets of both.
    fn own_binding(
        &mut self,
        id: &IdentityId,
        binding: Value,
        at: i64,
    ) -> Result<KeyRef, KernelError> {
        let binding: InteropKeyBinding = serde_json::from_value(binding)?;
        let verified = binding.verify(&self.history())?;
        let signer = binding.signature.signer.clone();
        let chain = self.registry.chain(id).ok_or_else(|| unknown("identity"))?;
        require(binding.role == BindingRole::Device, "role of the binding")?;
        require(chain.current_signer()? == signer, "the binding's key")?;
        kw_storage::insert_interop_binding(self.conn(), &binding_row(&binding, at)?)?;

        let label = SecretLabel::signing(DEVICE_KEY, &signer, &verified.signer.purposes);
        self.secrets.insert(DEVICE_KEY.to_owned(), (label, at));
        let label = SecretLabel::weave(WEAVE_KEY, id, signer.key_epoch, &verified.wr_key);
        // An unchanged WR key keeps its stored secret.
        let kept = self
            .secrets
            .get(WEAVE_KEY)
            .is_some_and(|(stored, _)| stored.key_id == label.key_id);
        if !kept {
            self.secrets.insert(WEAVE_KEY.to_owned(), (label, at));
        }
        Ok(signer)
    }

    fn checkpoint(
        &mut self,
        payload: events::LedgerCheckpointCreated,
        event: &EventRecord,
    ) -> Result<(), KernelError> {
        let checkpoint: LedgerCheckpoint = serde_json::from_value(payload.checkpoint)?;
        checkpoint
            .verify(&self.history())
            .map_err(|error| checkpoint::mismatch(error.to_string()))?;
        // Somebody else's checkpoint can be true and still say nothing for this device.
        let own = IdentityId::parse(&kw_storage::local_identity(self.conn())?.identity_id)?;
        let chain = self
            .registry
            .chain(&own)
            .ok_or_else(|| unknown("identity"))?;
        if chain.current_signer().ok().as_ref() != Some(&checkpoint.signature.signer) {
            return Err(checkpoint::mismatch(
                "the checkpoint is not signed with the key this device had then",
            ));
        }
        let holds = checkpoint.seq + 1 == event.seq
            && checkpoint.head_hash.to_prefixed_hex() == event.prev_hash
            && checkpoint.first_event_hash.to_prefixed_hex() == self.first_event_hash;
        if !holds {
            return Err(checkpoint::mismatch(
                "the checkpoint covers other events than the ones before it",
            ));
        }
        let row = checkpoint::row(&checkpoint, event.seq, event.created_at_unix)?;
        kw_storage::insert_ledger_checkpoint(self.conn(), &row)?;
        Ok(())
    }

    fn peer_added(&mut self, payload: events::PeerAdded, at: i64) -> Result<(), KernelError> {
        let (peer, roles) = payload.into_rows(at)?;
        kw_storage::insert_peer(self.conn(), &peer)?;
        for role in &roles {
            kw_storage::insert_peer_role(self.conn(), role)?;
        }
        Ok(())
    }

    fn capability_row(&self, digest: &str) -> Result<CapabilityRow, KernelError> {
        kw_storage::get_capability_by_digest(self.conn(), digest)?
            .ok_or_else(|| unknown("capability"))
    }

    fn capability(
        &mut self,
        payload: events::CapabilityDecision,
        at: i64,
    ) -> Result<(), KernelError> {
        let verified = parse_capability(payload.canonical_json.as_bytes(), &self.history())?;
        let row = CapabilityRow {
            status: payload.status,
            authority_state: authority(&payload.authority_state)?,
            accepted_at_unix: payload.accepted_at_unix,
            ..new_row(&verified, at)
        };
        require(row.content_digest == payload.content_digest, "digest")?;
        require(row.envelope_id == payload.envelope_id, "envelope_id")?;
        kw_storage::insert_capability(self.conn(), &row)?;
        self.artifacts_verified += 1;
        Ok(())
    }

    /// The rules of the kernel for one more delivery. An honest device records every change of
    /// authority before it goes on, so what a delivery needed is in the events before it.
    fn check_permitted(&self, digest: &str, quantity: u64) -> Result<(), KernelError> {
        let row = self.capability_row(digest)?;
        let refuse = |why: &str| {
            Err(KernelError::internal(format!(
                "a delivery that was not permitted: {why}"
            )))
        };
        if row.status != "ADMITTED" {
            return refuse(&format!("the capability was {}", row.status));
        }
        if row.authority_state != AuthorityState::Active {
            let state = row.authority_state.as_str();
            return refuse(&format!("its authority was {state}"));
        }
        if self.used_elsewhere.contains(digest) {
            return refuse("the capability was used outside this ledger");
        }
        if row.local_uses >= row.maximum_offline_uses
            || row.local_executed_quantity.saturating_add(quantity) > row.maximum_quantity
        {
            return refuse("it exceeds the limits of the capability");
        }
        Ok(())
    }

    fn delivery_prepared(
        &mut self,
        payload: events::DeliveryPrepared,
        at: i64,
    ) -> Result<(), KernelError> {
        let draft = prepared_draft(&payload)?;
        let own = IdentityId::parse(&kw_storage::local_identity(self.conn())?.identity_id)?;
        let chain = self
            .registry
            .chain(&own)
            .ok_or_else(|| unknown("identity"))?;
        require(chain.current_signer()? == draft.signature, "executor")?;
        // Reported below, after the rows are made: otherwise every later event about this
        // delivery would be reported too, and hide the cause.
        let permitted = self.check_permitted(&payload.capability_digest, payload.quantity);
        let stock = self
            .stock
            .get_mut(&payload.item_id)
            .ok_or_else(|| unknown("stock item"))?;
        stock.reserved = stock.reserved.saturating_add(payload.quantity);
        self.reservations.insert(
            payload.reservation_id.clone(),
            ReservationRow {
                reservation_id: payload.reservation_id.clone(),
                item_id: payload.item_id.clone(),
                capability_digest: payload.capability_digest.clone(),
                quantity: payload.quantity,
                purpose: payload.capability_digest.clone(),
                status: "ACTIVE".to_owned(),
                created_at_unix: at,
            },
        );
        let row = ProposalRow {
            proposal_id: payload.proposal_id,
            capability_digest: payload.capability_digest,
            item_id: payload.item_id,
            quantity: payload.quantity,
            reservation_id: payload.reservation_id,
            receipt_id: payload.receipt_id,
            operation_id: payload.operation_id,
            receipt_draft_json: payload.receipt_draft_json,
            status: "PREPARED".to_owned(),
            created_at_unix: at,
        };
        kw_storage::insert_proposal(self.conn(), &row)?;
        permitted
    }

    fn end_delivery(
        &mut self,
        reservation_id: &str,
        reservation_status: &str,
        proposal_id: &str,
        proposal_status: &str,
    ) -> Result<(), KernelError> {
        let reservation = self
            .reservations
            .get_mut(reservation_id)
            .ok_or_else(|| unknown("reservation"))?;
        reservation.status = reservation_status.to_owned();
        let quantity = reservation.quantity;
        let stock = self
            .stock
            .get_mut(&reservation.item_id)
            .ok_or_else(|| unknown("stock item"))?;
        stock.reserved = stock.reserved.saturating_sub(quantity);
        if reservation_status == "DELIVERED" {
            stock.delivered = stock.delivered.saturating_add(quantity);
        }
        kw_storage::get_proposal(self.conn(), proposal_id)?.ok_or_else(|| unknown("proposal"))?;
        kw_storage::update_proposal_status(self.conn(), proposal_id, proposal_status)?;
        Ok(())
    }

    fn delivery_committed(
        &mut self,
        payload: events::DeliveryCommitted,
        at: i64,
    ) -> Result<(), KernelError> {
        let verified = parse_receipt_strict(payload.receipt_json.as_bytes(), &self.history())?;
        let receipt = receipt_row(
            &verified.receipt,
            "local",
            payload.verified_witness_count,
            at,
        )?;
        let digest = &payload.capability_digest;
        require(receipt.capability_digest == *digest, "capability")?;
        require(receipt.quantity == payload.quantity, "quantity")?;
        require(receipt.receipt_id == payload.receipt_id, "receipt_id")?;
        // The draft fixes the operation, the executor's key and the witnesses.
        let proposal = kw_storage::get_proposal(self.conn(), &payload.proposal_id)?
            .ok_or_else(|| unknown("proposal"))?;
        let prepared = ReceiptDraft::parse(proposal.receipt_draft_json.as_bytes())?;
        require(
            verified.receipt.draft() == prepared,
            "not what was prepared",
        )?;
        require(
            proposal.status == "PREPARED"
                && proposal.reservation_id == payload.reservation_id
                && proposal.item_id == payload.item_id,
            "proposal",
        )?;
        let permitted = self.check_permitted(digest, payload.quantity);
        self.end_delivery(
            &payload.reservation_id,
            "DELIVERED",
            &payload.proposal_id,
            "COMMITTED",
        )?;
        let row = self.capability_row(digest)?;
        let uses = row.local_uses.saturating_add(1);
        let quantity = row.local_executed_quantity.saturating_add(payload.quantity);
        kw_storage::update_capability_usage(self.conn(), digest, uses, quantity)?;
        // Mirrors the kernel's post-commit status rule: a capability
        // becomes pending reconciliation once its local use or
        // quantity budget is exhausted.
        if uses >= row.maximum_offline_uses || quantity >= row.maximum_quantity {
            let status = "PENDING_RECONCILIATION";
            kw_storage::update_capability_status(self.conn(), digest, status)?;
        }
        let outbox = outbox_row(payload.outbox_id, &receipt.receipt_digest, at);
        kw_storage::enqueue_outbox(self.conn(), &outbox)?;
        self.receipt(&receipt, &payload.receipt_digest)?;
        permitted
    }

    fn receipt(&mut self, row: &ReceiptRow, digest: &str) -> Result<(), KernelError> {
        require(row.receipt_digest == digest, "receipt digest")?;
        require(
            kw_storage::insert_receipt(self.conn(), row)?,
            "the receipt was stored before",
        )?;
        self.artifacts_verified += 1;
        Ok(())
    }

    /// What a refused receipt says is signed, and why it was refused follows from the events
    /// before it. So an edited or invented refusal does not replay.
    fn receipt_rejected(
        &mut self,
        payload: events::ReceiptRejected,
        event_seq: u64,
    ) -> Result<(), KernelError> {
        let receipt = ReceiptEnvelope::parse(payload.canonical_json.as_bytes())?;
        let verified = receipt.verify(&self.history())?;
        let conn = self.storage.connection();
        let row = RefusedReceiptRow {
            event_seq,
            ..refused_row(&verified, &payload.error_code)
        };
        require(
            verified.canonical_envelope == payload.canonical_json,
            "receipt",
        )?;
        require(
            row.receipt_digest == payload.receipt_digest,
            "receipt digest",
        )?;
        require(
            row.capability_digest == payload.capability_digest,
            "capability",
        )?;
        require(
            row.executor_identity_id == payload.executor_identity_id,
            "executor",
        )?;
        require(row.receipt_id == payload.receipt_id, "receipt_id")?;
        require(row.quantity == payload.quantity, "quantity")?;
        require(
            receipt_of_same_id(conn, &row)? == payload.stored_receipt_digest,
            "stored receipt",
        )?;
        let is_own = kw_storage::local_identity(conn)?.identity_id == row.executor_identity_id;
        let own_capability = is_own.then(|| row.capability_digest.clone());
        require(
            own_capability == payload.own_capability_digest,
            "own capability",
        )?;
        require(
            kw_storage::get_receipt_by_digest(conn, &row.receipt_digest)?.is_none(),
            "the receipt was accepted before",
        )?;

        let code = if row.error_code == ErrorCode::ReceiptSignatureInvalid.as_str() {
            // The policy only gets stricter, so a witness that failed then fails now.
            let now = VerifyContext::new(&self.registry, &self.policy, Usage::New);
            let witnesses = verified.receipt.check_witnesses(&now)?;
            let failed = |check: &WitnessCheck| !check.verified() && !check.is_unknown();
            witnesses
                .iter()
                .any(failed)
                .then_some(ErrorCode::ReceiptSignatureInvalid.as_str())
        } else {
            let chain = self
                .registry
                .chain(&verified.executor_ref().identity_id)
                .ok_or_else(|| unknown("identity"))?;
            let executor = Pinned::new(chain.clone())?;
            match admit_receipt(conn, &executor.state, &verified) {
                Ok(()) => None,
                Err(error) => Some(error.code()),
            }
        };
        require(
            code == Some(row.error_code.as_str()),
            "the receipt was not to be refused for this reason",
        )?;
        kw_storage::insert_refused_receipt(conn, &row)?;
        self.used_elsewhere.extend(own_capability);
        self.artifacts_verified += 1;
        Ok(())
    }

    fn reconciled(
        &mut self,
        payload: events::ReconciliationCompleted,
        at: i64,
    ) -> Result<(), KernelError> {
        let conn = self.storage.connection();
        let conflicts = conflict_rows(&payload.report, at)?;
        let ids = conflicts.iter().map(|row| &row.conflict_id);
        require(ids.eq(&payload.conflict_ids), "conflict_ids")?;
        require(payload.report.digest == payload.report_digest, "digest")?;
        require(payload.report.is_consistent(), "report")?;
        require(
            reports_refused(conn, &payload.report)?,
            "the refused receipts in the report",
        )?;
        kw_storage::clear_conflicts(conn)?;
        for row in &conflicts {
            kw_storage::insert_conflict(conn, row)?;
        }
        let run = run_row(&payload.run_id, &payload.report, at)?;
        kw_storage::insert_reconciliation_run(conn, &run)?;
        let changed = apply_statuses(conn, &payload.report)?;
        require(
            changed == payload.capability_statuses,
            "capability_statuses",
        )
    }
}

fn authority(text: &str) -> Result<AuthorityState, KernelError> {
    AuthorityState::parse(text).ok_or_else(|| unknown("authority state"))
}

/// Which keys the secrets are, as rows like the others. The secrets themselves are not read.
fn add_secrets(rows: &mut LedgerRows, secrets: impl IntoIterator<Item = (SecretLabel, i64)>) {
    for (label, created_at) in secrets {
        let columns = [
            ("identity_id", label.identity_id),
            ("key_epoch", label.key_epoch.to_string()),
            ("key_id", label.key_id),
            ("suite", label.suite),
            ("purposes", label.purposes),
            ("created_at_unix", created_at.to_string()),
        ];
        rows.insert(
            format!("secrets {}", label.name),
            columns.map(|(name, value)| (name.to_owned(), value)).into(),
        );
    }
}

fn describe_differences(live: &LedgerRows, replayed: &LedgerRows, out: &mut Vec<String>) {
    for (key, row) in live {
        let Some(other) = replayed.get(key) else {
            out.push(format!("{key} exists live but not in replay"));
            continue;
        };
        // Both sides have the same schema, so the same columns.
        for (column, value) in row {
            let expected = other.get(column).map_or("", String::as_str);
            if value != expected {
                out.push(format!(
                    "{key} {column} differs: live {}, replay {}",
                    events::bounded(value),
                    events::bounded(expected)
                ));
            }
        }
    }
    for key in replayed.keys().filter(|key| !live.contains_key(*key)) {
        out.push(format!("{key} exists in replay but not live"));
    }
}

fn digest(rows: &LedgerRows) -> Result<String, KernelError> {
    Ok(Digest::of_bytes(&serde_json::to_vec(rows)?).to_prefixed_hex())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeliveryRequest, DeviceOptions, FixedClock, IssuerTerms, KeyChange, RecoverOptions,
        RecoveryFile, RotateOptions, identity_files, new_identity, rotate_identity,
    };
    use kw_contract::*;
    use kw_crypto::{Status, Suite, Tightening};
    use std::sync::Arc;

    const NOW: i64 = 1_800_000_000;
    const RETIRED: Suite = Suite::MlDsa65Ed25519;

    fn capability(issuer: &KeyChange) -> CapabilityEnvelope {
        let at = |unix| {
            let at = ::time::OffsetDateTime::from_unix_timestamp(unix).unwrap();
            Timestamp::from_datetime_utc(at)
        };
        let signer = issuer.signer().clone();
        let mut envelope = CapabilityEnvelope {
            protocol: CAPABILITY_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            envelope_id: new_uuid_v4().unwrap(),
            source: CapabilitySource {
                system: SourceSystem::Test,
                contract_version: "test".to_owned(),
                record_digest: Digest::of_bytes(b"record"),
                assurance: SourceAssurance::NotEstablished,
            },
            authority: CapabilityAuthority {
                issuer_id: signer.identity_id.clone(),
                policy_digest: Digest::of_bytes(b"policy"),
                authorization_digest: Digest::of_bytes(b"authorization"),
            },
            capability: CapabilityGrant {
                ticket_ref: "AW/TEST/1".to_owned(),
                action: Action::ReleaseResource,
                resource_class: ResourceClass::Food,
                unit: Unit::Ration,
                maximum_quantity: 10,
            },
            constraints: CapabilityConstraints {
                not_before: at(NOW - 60),
                expires_at: at(NOW + 86_400),
                maximum_offline_uses: 2,
                minimum_witnesses: None,
                allow_pending_review: Some(true),
                time_policy: Some(TimePolicy::Strict),
            },
            signature: SignatureBlock::unsigned(signer),
        };
        sign_capability(&mut envelope, &issuer.signing, &Policy::builtin()).unwrap();
        envelope
    }

    /// ADR 0009 decision 4, ADR 0010 decision 8: a later build that lowers the suite to
    /// `HistoryOnly` still replays what a device did with it, and accepts nothing new under it.
    /// A build with that built-in status is, for this, the same as one whose policy starts with it.
    #[test]
    fn a_ledger_replays_after_its_suite_was_retired() {
        let builtin = Policy::builtin();
        let dir = tempfile::tempdir().unwrap();
        let recovery = |name: &str| {
            let passphrase = "a passphrase for a test".to_owned();
            RecoveryFile::new(dir.path().join(name), passphrase.into())
        };
        let options = DeviceOptions {
            name: "old".to_owned(),
            suite: RETIRED,
        };
        let clock = Arc::new(FixedClock::new(NOW));
        let first = recovery("first");
        let mut device =
            Device::create(dir.path().join("device"), &first, clock, &options).unwrap();

        // An issuer with a rotation in its past, and one more after it was pinned.
        let role = BindingRole::Issuer;
        let rotation = RotateOptions {
            suite: None,
            accept_until_unix: NOW + 60,
            newer_records: vec![],
        };
        let rotate = |old: &KeyChange, weave| {
            rotate_identity(
                &old.chain,
                &old.signing,
                weave,
                role,
                &rotation,
                NOW,
                &builtin,
            )
            .unwrap()
        };
        let genesis = new_identity(role, RETIRED, None, NOW - 60, &builtin).unwrap();
        let weave = genesis.new_weave.as_ref().unwrap();
        let issuer = rotate(&genesis, weave);
        let id = issuer.chain.identity_id().to_string();
        let terms = IssuerTerms {
            label: "issuer".to_owned(),
            accepted_policy_digests: vec![Digest::of_bytes(b"policy").to_prefixed_hex()],
            accept_unestablished_provenance: true,
            ..IssuerTerms::default()
        };
        let files = identity_files(&issuer.chain).unwrap();
        device.add_trusted_issuer(&id, &files[0], terms).unwrap();
        device.record_time_anchor("test", NOW, 0).unwrap();
        device.register_stock("food", "FOOD", "RATION", 10).unwrap();
        let envelope = serde_json::to_vec(&capability(&issuer)).unwrap();
        let imported = device.import_capability(&envelope).unwrap();
        let proposal = device
            .prepare_delivery(DeliveryRequest {
                capability_digest: imported.capability.content_digest,
                item_id: "food".to_owned(),
                quantity: 1,
                evidence_digest: Digest::of_bytes(b"evidence"),
                evidence_kind: EvidenceKind::DeliveryAttestation,
                witness_identity_ids: vec![],
            })
            .unwrap();
        device
            .commit_delivery(&proposal.proposal_id, vec![])
            .unwrap();
        let next = identity_files(&rotate(&issuer, weave).chain).unwrap();
        device.import_identity_records(&next[0]).unwrap();
        device.rotate_identity(&rotation, &[]).unwrap();
        let options = RecoverOptions {
            reason: RecoverReason::AlgorithmFailure,
            suite: Some(Suite::MlDsa87EcdsaP384),
            compromised_epochs: vec![],
            new_recovery_key: false,
            newer_records: vec![],
        };
        device
            .recover_identity(&first.open().unwrap(), &options, &recovery("second"), &[])
            .unwrap();

        let status = |status| Tightening {
            suite: RETIRED,
            purpose: None,
            status,
        };
        let retired = Policy::with_tightenings(&[status(Status::HistoryOnly)]);
        for policy in [builtin.clone(), retired.clone()] {
            let report = verify_replay_under(&device, policy).unwrap();
            assert_eq!(report.mismatches, [] as [String; 0]);
            assert!(report.projections_match);
        }
        // This is what must never become a built-in status of a released suite.
        let forbidden = Policy::with_tightenings(&[status(Status::Forbidden)]);
        let report = verify_replay_under(&device, forbidden).unwrap();
        assert!(!report.projections_match);

        // The ordinary import stays strict.
        let records: Vec<Value> = kw_contract::IdentityRecordsFile::parse(&files[0])
            .unwrap()
            .records;
        let id = IdentityId::parse(&id).unwrap();
        let mut chain = IdentityChain::new(id);
        let report = chain
            .import(&records, &retired, &no_other_identities)
            .unwrap();
        assert_eq!(report.issues.len(), records.len());
        assert_eq!(report.issues[0].error.code_str(), "KW-8002");
    }
}
