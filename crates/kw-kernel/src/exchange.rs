// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Offline exchange: receipt bundles in both directions, receipt import and audit export.

use crate::authorize::{Act, authorize, authorize_receipt};
use crate::bundle::{BUNDLE_FORMAT, ReceiptBundle};
use crate::capability;
use crate::context::{Flow, Tx, View, read};
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::identity;
use crate::model::{AdmissionOutcome, AuditSnapshot, ImportIssue, ImportReport, ReceiptView};
use crate::recorded::Recorded;
use crate::trust::{identity_files, import_records};
use kw_contract::{
    CapabilityEnvelope, ContractError, Digest, ErrorCode, IdentityId, IdentityState, KeyState,
    MAX_CARRIER_BYTES, MAX_CARRIER_ITEMS, ReceiptEnvelope, VerifiedReceipt, canonicalize,
    new_uuid_v4,
};
use kw_crypto::Usage;
use kw_storage::{OutboxRow, PeerRole, ReceiptRow, RefusedReceiptRow};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// An exported bundle. If the identity records do not fit into it, they are in
/// `identity_files` (`kw-identity-records/1`), which the receiver imports first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedBundle {
    pub bundle_json: String,
    pub identity_files: Vec<Vec<u8>>,
    /// Digests of the exported receipts by a key that is compromised now. A device that does not
    /// have them yet refuses them (`KW-8009`): [`COMPROMISED_RECEIPTS_WARNING`], to be shown.
    pub compromised_receipts: Vec<String>,
}

/// To show when receipts of a compromised key are left in the ledger or go into a bundle.
pub const COMPROMISED_RECEIPTS_WARNING: &str = "signed by a key that is declared compromised now. \
     Devices that imported them before the recovery keep them. Every other device refuses them \
     (KW-8009), and its reconciliation lists them as unaccepted receipts and does not count them. \
     They cannot be signed again: report these deliveries another way";

/// The receipts among `rows` whose executor key is compromised now.
pub(crate) fn compromised_receipts(
    view: &View,
    rows: &[ReceiptRow],
) -> Result<Vec<String>, KernelError> {
    let mut found = Vec::new();
    for row in rows {
        let receipt = ReceiptEnvelope::parse(row.canonical_json.as_bytes())?;
        let signer = &receipt.signature.signer;
        let known = view.identity(&signer.identity_id)?;
        let key = known
            .as_ref()
            .and_then(|known| known.state.key(signer.key_epoch, &signer.key_id));
        if key.is_some_and(|key| key.state == KeyState::Compromised) {
            found.push(row.receipt_digest.clone());
        }
    }
    Ok(found)
}

enum ReceiptOutcome {
    Imported,
    Duplicate,
}

impl Device {
    /// Export receipts, the capabilities they reference and the identity records needed to
    /// verify both. `receipts` selects by receipt digest; `None` means all. The carrier is not
    /// signed.
    ///
    /// `KW-1001` if the artifacts alone exceed the limits of a bundle: select fewer receipts.
    pub fn export_receipt_bundle(
        &self,
        receipts: Option<&[String]>,
    ) -> Result<ExportedBundle, KernelError> {
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            let mut rows = kw_storage::list_receipts(view.conn)?;
            if let Some(selected) = receipts {
                let selected: BTreeSet<&str> = selected.iter().map(String::as_str).collect();
                rows.retain(|row| selected.contains(row.receipt_digest.as_str()));
                if rows.len() != selected.len() {
                    return Err(KernelError::invalid_state(
                        "a selected receipt is not stored on this device",
                    ));
                }
            }
            build_bundle(view, self.own.id(), &rows, self.now())
        })
    }

    /// Import a bundle: identity records first, then capabilities, then receipts, each with the
    /// same rules as on its own and in its own transaction. What is refused is an issue in the
    /// report and does not stop the rest. A bundle never pins an identity and never gives trust.
    ///
    /// A receipt that a pinned identity signed and that is refused is kept as evidence. Everything
    /// whose signature could not be verified becomes one event, written last: if the import ends
    /// before it, nothing but this note is missing.
    pub fn import_receipt_bundle(&mut self, bytes: &[u8]) -> Result<ImportReport, KernelError> {
        self.require_writable()?;
        let bundle = ReceiptBundle::parse(bytes)?;
        // Once for the bundle: it reads the whole ledger.
        self.write(|tx| Recorded::checked(tx))?;
        let mut report = ImportReport {
            bundle_id: bundle.bundle_id.clone(),
            ..ImportReport::default()
        };
        self.import_bundled_records(&bundle.identity_records, &mut report);

        let origin = bundle.origin_identity_id.as_str();
        let mut unverified = events::ImportItemsRejected {
            input_digest: Digest::of_bytes(bytes).to_prefixed_hex(),
            origin_identity_hint: Some(origin.to_owned()),
            count: 0,
            capabilities: BTreeMap::new(),
            receipts: BTreeMap::new(),
        };
        for (position, value) in bundle.capabilities.iter().enumerate() {
            let flow = match parsed(value, CapabilityEnvelope::parse) {
                Ok(envelope) => self.write(|tx| capability::import(tx, envelope)),
                Err(error) => Ok(Flow::Unverified(error)),
            };
            count_unverified(&flow, &mut unverified.capabilities);
            match flow.and_then(Flow::into_result).map(|done| done.outcome) {
                Ok(AdmissionOutcome::Admitted) => report.capabilities_imported += 1,
                Ok(AdmissionOutcome::Quarantined) => report.capabilities_quarantined += 1,
                Ok(AdmissionOutcome::AlreadyIngested) => {
                    report.capabilities_already_ingested += 1;
                }
                Err(error) => report.issues.push(ImportIssue::new(
                    "capability",
                    position,
                    value.get("envelope_id").and_then(Value::as_str),
                    &error,
                )),
            }
        }

        for (position, value) in bundle.receipts.iter().enumerate() {
            let flow = match parsed(value, ReceiptEnvelope::parse) {
                Ok(receipt) => self.write(|tx| import_receipt(tx, receipt, origin)),
                Err(error) => Ok(Flow::Unverified(error)),
            };
            count_unverified(&flow, &mut unverified.receipts);
            match flow.and_then(Flow::into_result) {
                Ok(ReceiptOutcome::Imported) => report.receipts_imported += 1,
                Ok(ReceiptOutcome::Duplicate) => report.receipts_duplicate += 1,
                Err(error) => {
                    report.receipts_rejected += 1;
                    report.issues.push(ImportIssue::new(
                        "receipt",
                        position,
                        value.get("receipt_id").and_then(Value::as_str),
                        &error,
                    ));
                }
            }
        }
        unverified.count = unverified.total();
        if unverified.count > 0 {
            self.write(|tx| tx.event(kind::IMPORT_ITEMS_REJECTED, &unverified))?;
        }
        Ok(report)
    }

    fn import_bundled_records(&mut self, records: &[Value], report: &mut ImportReport) {
        let mut groups: BTreeMap<&str, Vec<(usize, Value)>> = BTreeMap::new();
        for (position, record) in records.iter().enumerate() {
            let id = record.get("identity_id").and_then(Value::as_str);
            groups
                .entry(id.unwrap_or_default())
                .or_default()
                .push((position, record.clone()));
        }
        for (id, group) in groups {
            let (positions, records): (Vec<usize>, Vec<Value>) = group.into_iter().unzip();
            let result = IdentityId::parse(id)
                .map_err(KernelError::from)
                .and_then(|id| self.write(|tx| import_records(tx, &id, &records)));
            match result {
                Ok(result) => {
                    report.identity_records_imported += result.added.len() as u32;
                    for issue in result.issues {
                        let position = positions[issue.position];
                        report.issues.push(ImportIssue::new(
                            "identity_record",
                            position,
                            Some(id),
                            &issue.error.into(),
                        ));
                    }
                }
                // For example an identity that is not pinned: one issue for all its records.
                Err(error) => report.issues.push(ImportIssue::new(
                    "identity_record",
                    positions[0],
                    Some(id),
                    &error,
                )),
            }
        }
    }

    pub fn list_receipts(&self) -> Result<Vec<ReceiptView>, KernelError> {
        Ok(kw_storage::list_receipts(self.storage.connection())?
            .iter()
            .map(ReceiptView::from)
            .collect())
    }

    /// Opt-in audit snapshot; the caller decides whether to export it.
    pub fn audit_snapshot(&self) -> Result<AuditSnapshot, KernelError> {
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            let events = kw_storage::list_events(view.conn)?;
            let receipts = kw_storage::list_receipts(view.conn)?;
            let capabilities = kw_storage::list_capabilities(view.conn)?;
            let own = identity::load(view.conn)?;
            Ok(AuditSnapshot {
                format: "kw-audit-export/2".to_owned(),
                identity_id: own.id().to_string(),
                key_epoch: own.signer.key_epoch,
                key_id: own.signer.key_id.to_string(),
                suite: own.signer.suite.clone(),
                public_key: own.public_key.to_base64(),
                wr_key_id: own.wr_key.key_id().to_string(),
                device_name: own.name,
                exported_at_unix: self.now(),
                chain_verified: kw_ledger::verify_chain(&events).is_ok(),
                events,
                receipts: json_values(receipts.iter().map(|row| &row.canonical_json))?,
                capabilities: json_values(capabilities.iter().map(|row| &row.canonical_json))?,
            })
        })
    }

    pub fn pending_outbox(&self) -> Result<Vec<OutboxRow>, KernelError> {
        Ok(kw_storage::pending_outbox(self.storage.connection(), 1000)?)
    }
}

/// One item of a bundle, with everything checked that needs no key.
fn parsed<T>(
    value: &Value,
    parse: fn(&[u8]) -> Result<T, ContractError>,
) -> Result<T, KernelError> {
    Ok(parse(canonicalize(value)?.as_bytes())?)
}

fn count_unverified<T>(flow: &Result<Flow<T>, KernelError>, codes: &mut BTreeMap<String, u64>) {
    if let Ok(Flow::Unverified(error)) = flow {
        *codes.entry(error.code().to_owned()).or_default() += 1;
    }
}

fn json_values<'a>(texts: impl Iterator<Item = &'a String>) -> Result<Vec<Value>, KernelError> {
    texts.map(|text| Ok(serde_json::from_str(text)?)).collect()
}

fn build_bundle(
    view: &View,
    origin: &IdentityId,
    receipts: &[ReceiptRow],
    now: i64,
) -> Result<ExportedBundle, KernelError> {
    let compromised_receipts = compromised_receipts(view, receipts)?;
    let referenced: BTreeSet<&str> = receipts
        .iter()
        .map(|receipt| receipt.capability_digest.as_str())
        .collect();
    let mut capabilities = kw_storage::list_capabilities(view.conn)?;
    capabilities.retain(|row| referenced.contains(row.content_digest.as_str()));

    let mut named = BTreeSet::from([origin.clone()]);
    for row in &capabilities {
        named.insert(IdentityId::parse(&row.issuer_id)?);
    }
    for row in receipts {
        let receipt = ReceiptEnvelope::parse(row.canonical_json.as_bytes())?;
        named.insert(receipt.signature.signer.identity_id);
        named.extend(receipt.witnesses.into_iter().map(|w| w.signer.identity_id));
    }
    let mut chains = Vec::new();
    for id in &named {
        chains.extend(view.identity(id)?);
    }
    // By identity id, and within each by seq and digest.
    let mut identity_records = Vec::new();
    for identity in &chains {
        for checked in identity.chain.export_records() {
            identity_records.push(checked.record().to_value()?);
        }
    }

    let mut bundle = ReceiptBundle {
        format: BUNDLE_FORMAT.to_owned(),
        bundle_id: new_uuid_v4()?,
        created_at_unix: now,
        origin_identity_id: origin.clone(),
        identity_records,
        capabilities: json_values(capabilities.iter().map(|row| &row.canonical_json))?,
        receipts: json_values(receipts.iter().map(|row| &row.canonical_json))?,
    };
    if bundle.receipts.len() <= MAX_CARRIER_ITEMS && bundle.capabilities.len() <= MAX_CARRIER_ITEMS
    {
        let bundle_json = canonicalize(&serde_json::to_value(&bundle)?)?;
        if fits(&bundle, &bundle_json) {
            return Ok(ExportedBundle {
                bundle_json,
                identity_files: Vec::new(),
                compromised_receipts,
            });
        }
        bundle.identity_records.clear();
        let bundle_json = canonicalize(&serde_json::to_value(&bundle)?)?;
        if fits(&bundle, &bundle_json) {
            let mut files = Vec::new();
            for identity in &chains {
                files.extend(identity_files(&identity.chain)?);
            }
            return Ok(ExportedBundle {
                bundle_json,
                identity_files: files,
                compromised_receipts,
            });
        }
    }
    Err(KernelError::new(
        ErrorCode::SchemaInvalid,
        "the receipts do not fit into one bundle; select fewer",
    ))
}

fn fits(bundle: &ReceiptBundle, json: &str) -> bool {
    json.len() <= MAX_CARRIER_BYTES && bundle.identity_records.len() <= MAX_CARRIER_ITEMS
}

fn import_receipt(
    tx: &Tx,
    receipt: ReceiptEnvelope,
    origin_hint: &str,
) -> Result<Flow<ReceiptOutcome>, KernelError> {
    let verified = match receipt.verify(&tx.verify_with(Usage::New)) {
        Ok(verified) => verified,
        Err(error) => return capability::unverified(error.into()),
    };
    let digest = verified.content_digest.to_prefixed_hex();
    if kw_storage::get_receipt_by_digest(tx.conn, &digest)?.is_some() {
        return Ok(Flow::Done(ReceiptOutcome::Duplicate));
    }
    let executor = tx.known_identity(&verified.executor_ref().identity_id)?;
    let accepted = verified
        .clone()
        .require_importable()
        .map_err(KernelError::from)
        .and_then(|_| admit_receipt(tx.conn, &executor.state, &verified));
    if let Err(error) = accepted {
        return refuse_receipt(tx, &verified, origin_hint, error);
    }
    let receipt = &verified.receipt;
    let row = receipt_row(receipt, "imported", count_witnesses(tx, &verified)?, tx.now)?;
    if !kw_storage::insert_receipt(tx.conn, &row)? {
        return Err(KernelError::internal("the receipt appeared meanwhile"));
    }
    tx.event(
        kind::RECEIPT_INGESTED,
        &events::ReceiptIngested {
            receipt_digest: digest,
            canonical_json: row.canonical_json.clone(),
            origin: row.origin.clone(),
            origin_identity_hint: Some(origin_hint.to_owned()),
            verified_witness_count: row.verified_witness_count,
        },
    )?;
    Ok(Flow::Done(ReceiptOutcome::Imported))
}

/// May a receipt that is not stored yet be accepted from this executor, whose identity has this
/// state? The authorization comes first: only an executor that is accepted now can cause
/// `KW-3013`, which becomes a conflict.
pub(crate) fn admit_receipt(
    conn: &Connection,
    executor: &IdentityState,
    verified: &VerifiedReceipt,
) -> Result<(), KernelError> {
    let receipt = &verified.receipt;
    let signer = verified.executor_ref();
    let signed_at = &receipt.signature.signed_at;
    authorize_receipt(conn, executor, signer, PeerRole::Executor, signed_at)?;
    let id = signer.identity_id.as_str();
    match kw_storage::get_receipt_by_id(conn, id, &receipt.receipt_id)? {
        None => Ok(()),
        Some(stored) => Err(KernelError::new(
            ErrorCode::ReceiptIdCollision,
            format!(
                "receipt_id reuse with different content (incoming {}, stored {})",
                verified.content_digest.to_prefixed_hex(),
                stored.receipt_digest
            ),
        )),
    }
}

/// Keep a refused receipt as evidence, once for each digest and code.
fn refuse_receipt(
    tx: &Tx,
    verified: &VerifiedReceipt,
    origin_hint: &str,
    error: KernelError,
) -> Result<Flow<ReceiptOutcome>, KernelError> {
    if error.is_local_failure() {
        return Err(error);
    }
    let mut row = refused_row(verified, error.code());
    if kw_storage::is_receipt_refused(tx.conn, &row.receipt_digest, &row.error_code)? {
        return Ok(Flow::Rejected(error));
    }
    // This identity's own signature, and not in this ledger: the capability cannot be used here
    // as if nothing had happened.
    let is_own = row.executor_identity_id == tx.own.id().as_str();
    let event = tx.event(
        kind::RECEIPT_REJECTED,
        &events::ReceiptRejected {
            receipt_digest: row.receipt_digest.clone(),
            capability_digest: row.capability_digest.clone(),
            executor_identity_id: row.executor_identity_id.clone(),
            receipt_id: row.receipt_id.clone(),
            quantity: row.quantity,
            error_code: row.error_code.clone(),
            detail: events::bounded(&error.detail()),
            stored_receipt_digest: receipt_of_same_id(tx.conn, &row)?,
            origin_identity_hint: Some(origin_hint.to_owned()),
            own_capability_digest: is_own.then(|| row.capability_digest.clone()),
            canonical_json: verified.canonical_envelope.clone(),
        },
    )?;
    row.event_seq = event.seq;
    kw_storage::insert_refused_receipt(tx.conn, &row)?;
    Ok(Flow::Rejected(error))
}

/// The row of a refused receipt, without the number of its event.
pub(crate) fn refused_row(verified: &VerifiedReceipt, code: &str) -> RefusedReceiptRow {
    let receipt = &verified.receipt;
    RefusedReceiptRow {
        receipt_digest: verified.content_digest.to_prefixed_hex(),
        error_code: code.to_owned(),
        capability_digest: receipt.source_capability_digest.to_prefixed_hex(),
        executor_identity_id: verified.executor_ref().identity_id.to_string(),
        receipt_id: receipt.receipt_id.clone(),
        quantity: receipt.resource.quantity,
        event_seq: 0,
    }
}

/// The digest of the receipt whose `receipt_id` a refused one repeats; `None` for other codes.
pub(crate) fn receipt_of_same_id(
    conn: &Connection,
    refused: &RefusedReceiptRow,
) -> Result<Option<String>, KernelError> {
    if refused.error_code != ErrorCode::ReceiptIdCollision.as_str() {
        return Ok(None);
    }
    let (executor, id) = (&refused.executor_identity_id, &refused.receipt_id);
    Ok(kw_storage::get_receipt_by_id(conn, executor, id)?.map(|row| row.receipt_digest))
}

/// Witnesses whose signature verified and who may witness here. Anyone can add an entry to a
/// receipt, so the number of entries says nothing.
fn count_witnesses(tx: &Tx, verified: &VerifiedReceipt) -> Result<u32, KernelError> {
    let signed_at = &verified.receipt.signature.signed_at;
    let mut count = 0;
    for check in verified.witness_checks.iter().filter(|c| c.verified()) {
        let act = Act::Receipt {
            role: PeerRole::Witness,
            signed_at,
        };
        match authorize(tx, &check.signer, act) {
            Ok(_) => count += 1,
            Err(error) if error.is_local_failure() => return Err(error),
            Err(_) => {}
        }
    }
    Ok(count)
}

/// Every column but the last arguments follows from the signed receipt.
pub(crate) fn receipt_row(
    receipt: &ReceiptEnvelope,
    origin: &str,
    verified_witness_count: u32,
    received_at_unix: i64,
) -> Result<ReceiptRow, KernelError> {
    let signature = &receipt.signature;
    Ok(ReceiptRow {
        receipt_id: receipt.receipt_id.clone(),
        receipt_digest: receipt.content_digest()?.to_prefixed_hex(),
        capability_digest: receipt.source_capability_digest.to_prefixed_hex(),
        operation_id: receipt.operation_id.clone(),
        quantity: receipt.resource.quantity,
        resource_class: receipt.resource.resource_class.as_str().to_owned(),
        unit: receipt.resource.unit.as_str().to_owned(),
        executor_identity_id: signature.signer.identity_id.to_string(),
        executor_key_epoch: signature.signer.key_epoch,
        executor_key_id: signature.signer.key_id.to_string(),
        signed_at_unix: signature.signed_at.unix_seconds(),
        executed_at_unix: receipt.execution.executed_at.unix_seconds(),
        time_confidence: receipt.execution.time_confidence.as_str().to_owned(),
        execution_status: receipt.execution.status.as_str().to_owned(),
        witness_count: receipt.witnesses.len() as u32,
        verified_witness_count,
        canonical_json: canonicalize(&serde_json::to_value(receipt)?)?,
        origin: origin.to_owned(),
        received_at_unix,
    })
}

/// The content of a stored capability, if it is the one its digest names.
pub(crate) fn stored_capability(
    digest: &str,
    canonical_json: &str,
) -> Result<CapabilityEnvelope, KernelError> {
    let envelope = CapabilityEnvelope::parse(canonical_json.as_bytes())?;
    require_digest(digest, envelope.content_digest()?.to_prefixed_hex())?;
    Ok(envelope)
}

/// The content of a stored receipt, if it is the one its digest names.
pub(crate) fn stored_receipt(
    digest: &str,
    canonical_json: &str,
) -> Result<ReceiptEnvelope, KernelError> {
    let receipt = ReceiptEnvelope::parse(canonical_json.as_bytes())?;
    require_digest(digest, receipt.content_digest()?.to_prefixed_hex())?;
    Ok(receipt)
}

fn require_digest(expected: &str, actual: String) -> Result<(), KernelError> {
    if actual == expected {
        return Ok(());
    }
    Err(KernelError::new(
        ErrorCode::StorageCorrupt,
        format!("stored artifact {expected} was changed"),
    ))
}
