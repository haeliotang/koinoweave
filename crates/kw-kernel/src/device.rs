// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device kernel: identity, trust material, time anchors, inventory and
//! capability admission.
//!
//! One [`Device`] owns one local database. All state changes are committed as
//! event + projection changes in a single SQLite transaction. The kernel never
//! contacts the network; synchronization is an explicit bundle exchange
//! (`delivery` module) so the offline path is the primary path.

use crate::clock::{Clock, SystemClock, TimeAssessment, TimeDecision, decide_time, time_error};
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::model::{
    AdmissionOutcome, CapabilityReport, CapabilityStatus, CapabilityView, DeviceStatus, StockView,
    parse_resource_class, parse_unit,
};
use ed25519_dalek::{Signer as _, SigningKey};
use getrandom::SysRng;
use kw_allocation::{AllocationLedger, ReservationStatus};
use kw_contract::{
    CAPABILITY_PROTOCOL, ContractError, Digest, ErrorCode, KeyRing, parse_capability,
};
use kw_storage::{
    Keystore, Storage, StorageError,
    rows::{
        self, CapabilityRow, PeerKeyRow, StockRow, TrustIssuerRow, append_event,
        get_capability_by_envelope_id, get_secret, get_trust_issuer, insert_capability,
        latest_time_anchor, list_capabilities, list_events, list_peer_keys, list_trust_issuers,
        load_reservations, load_stock, meta_get, meta_set, put_secret, replace_allocation,
        update_capability_status, upsert_peer_key, upsert_trust_issuer,
    },
};
use rand_core::UnwrapErr;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroize;

const DEVICE_SIGNING_SECRET: &str = "device-signing-key";
const SIGNING_AAD: &[u8] = b"kw-device-signing-key-v1";

/// The local Koinoweave kernel for one device.
pub struct Device {
    pub(crate) storage: Storage,
    #[allow(dead_code)]
    pub(crate) keystore: Keystore,
    pub(crate) data_dir: PathBuf,
    pub(crate) device_id: String,
    pub(crate) device_name: String,
    pub(crate) device_key_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("device_key_id", &self.device_key_id)
            .field("data_dir", &self.data_dir)
            .finish()
    }
}

/// Identity material loaded from / created in the database.
struct Identity {
    device_id: String,
    device_name: String,
    device_key_id: String,
    signing_key: SigningKey,
}

impl Device {
    /// Open (or create) the device directory using the system clock.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, KernelError> {
        Self::open_with_clock(data_dir, Arc::new(SystemClock::new()))
    }

    /// Open (or create) the device directory with an injected clock.
    pub fn open_with_clock(
        data_dir: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, KernelError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir).map_err(StorageError::from)?;
        let keystore = Keystore::load_or_create(data_dir.join("keystore.key"))?;
        let mut storage = Storage::open(data_dir.join("kw.db"))?;
        kw_storage::verify_event_chain(storage.connection())?;
        let identity = load_or_init_identity(&mut storage, &keystore, clock.as_ref())?;
        Ok(Self {
            storage,
            keystore,
            data_dir,
            device_id: identity.device_id,
            device_name: identity.device_name,
            device_key_id: identity.device_key_id,
            signing_key: identity.signing_key,
            clock,
        })
    }

    /// Open an **existing initialized** device directory strictly read-only.
    ///
    /// Unlike [`Device::open`] this never creates directories, identity keys,
    /// schema or events. Missing, empty, corrupted, wrong-schema or
    /// missing-identity databases are rejected with an error and no mutation.
    /// Writes through this handle will be refused by SQLite's read-only
    /// connection; the T02 FFI surface only issues read commands.
    pub fn open_existing_readonly(data_dir: impl AsRef<Path>) -> Result<Self, KernelError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let keystore = Keystore::load(data_dir.join("keystore.key"))?;
        let storage = Storage::open_read_only(data_dir.join("kw.db"))?;
        kw_storage::verify_event_chain(storage.connection())?;
        let identity = load_identity_from(&storage, &keystore)?;
        Ok(Self {
            storage,
            keystore,
            data_dir,
            device_id: identity.device_id,
            device_name: identity.device_name,
            device_key_id: identity.device_key_id,
            signing_key: identity.signing_key,
            clock: Arc::new(SystemClock::new()),
        })
    }

    // -- identity & storage access -----------------------------------------

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn device_key_id(&self) -> &str {
        &self.device_key_id
    }

    pub fn device_public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// Raw Ed25519 public key bytes of this device (public material only).
    pub fn local_public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign exactly a `weave-record/1` record digest. The kernel builds the
    /// domain-separated message itself; callers cannot sign arbitrary bytes.
    pub fn sign_weave_record_digest(&self, digest: &str) -> Result<[u8; 64], KernelError> {
        validate_weave_digest(digest)?;
        let mut message = b"weave-record/1/sig\n".to_vec();
        message.extend_from_slice(digest.as_bytes());
        Ok(self.signing_key.sign(&message).to_bytes())
    }

    /// Sign exactly a `weave-record/1` manifest digest. The kernel builds the
    /// domain-separated message itself; callers cannot sign arbitrary bytes.
    pub fn sign_weave_manifest_digest(&self, digest: &str) -> Result<[u8; 64], KernelError> {
        validate_weave_digest(digest)?;
        let mut message = b"weave-record/1/manifest\n".to_vec();
        message.extend_from_slice(digest.as_bytes());
        Ok(self.signing_key.sign(&message).to_bytes())
    }

    /// Read one persistent weave salt.
    pub fn weave_salt(
        &self,
        origin: &str,
        kind: &str,
        id: &str,
    ) -> Result<Option<String>, KernelError> {
        kw_storage::rows::weave_salt_get(self.storage.connection(), origin, kind, id)
            .map_err(|e| KernelError::internal(e.to_string()))
    }

    /// Persist one weave salt (additive write; no arbitrary SQL).
    pub fn weave_salt_put(
        &mut self,
        origin: &str,
        kind: &str,
        id: &str,
        salt: &str,
    ) -> Result<(), KernelError> {
        self.storage.transaction(|conn| {
            kw_storage::rows::weave_salt_put(conn, origin, kind, id, salt)
                .map_err(|e| KernelError::internal(e.to_string()))
        })
    }

    /// Read one persistent opaque record id.
    pub fn weave_opaque_id(
        &self,
        origin: &str,
        kind: &str,
        id: &str,
    ) -> Result<Option<String>, KernelError> {
        kw_storage::rows::weave_opaque_id_get(self.storage.connection(), origin, kind, id)
            .map_err(|e| KernelError::internal(e.to_string()))
    }

    /// Persist one opaque record id.
    pub fn weave_opaque_id_put(
        &mut self,
        origin: &str,
        kind: &str,
        id: &str,
        opaque_id: &str,
    ) -> Result<(), KernelError> {
        self.storage.transaction(|conn| {
            kw_storage::rows::weave_opaque_id_put(conn, origin, kind, id, opaque_id)
                .map_err(|e| KernelError::internal(e.to_string()))
        })
    }

    /// Persist the current scoped chain state.
    pub fn weave_chain_put(
        &mut self,
        state: &kw_storage::rows::WeaveExportState,
    ) -> Result<(), KernelError> {
        self.storage.transaction(|conn| {
            kw_storage::rows::weave_export_state_put(conn, state)
                .map_err(|e| KernelError::internal(e.to_string()))
        })
    }

    /// Allocate the next chain epoch for a scope; history is preserved.
    pub fn weave_chain_new_epoch(&mut self, origin: &str, scope: &str) -> Result<i64, KernelError> {
        self.storage.transaction(|conn| {
            kw_storage::rows::weave_export_new_epoch(conn, origin, scope)
                .map_err(|e| KernelError::internal(e.to_string()))
        })
    }

    /// Append one chain-history row and optionally update state atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn weave_chain_append(
        &mut self,
        origin: &str,
        scope: &str,
        epoch: i64,
        seq: i64,
        digest: &str,
        canonical: &str,
        created_at_unix: i64,
        state: &kw_storage::rows::WeaveExportState,
    ) -> Result<(), KernelError> {
        self.storage.transaction(|conn| {
            kw_storage::rows::weave_export_history_append(
                conn,
                origin,
                scope,
                epoch,
                seq,
                digest,
                canonical,
                created_at_unix,
            )
            .map_err(|e| KernelError::internal(e.to_string()))?;
            kw_storage::rows::weave_export_state_put(conn, state)
                .map_err(|e| KernelError::internal(e.to_string()))
        })
    }

    /// Run a closure in one database transaction with the device signing key and
    /// clock available.
    pub(crate) fn with_tx<T>(
        &mut self,
        f: impl FnOnce(&rusqlite::Connection, &SigningKey, &dyn Clock) -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        let clock = Arc::clone(&self.clock);
        let signing_key = self.signing_key.clone();
        self.storage
            .transaction(|conn| f(conn, &signing_key, clock.as_ref()))
    }

    pub(crate) fn now(&self) -> i64 {
        self.clock.now_unix()
    }

    // -- trust material -----------------------------------------------------

    /// Register or replace a trusted capability issuer key.
    pub fn add_trusted_issuer(
        &mut self,
        issuer_id: &str,
        key_id: &str,
        public_key_hex: &str,
        accepted_policy_digests: Vec<String>,
        valid_from_unix: Option<i64>,
        valid_until_unix: Option<i64>,
    ) -> Result<(), KernelError> {
        validate_identifier(issuer_id, "issuer_id")?;
        validate_identifier(key_id, "key_id")?;
        let public_key = decode_public_key(public_key_hex)?;
        if accepted_policy_digests.is_empty() {
            return Err(KernelError::new(
                ErrorCode::PolicyNotAccepted,
                "at least one accepted policy digest is required",
            ));
        }
        for digest in &accepted_policy_digests {
            Digest::parse_prefixed(digest).map_err(|e| ContractError::schema(e.to_string()))?;
        }
        let now = self.now();
        self.with_tx(|conn, _, _| {
            let row = TrustIssuerRow {
                issuer_id: issuer_id.to_owned(),
                key_id: key_id.to_owned(),
                public_key_hex: public_key_hex.to_owned(),
                accepted_policy_digests: accepted_policy_digests.clone(),
                valid_from_unix,
                valid_until_unix,
                revoked_at_unix: None,
                added_at_unix: now,
            };
            upsert_trust_issuer(conn, &row)?;
            let payload = events::TrustIssuerAdded {
                issuer_id: issuer_id.to_owned(),
                key_id: key_id.to_owned(),
                public_key_hex: public_key_hex.to_owned(),
                accepted_policy_digests: accepted_policy_digests.clone(),
                valid_from_unix,
                valid_until_unix,
                added_at_unix: now,
            };
            append_event(
                conn,
                kind::TRUST_ISSUER_ADDED,
                &events::payload(&payload)?,
                now,
            )?;
            Ok(())
        })?;
        let _ = public_key;
        Ok(())
    }

    pub fn list_trusted_issuers(&self) -> Result<Vec<TrustIssuerRow>, KernelError> {
        Ok(list_trust_issuers(self.storage.connection())?)
    }

    /// Register a peer device/witness public key used to verify imported receipts
    /// and to declare witnesses for a delivery proposal.
    pub fn add_peer_key(
        &mut self,
        key_id: &str,
        public_key_hex: &str,
        label: &str,
    ) -> Result<(), KernelError> {
        validate_identifier(key_id, "key_id")?;
        let public_key = decode_public_key(public_key_hex)?;
        let now = self.now();
        self.with_tx(|conn, _, _| {
            let row = PeerKeyRow {
                key_id: key_id.to_owned(),
                public_key_hex: public_key_hex.to_owned(),
                label: label.to_owned(),
                added_at_unix: now,
            };
            upsert_peer_key(conn, &row)?;
            let payload = events::PeerKeyAdded {
                key_id: key_id.to_owned(),
                public_key_hex: public_key_hex.to_owned(),
                label: label.to_owned(),
                added_at_unix: now,
            };
            append_event(conn, kind::PEER_KEY_ADDED, &events::payload(&payload)?, now)?;
            Ok(())
        })?;
        let _ = public_key;
        Ok(())
    }

    pub fn list_peer_keys(&self) -> Result<Vec<PeerKeyRow>, KernelError> {
        Ok(list_peer_keys(self.storage.connection())?)
    }

    // -- time ---------------------------------------------------------------

    /// Record a time anchor supplied by an operator or (future gate) a verified
    /// external source. `anchored_at_unix` is the trusted instant; `uncertainty_seconds`
    /// bounds its error.
    pub fn record_time_anchor(
        &mut self,
        source: &str,
        anchored_at_unix: i64,
        uncertainty_seconds: i64,
    ) -> Result<TimeAssessment, KernelError> {
        if source.is_empty() || source.chars().count() > 128 {
            return Err(KernelError::new(
                ErrorCode::SchemaInvalid,
                "time anchor source malformed",
            ));
        }
        if !(0..=31_536_000).contains(&uncertainty_seconds) {
            return Err(KernelError::new(
                ErrorCode::SchemaInvalid,
                "time anchor uncertainty must be 0..=31536000 seconds",
            ));
        }
        if anchored_at_unix <= 0 {
            return Err(KernelError::new(
                ErrorCode::SchemaInvalid,
                "time anchor instant must be positive",
            ));
        }
        let recorded_at = self.now();
        let clock = Arc::clone(&self.clock);
        let assessment = self.with_tx(|conn, _, clock_ref| {
            let row = kw_storage::TimeAnchorRow {
                anchor_id: 0,
                source: source.to_owned(),
                anchored_at_unix,
                uncertainty_seconds,
                recorded_at_unix: recorded_at,
            };
            rows::insert_time_anchor(conn, &row)?;
            let payload = events::TimeAnchorRecorded {
                source: source.to_owned(),
                anchored_at_unix,
                uncertainty_seconds,
                recorded_at_unix: recorded_at,
            };
            append_event(
                conn,
                kind::TIME_ANCHOR_RECORDED,
                &events::payload(&payload)?,
                recorded_at,
            )?;
            let latest = latest_time_anchor(conn)?;
            Ok(TimeAssessment::from_anchor(latest.as_ref(), clock_ref))
        })?;
        let _ = clock;
        Ok(assessment)
    }

    /// Current local time assessment from the latest anchor.
    pub fn time_assessment(&self) -> Result<TimeAssessment, KernelError> {
        let conn = self.storage.connection();
        let anchor = latest_time_anchor(conn)?;
        Ok(TimeAssessment::from_anchor(
            anchor.as_ref(),
            self.clock.as_ref(),
        ))
    }

    // -- inventory ----------------------------------------------------------

    /// Register physical stock. Stock is registered once per item id; a retried
    /// registration is rejected rather than silently double-counted.
    pub fn register_stock(
        &mut self,
        item_id: &str,
        resource_class: &str,
        unit: &str,
        quantity: u64,
    ) -> Result<StockView, KernelError> {
        validate_identifier(item_id, "item_id")?;
        parse_resource_class(resource_class)?;
        parse_unit(unit)?;
        if quantity == 0 {
            return Err(KernelError::new(
                ErrorCode::QuantityZero,
                "stock quantity must be positive",
            ));
        }
        let now = self.now();
        self.with_tx(|conn, _, _| {
            let (mut ledger, mut stock_created, res_created) = load_allocation_from_events(conn)?;
            if ledger.stock(item_id).is_some() {
                return Err(KernelError::from(
                    kw_allocation::AllocationError::DuplicateItem {
                        item_id: item_id.to_owned(),
                    },
                ));
            }
            ledger.register_stock(item_id, resource_class, unit, quantity)?;
            stock_created.insert(item_id.to_owned(), now);
            persist_allocation(conn, &ledger, &stock_created, &res_created, now)?;
            let payload = events::StockRegistered {
                item_id: item_id.to_owned(),
                resource_class: resource_class.to_owned(),
                unit: unit.to_owned(),
                quantity,
                registered_at_unix: now,
            };
            append_event(
                conn,
                kind::STOCK_REGISTERED,
                &events::payload(&payload)?,
                now,
            )?;
            let item = ledger.stock(item_id).expect("registered item present");
            Ok(StockView {
                item_id: item.item_id.clone(),
                resource_class: item.resource_class.clone(),
                unit: item.unit.clone(),
                total: item.total,
                reserved: item.reserved,
                delivered: item.delivered,
                available: ledger.available(item_id),
                registered_at_unix: now,
            })
        })
    }

    pub fn list_stock(&self) -> Result<Vec<StockView>, KernelError> {
        let conn = self.storage.connection();
        let stock = load_stock(conn)?;
        let reservations = load_reservations(conn)?;
        let mut reserved_by_item: BTreeMap<&str, u64> = BTreeMap::new();
        for reservation in &reservations {
            if reservation.status == "ACTIVE" {
                *reserved_by_item
                    .entry(reservation.item_id.as_str())
                    .or_default() += reservation.quantity;
            }
        }
        Ok(stock
            .iter()
            .map(|row| StockView {
                item_id: row.item_id.clone(),
                resource_class: row.resource_class.clone(),
                unit: row.unit.clone(),
                total: row.total,
                reserved: row.reserved,
                delivered: row.delivered,
                available: row
                    .total
                    .saturating_sub(row.reserved)
                    .saturating_sub(row.delivered),
                registered_at_unix: row.registered_at_unix,
            })
            .collect())
    }

    // -- capability admission ----------------------------------------------

    /// Ingest and validate a KW-001 capability envelope.
    ///
    /// Never panics on attacker-controlled bytes. A rejected envelope is
    /// recorded as a `capability_rejected` event (for audit) and returned as an
    /// error; a quarantined envelope is persisted and reported as such.
    pub fn import_capability(&mut self, bytes: &[u8]) -> Result<CapabilityReport, KernelError> {
        let issuer_ring = issuer_ring(self.storage.connection())?;
        let verified = match parse_capability(bytes, &issuer_ring) {
            Ok(verified) => verified,
            Err(error) => {
                let now = self.now();
                let payload = events::CapabilityRejected {
                    envelope_id: None,
                    claimed_digest: None,
                    error_code: error.code_str().to_owned(),
                    detail: error.detail().to_owned(),
                };
                self.with_tx(|conn, _, _| {
                    append_event(
                        conn,
                        kind::CAPABILITY_REJECTED,
                        &events::payload(&payload)?,
                        now,
                    )?;
                    Ok(())
                })?;
                return Err(error.into());
            }
        };
        let now = self.now();
        let flow = self.with_tx(|conn, _, clock_ref| {
            let digest = verified.digest.to_prefixed_hex();
            let envelope_id = verified.envelope.envelope_id.clone();
            if let Some(existing) = get_capability_by_envelope_id(conn, &envelope_id)? {
                if existing.canonical_digest == digest {
                    return Ok(AdmissionFlow::AlreadyIngested(cap_view(&existing)));
                }
                let error = KernelError::new(
                    ErrorCode::EnvelopeReplayed,
                    format!("envelope `{envelope_id}` already ingested with a different body"),
                );
                record_capability_rejection(conn, Some(envelope_id), Some(digest), &error, now)?;
                return Ok(AdmissionFlow::Rejected(error));
            }

            let assessment =
                TimeAssessment::from_anchor(latest_time_anchor(conn)?.as_ref(), clock_ref);
            if let Err(error) = check_trust(conn, &verified.envelope, now) {
                record_capability_rejection(conn, Some(envelope_id), Some(digest), &error, now)?;
                return Ok(AdmissionFlow::Rejected(error));
            }
            let decision = decide_time(
                &assessment,
                verified.envelope.constraints.not_before.unix_seconds(),
                verified.envelope.constraints.expires_at.unix_seconds(),
                verified.envelope.constraints.effective_time_policy(),
            );
            let (status, reason_code, note) = match decision {
                TimeDecision::Proceed => (
                    CapabilityStatus::Admitted,
                    None,
                    "validity window established from the local time anchor".to_owned(),
                ),
                TimeDecision::ProceedDegraded => (
                    CapabilityStatus::Admitted,
                    Some(ErrorCode::TimeBoundaryUncertain.as_str().to_owned()),
                    "boundary uncertain; admitted under ALLOW_DEGRADED policy".to_owned(),
                ),
                TimeDecision::Quarantine(code) => (
                    CapabilityStatus::Quarantined,
                    Some(code.to_owned()),
                    "retained but not usable until time confidence improves".to_owned(),
                ),
                TimeDecision::Reject(code) => {
                    let error =
                        time_error(code.as_str(), format!("capability validity window: {code}"));
                    record_capability_rejection(
                        conn,
                        Some(envelope_id),
                        Some(digest),
                        &error,
                        now,
                    )?;
                    return Ok(AdmissionFlow::Rejected(error));
                }
            };

            let envelope = &verified.envelope;
            let row = CapabilityRow {
                envelope_id: envelope.envelope_id.clone(),
                canonical_digest: digest.clone(),
                issuer_id: envelope.authority.issuer_id.clone(),
                key_id: envelope.authority.key_id.clone(),
                policy_digest: envelope.authority.policy_digest.to_prefixed_hex(),
                protocol_version: envelope.version.clone(),
                action: envelope.capability.action.as_str().to_owned(),
                resource_class: envelope.capability.resource_class.as_str().to_owned(),
                unit: envelope.capability.unit.as_str().to_owned(),
                maximum_quantity: envelope.capability.maximum_quantity,
                maximum_offline_uses: envelope.constraints.maximum_offline_uses,
                minimum_witnesses: envelope.constraints.effective_minimum_witnesses(),
                allow_pending_review: envelope.constraints.effective_allow_pending_review(),
                time_policy: envelope
                    .constraints
                    .effective_time_policy()
                    .as_str()
                    .to_owned(),
                not_before_unix: envelope.constraints.not_before.unix_seconds(),
                expires_at_unix: envelope.constraints.expires_at.unix_seconds(),
                status: status.as_str().to_owned(),
                canonical_json: verified.canonical_envelope.clone(),
                imported_at_unix: now,
                local_uses: 0,
                local_executed_quantity: 0,
                conflict_flag: false,
            };
            insert_capability(conn, &row)?;
            let payload = events::CapabilityDecision {
                envelope_id: envelope.envelope_id.clone(),
                canonical_digest: digest,
                canonical_json: verified.canonical_envelope.clone(),
                status: status.as_str().to_owned(),
                decision: events::AdmissionDecision {
                    trust_ok: true,
                    policy_ok: true,
                    time_confidence: assessment.confidence.as_str().to_owned(),
                    earliest_unix: assessment.earliest_unix,
                    latest_unix: assessment.latest_unix,
                    reason_code: reason_code.clone(),
                    note: note.clone(),
                    reevaluated: false,
                },
            };
            let event_kind = if status == CapabilityStatus::Admitted {
                kind::CAPABILITY_ADMITTED
            } else {
                kind::CAPABILITY_QUARANTINED
            };
            append_event(conn, event_kind, &events::payload(&payload)?, now)?;
            let outcome = if status == CapabilityStatus::Admitted {
                AdmissionOutcome::Admitted
            } else {
                AdmissionOutcome::Quarantined
            };
            Ok(AdmissionFlow::Report(CapabilityReport {
                capability: cap_view(&row),
                outcome,
                time: assessment,
                note,
            }))
        })?;

        match flow {
            AdmissionFlow::Report(report) => Ok(report),
            AdmissionFlow::AlreadyIngested(existing) => Ok(CapabilityReport {
                capability: existing,
                outcome: AdmissionOutcome::AlreadyIngested,
                time: self.time_assessment()?,
                note: "already ingested; idempotent no-op".to_owned(),
            }),
            AdmissionFlow::Rejected(error) => Err(error),
        }
    }

    /// Re-evaluate quarantined capabilities after a new time anchor or trust
    /// update. Returns reports for capabilities that became admitted.
    pub fn reevaluate_quarantined(&mut self) -> Result<Vec<CapabilityReport>, KernelError> {
        let now = self.now();
        self.with_tx(|conn, _, clock_ref| {
            let ring = issuer_ring(conn)?;
            let rows = list_capabilities(conn)?;
            let mut reports = Vec::new();
            for row in rows {
                if row.status != CapabilityStatus::Quarantined.as_str() {
                    continue;
                }
                let Ok(verified) = parse_capability(row.canonical_json.as_bytes(), &ring) else {
                    continue;
                };
                if check_trust(conn, &verified.envelope, now).is_err() {
                    continue;
                }
                let assessment =
                    TimeAssessment::from_anchor(latest_time_anchor(conn)?.as_ref(), clock_ref);
                let decision = decide_time(
                    &assessment,
                    verified.envelope.constraints.not_before.unix_seconds(),
                    verified.envelope.constraints.expires_at.unix_seconds(),
                    verified.envelope.constraints.effective_time_policy(),
                );
                if !matches!(
                    decision,
                    TimeDecision::Proceed | TimeDecision::ProceedDegraded
                ) {
                    continue;
                }
                update_capability_status(
                    conn,
                    &row.canonical_digest,
                    CapabilityStatus::Admitted.as_str(),
                )?;
                let payload = events::CapabilityStatusChanged {
                    canonical_digest: row.canonical_digest.clone(),
                    status: CapabilityStatus::Admitted.as_str().to_owned(),
                    reason_code: Some("TIME_CONFIDENCE_RESTORED".to_owned()),
                    detail: "quarantine re-evaluated after time anchor update".to_owned(),
                };
                append_event(
                    conn,
                    kind::CAPABILITY_STATUS_CHANGED,
                    &events::payload(&payload)?,
                    now,
                )?;
                let mut updated = row.clone();
                updated.status = CapabilityStatus::Admitted.as_str().to_owned();
                reports.push(CapabilityReport {
                    capability: cap_view(&updated),
                    outcome: AdmissionOutcome::Admitted,
                    time: assessment,
                    note: "quarantine lifted; capability admitted".to_owned(),
                });
            }
            Ok(reports)
        })
    }

    /// All locally held capabilities.
    pub fn list_capabilities(&self) -> Result<Vec<CapabilityView>, KernelError> {
        Ok(list_capabilities(self.storage.connection())?
            .iter()
            .map(cap_view)
            .collect())
    }

    /// One capability by canonical digest.
    pub fn get_capability(
        &self,
        canonical_digest: &str,
    ) -> Result<Option<CapabilityView>, KernelError> {
        Ok(
            rows::get_capability_by_digest(self.storage.connection(), canonical_digest)?
                .as_ref()
                .map(cap_view),
        )
    }

    // -- status -------------------------------------------------------------

    pub fn status(&self) -> Result<DeviceStatus, KernelError> {
        let conn = self.storage.connection();
        let counts = rows::table_counts(conn)?;
        let event_count = rows::event_count(conn)?;
        let last_event_seq = rows::last_event(conn)?.map(|event| event.seq);
        let pending_outbox = rows::outbox_pending_count(conn)?;
        let mut capability_status_counts: BTreeMap<String, u32> = BTreeMap::new();
        for cap in list_capabilities(conn)? {
            *capability_status_counts.entry(cap.status).or_default() += 1;
        }
        Ok(DeviceStatus {
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            device_key_id: self.device_key_id.clone(),
            device_public_key_hex: self.device_public_key_hex(),
            data_dir: self.data_dir.display().to_string(),
            event_count,
            last_event_seq,
            pending_outbox,
            time: self.time_assessment()?,
            table_counts: counts,
            capability_status_counts,
        })
    }
}

enum AdmissionFlow {
    Report(CapabilityReport),
    AlreadyIngested(CapabilityView),
    Rejected(KernelError),
}

fn record_capability_rejection(
    conn: &rusqlite::Connection,
    envelope_id: Option<String>,
    claimed_digest: Option<String>,
    error: &KernelError,
    now: i64,
) -> Result<(), KernelError> {
    let payload = events::CapabilityRejected {
        envelope_id,
        claimed_digest,
        error_code: error.code().to_owned(),
        detail: error.detail(),
    };
    append_event(
        conn,
        kind::CAPABILITY_REJECTED,
        &events::payload(&payload)?,
        now,
    )?;
    Ok(())
}

/// Trust-record check for a parsed capability envelope. Signature verification
/// happened earlier; this decides whether the signing key is authorized locally.
fn check_trust(
    conn: &rusqlite::Connection,
    envelope: &kw_contract::CapabilityEnvelope,
    now_unix: i64,
) -> Result<(), KernelError> {
    if envelope.protocol != CAPABILITY_PROTOCOL {
        return Err(KernelError::new(
            ErrorCode::UnsupportedProtocol,
            "capability protocol mismatch",
        ));
    }
    let trust = get_trust_issuer(conn, &envelope.authority.key_id)?.ok_or_else(|| {
        KernelError::new(
            ErrorCode::IssuerNotTrusted,
            format!(
                "issuer key `{}` is not trusted on this device",
                envelope.authority.key_id
            ),
        )
    })?;
    if trust.issuer_id != envelope.authority.issuer_id {
        return Err(KernelError::new(
            ErrorCode::AuthorityMismatch,
            format!(
                "trusted key `{}` belongs to issuer `{}`, envelope claims `{}`",
                envelope.authority.key_id, trust.issuer_id, envelope.authority.issuer_id
            ),
        ));
    }
    if let Some(revoked_at) = trust.revoked_at_unix
        && revoked_at <= now_unix
    {
        return Err(KernelError::new(
            ErrorCode::IssuerKeyRevoked,
            format!("issuer key `{}` is revoked", envelope.authority.key_id),
        ));
    }
    if let Some(valid_until) = trust.valid_until_unix
        && now_unix > valid_until
    {
        return Err(KernelError::new(
            ErrorCode::IssuerKeyRevoked,
            format!(
                "issuer key `{}` trust record is no longer valid",
                envelope.authority.key_id
            ),
        ));
    }
    let policy_digest = envelope.authority.policy_digest.to_prefixed_hex();
    if !trust.accepted_policy_digests.contains(&policy_digest) {
        return Err(KernelError::new(
            ErrorCode::PolicyNotAccepted,
            format!(
                "policy digest {policy_digest} is not accepted for issuer `{}`",
                trust.issuer_id
            ),
        ));
    }
    Ok(())
}

fn cap_view(row: &CapabilityRow) -> CapabilityView {
    CapabilityView {
        envelope_id: row.envelope_id.clone(),
        canonical_digest: row.canonical_digest.clone(),
        issuer_id: row.issuer_id.clone(),
        key_id: row.key_id.clone(),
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
        conflict_flag: row.conflict_flag,
        imported_at_unix: row.imported_at_unix,
    }
}

pub(crate) fn issuer_ring(conn: &rusqlite::Connection) -> Result<KeyRing, KernelError> {
    let mut ring = KeyRing::new();
    for row in list_trust_issuers(conn)? {
        ring.insert_public_hex(&row.key_id, &row.public_key_hex)?;
    }
    Ok(ring)
}

pub(crate) fn receipt_ring(
    conn: &rusqlite::Connection,
    local_key_id: &str,
    local_public_key: &[u8; 32],
) -> Result<KeyRing, KernelError> {
    let mut ring = KeyRing::new();
    ring.insert(local_key_id, *local_public_key)?;
    for row in list_peer_keys(conn)? {
        ring.insert_public_hex(&row.key_id, &row.public_key_hex)?;
    }
    Ok(ring)
}

/// Rebuild the allocation ledger from the event log.
///
/// The ledger is the only mutable inventory model; reconstructing it from events
/// on every write makes projections provably derived from the audit log and
/// avoids a second, divergent state store. Returned maps carry registration
/// timestamps for rows that need one.
pub(crate) type AllocationReplay = (
    AllocationLedger,
    BTreeMap<String, i64>,
    BTreeMap<String, i64>,
);

pub(crate) fn load_allocation_from_events(
    conn: &rusqlite::Connection,
) -> Result<AllocationReplay, KernelError> {
    let mut ledger = AllocationLedger::new();
    let mut stock_created: BTreeMap<String, i64> = BTreeMap::new();
    let mut reservation_created: BTreeMap<String, i64> = BTreeMap::new();
    for event in list_events(conn)? {
        match event.kind.as_str() {
            kind::STOCK_REGISTERED => {
                let payload: events::StockRegistered = serde_json::from_str(&event.payload_json)?;
                if ledger.stock(&payload.item_id).is_none() {
                    ledger.register_stock(
                        &payload.item_id,
                        &payload.resource_class,
                        &payload.unit,
                        payload.quantity,
                    )?;
                    stock_created.insert(payload.item_id, event.created_at_unix);
                }
            }
            kind::DELIVERY_PREPARED => {
                let payload: events::DeliveryPrepared = serde_json::from_str(&event.payload_json)?;
                if ledger.reservation(&payload.reservation_id).is_none() {
                    ledger.reserve(
                        &payload.reservation_id,
                        &payload.item_id,
                        payload.quantity,
                        &payload.capability_digest,
                    )?;
                    reservation_created.insert(payload.reservation_id, event.created_at_unix);
                }
            }
            kind::DELIVERY_COMMITTED => {
                let payload: events::DeliveryCommitted = serde_json::from_str(&event.payload_json)?;
                if ledger
                    .reservation(&payload.reservation_id)
                    .is_some_and(|reservation| reservation.status == ReservationStatus::Active)
                {
                    ledger.commit_delivery(&payload.reservation_id)?;
                }
            }
            kind::DELIVERY_CANCELLED => {
                let payload: events::DeliveryCancelled = serde_json::from_str(&event.payload_json)?;
                if ledger
                    .reservation(&payload.reservation_id)
                    .is_some_and(|reservation| reservation.status == ReservationStatus::Active)
                {
                    ledger.release(&payload.reservation_id)?;
                }
            }
            _ => {}
        }
    }
    ledger.check_invariants()?;
    Ok((ledger, stock_created, reservation_created))
}

pub(crate) fn persist_allocation(
    conn: &rusqlite::Connection,
    ledger: &AllocationLedger,
    stock_created: &BTreeMap<String, i64>,
    reservation_created: &BTreeMap<String, i64>,
    now_unix: i64,
) -> Result<(), KernelError> {
    let existing_stock: BTreeMap<String, i64> = load_stock(conn)?
        .into_iter()
        .map(|row| (row.item_id, row.registered_at_unix))
        .collect();
    let existing_reservations: BTreeMap<String, i64> = load_reservations(conn)?
        .into_iter()
        .map(|row| (row.reservation_id, row.created_at_unix))
        .collect();
    let mut stock_rows = Vec::new();
    for item in ledger.items() {
        let registered_at = existing_stock
            .get(&item.item_id)
            .copied()
            .or_else(|| stock_created.get(&item.item_id).copied())
            .unwrap_or(now_unix);
        stock_rows.push(StockRow {
            item_id: item.item_id.clone(),
            resource_class: item.resource_class.clone(),
            unit: item.unit.clone(),
            total: item.total,
            reserved: item.reserved,
            delivered: item.delivered,
            registered_at_unix: registered_at,
        });
    }
    let mut reservation_rows = Vec::new();
    for reservation in ledger.reservations() {
        let created_at = existing_reservations
            .get(&reservation.reservation_id)
            .copied()
            .or_else(|| {
                reservation_created
                    .get(&reservation.reservation_id)
                    .copied()
            })
            .unwrap_or(now_unix);
        let status = match reservation.status {
            ReservationStatus::Active => "ACTIVE",
            ReservationStatus::Delivered => "DELIVERED",
            ReservationStatus::Released => "RELEASED",
        };
        reservation_rows.push(kw_storage::ReservationRow {
            reservation_id: reservation.reservation_id.clone(),
            item_id: reservation.item_id.clone(),
            capability_digest: reservation.purpose.clone(),
            quantity: reservation.quantity,
            purpose: reservation.purpose.clone(),
            status: status.to_owned(),
            created_at_unix: created_at,
        });
    }
    replace_allocation(conn, &stock_rows, &reservation_rows)?;
    Ok(())
}

fn validate_weave_digest(digest: &str) -> Result<(), KernelError> {
    let valid = digest.len() == 71
        && digest.starts_with("sha256:")
        && digest[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(KernelError::new(
            ErrorCode::SchemaInvalid,
            "weave-record digest must be sha256:<64 lowercase hex>",
        ));
    }
    Ok(())
}

/// Load identity material from an already-open database. Never writes.
fn load_identity_from(storage: &Storage, keystore: &Keystore) -> Result<Identity, KernelError> {
    let conn = storage.connection();
    let device_id = meta_get(conn, "device_id")?.ok_or_else(|| {
        KernelError::new(
            ErrorCode::DeviceNotInitialized,
            "database has no device identity; read-only open does not initialize it",
        )
    })?;
    let device_name = meta_get(conn, "device_name")?.ok_or_else(|| {
        KernelError::new(ErrorCode::DeviceNotInitialized, "device_name meta missing")
    })?;
    let device_key_id = meta_get(conn, "device_key_id")?.ok_or_else(|| {
        KernelError::new(
            ErrorCode::DeviceNotInitialized,
            "device_key_id meta missing",
        )
    })?;
    let sealed = get_secret(conn, DEVICE_SIGNING_SECRET)?.ok_or_else(|| {
        KernelError::new(
            ErrorCode::DeviceNotInitialized,
            "device signing secret missing",
        )
    })?;
    let mut seed_bytes = keystore.open(&sealed, SIGNING_AAD)?;
    if seed_bytes.len() != 32 {
        seed_bytes.zeroize();
        return Err(KernelError::internal(
            "device signing seed has wrong length",
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    seed_bytes.zeroize();
    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(Identity {
        device_id,
        device_name,
        device_key_id,
        signing_key,
    })
}

fn load_or_init_identity(
    storage: &mut Storage,
    keystore: &Keystore,
    clock: &dyn Clock,
) -> Result<Identity, KernelError> {
    if meta_get(storage.connection(), "device_id")?.is_some() {
        return load_identity_from(storage, keystore);
    }

    let device_id = Uuid::new_v4().to_string();
    let device_name = "koinod".to_owned();
    let device_key_id = format!("device-{device_id}");
    let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let mut seed = signing_key.to_bytes();
    let sealed = keystore.seal(&seed, SIGNING_AAD)?;
    seed.zeroize();
    let now = clock.now_unix();
    storage.transaction::<(), KernelError, _>(|conn| {
        put_secret(conn, DEVICE_SIGNING_SECRET, &sealed, now)?;
        meta_set(conn, "device_id", &device_id)?;
        meta_set(conn, "device_name", &device_name)?;
        meta_set(conn, "device_key_id", &device_key_id)?;
        let payload = events::DeviceInitialized {
            device_id: device_id.clone(),
            device_name: device_name.clone(),
            device_key_id: device_key_id.clone(),
            device_public_key_hex: public_key_hex.clone(),
            created_at_unix: now,
        };
        append_event(
            conn,
            kind::DEVICE_INITIALIZED,
            &events::payload(&payload)?,
            now,
        )?;
        Ok(())
    })?;
    Ok(Identity {
        device_id,
        device_name,
        device_key_id,
        signing_key,
    })
}

fn validate_identifier(value: &str, field: &str) -> Result<(), KernelError> {
    if value.is_empty() || value.chars().count() > 128 {
        return Err(KernelError::new(
            ErrorCode::SchemaInvalid,
            format!("{field} must be 1..=128 characters"),
        ));
    }
    Ok(())
}

fn decode_public_key(public_key_hex: &str) -> Result<[u8; 32], KernelError> {
    let bytes = hex::decode(public_key_hex)
        .map_err(|_| KernelError::new(ErrorCode::SchemaInvalid, "public key is not valid hex"))?;
    if bytes.len() != 32 {
        return Err(KernelError::new(
            ErrorCode::SchemaInvalid,
            "Ed25519 public key must be 32 bytes",
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}
