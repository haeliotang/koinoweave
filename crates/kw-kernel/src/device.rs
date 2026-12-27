// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device handle: creating and opening it, its WR signatures, time anchors, inventory and
//! status.
//!
//! One [`Device`] owns one local database. All state changes are committed as
//! event + projection changes in a single SQLite transaction. The kernel never
//! contacts the network; synchronization is an explicit exchange of files, so the
//! offline path is the primary path.

use crate::authorize::recheck_all;
use crate::clock::{Clock, SystemClock, TimeAssessment};
use crate::context::{Tx, read};
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::identity::{self, DeviceOptions, OwnIdentity, OwnKeys, RecoverySink};
use crate::model::{DeviceStatus, StockView, parse_resource_class, parse_unit};
use crate::reconcile::refused_receipts;
use crate::rotation;
use crate::trust::check_text;
use kw_allocation::{AllocationLedger, ReservationStatus};
use kw_contract::{ErrorCode, IdentityStatus};
use kw_crypto::{Purpose, weave};
use kw_storage::{
    DATABASE_FILE, StockRow, Storage, StorageError, load_reservations, load_stock,
    replace_allocation,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The local Koinoweave kernel for one device.
pub struct Device {
    pub(crate) storage: Storage,
    pub(crate) own: OwnIdentity,
    /// `None` on a read-only device, which has not read its keystore.
    pub(crate) keys: Option<OwnKeys>,
    pub(crate) data_dir: PathBuf,
    pub(crate) clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("identity_id", self.own.id())
            .field("name", &self.own.name)
            .field("key_epoch", &self.own.signer.key_epoch)
            .field("key_id", &self.own.signer.key_id)
            .field("data_dir", &self.data_dir)
            .field("read_only", &self.keys.is_none())
            .finish()
    }
}

impl Device {
    /// Create a device with a new identity. Only this function and [`Self::recover_new`] create
    /// a data directory.
    ///
    /// `recovery` receives the recovery key before the device exists, and is the only one to
    /// have it. An existing device is refused (`KW-6001`) and left alone.
    pub fn create(
        data_dir: impl AsRef<Path>,
        recovery: &dyn RecoverySink,
        clock: Arc<dyn Clock>,
        options: &DeviceOptions,
    ) -> Result<Self, KernelError> {
        rotation::create(data_dir.as_ref(), recovery, clock, options, &|_| ())
    }

    /// Open an existing device using the system clock. Never creates one (`KW-6004`).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, KernelError> {
        Self::open_with_clock(data_dir, Arc::new(SystemClock::new()))
    }

    /// Open an existing device with an injected clock.
    pub fn open_with_clock(
        data_dir: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, KernelError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let (storage, keystore) = kw_storage::open_device(&data_dir)?;
        // One snapshot: another process may replace the keys at any time.
        let snapshot = storage
            .connection()
            .unchecked_transaction()
            .map_err(StorageError::from)?;
        kw_storage::verify_event_chain(&snapshot)?;
        let own = identity::load(&snapshot)?;
        let keys = identity::open_keys(&snapshot, keystore, &own)?;
        snapshot.finish().map_err(StorageError::from)?;
        Ok(Self {
            storage,
            own,
            keys: Some(keys),
            data_dir,
            clock,
        })
    }

    /// Open an existing device strictly read-only: nothing is created or changed and the
    /// keystore is not read. Signing and writing are refused with `KW-6001`.
    pub fn open_existing_readonly(data_dir: impl AsRef<Path>) -> Result<Self, KernelError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let storage = Storage::open_read_only(data_dir.join(DATABASE_FILE))?;
        // One snapshot, as in `open_with_clock`.
        let snapshot = storage
            .connection()
            .unchecked_transaction()
            .map_err(StorageError::from)?;
        kw_storage::verify_event_chain(&snapshot)?;
        let own = identity::load(&snapshot)?;
        snapshot.finish().map_err(StorageError::from)?;
        Ok(Self {
            storage,
            own,
            keys: None,
            data_dir,
            clock: Arc::new(SystemClock::new()),
        })
    }

    pub fn identity_id(&self) -> &str {
        self.own.id().as_str()
    }

    pub fn device_name(&self) -> &str {
        &self.own.name
    }

    /// The key this device holds, as it stands in the signatures it makes.
    pub fn key_ref(&self) -> &kw_contract::KeyRef {
        &self.own.signer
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

    /// One write transaction with the write lock taken first. It commits if `f` returns `Ok`.
    pub(crate) fn write<T>(
        &mut self,
        f: impl FnOnce(&mut Tx) -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        let keys = self.keys.as_ref().ok_or_else(read_only)?;
        let (own, clock) = (&self.own, self.clock.as_ref());
        self.storage
            .immediate_transaction(|conn| f(&mut Tx::new(conn, clock, own, keys)?))
    }

    pub(crate) fn require_writable(&self) -> Result<(), KernelError> {
        self.keys.as_ref().map(drop).ok_or_else(read_only)
    }

    pub(crate) fn now(&self) -> i64 {
        self.clock.now_unix()
    }

    // -- weave-record -------------------------------------------------------

    /// Raw Ed25519 public key of this device for `weave-record/1` (public material only). It is
    /// not a Koinoweave signing key; an interop binding ties it to the device identity.
    pub fn wr_public_key_bytes(&self) -> [u8; 32] {
        *self.own.wr_key.as_bytes()
    }

    pub fn wr_key_id(&self) -> String {
        self.own.wr_key.key_id().to_string()
    }

    fn weave_key(&self) -> Result<&weave::WrSecretKey, KernelError> {
        let keys = self.keys.as_ref().ok_or_else(read_only)?;
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            self.own.require_current(view.conn)?;
            let identity = view.known_identity(self.own.id())?;
            self.own.require_in_force(view.conn, &identity)
        })?;
        Ok(&keys.weave)
    }

    /// Sign exactly a `weave-record/1` record digest with the WR key. Callers cannot sign
    /// arbitrary bytes.
    pub fn sign_weave_record_digest(&self, digest: &str) -> Result<[u8; 64], KernelError> {
        let digest = parse_weave_digest(digest)?;
        Ok(self.weave_key()?.sign_record(&digest)?)
    }

    /// Sign exactly a `weave-record/1` manifest digest with the WR key. Callers cannot sign
    /// arbitrary bytes.
    pub fn sign_weave_manifest_digest(&self, digest: &str) -> Result<[u8; 64], KernelError> {
        let digest = parse_weave_digest(digest)?;
        Ok(self.weave_key()?.sign_manifest(&digest)?)
    }

    /// Read one persistent weave salt.
    pub fn weave_salt(
        &self,
        origin: &str,
        kind: &str,
        id: &str,
    ) -> Result<Option<String>, KernelError> {
        Ok(kw_storage::weave_salt_get(
            self.storage.connection(),
            origin,
            kind,
            id,
        )?)
    }

    /// Persist one weave salt (additive write; no arbitrary SQL).
    pub fn weave_salt_put(
        &mut self,
        origin: &str,
        kind: &str,
        id: &str,
        salt: &str,
    ) -> Result<(), KernelError> {
        self.write(|tx| Ok(kw_storage::weave_salt_put(tx.conn, origin, kind, id, salt)?))
    }

    /// Read one persistent opaque record id.
    pub fn weave_opaque_id(
        &self,
        origin: &str,
        kind: &str,
        id: &str,
    ) -> Result<Option<String>, KernelError> {
        Ok(kw_storage::weave_opaque_id_get(
            self.storage.connection(),
            origin,
            kind,
            id,
        )?)
    }

    /// Persist one opaque record id.
    pub fn weave_opaque_id_put(
        &mut self,
        origin: &str,
        kind: &str,
        id: &str,
        opaque_id: &str,
    ) -> Result<(), KernelError> {
        self.write(|tx| {
            Ok(kw_storage::weave_opaque_id_put(
                tx.conn, origin, kind, id, opaque_id,
            )?)
        })
    }

    /// Persist the current scoped chain state.
    pub fn weave_chain_put(
        &mut self,
        state: &kw_storage::WeaveExportState,
    ) -> Result<(), KernelError> {
        self.write(|tx| Ok(kw_storage::weave_export_state_put(tx.conn, state)?))
    }

    /// Allocate the next chain epoch for a scope; history is preserved.
    pub fn weave_chain_new_epoch(&mut self, origin: &str, scope: &str) -> Result<i64, KernelError> {
        self.write(|tx| Ok(kw_storage::weave_export_new_epoch(tx.conn, origin, scope)?))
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
        state: &kw_storage::WeaveExportState,
    ) -> Result<(), KernelError> {
        self.write(|tx| {
            kw_storage::weave_export_history_append(
                tx.conn,
                origin,
                scope,
                epoch,
                seq,
                digest,
                canonical,
                created_at_unix,
            )?;
            Ok(kw_storage::weave_export_state_put(tx.conn, state)?)
        })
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
        let clock = Arc::clone(&self.clock);
        self.write(|tx| {
            let row = kw_storage::TimeAnchorRow {
                anchor_id: 0,
                source: source.to_owned(),
                anchored_at_unix,
                uncertainty_seconds,
                recorded_at_unix: tx.now,
            };
            kw_storage::insert_time_anchor(tx.conn, &row)?;
            tx.event(
                kind::TIME_ANCHOR_RECORDED,
                &events::TimeAnchorRecorded {
                    source: source.to_owned(),
                    anchored_at_unix,
                    uncertainty_seconds,
                    recorded_at_unix: tx.now,
                },
            )?;
            let latest = kw_storage::latest_time_anchor(tx.conn)?;
            tx.time = TimeAssessment::from_anchor(latest.as_ref(), clock.as_ref());
            recheck_all(tx)?;
            Ok(tx.time.clone())
        })
    }

    /// Current local time assessment from the latest anchor.
    pub fn time_assessment(&self) -> Result<TimeAssessment, KernelError> {
        let anchor = kw_storage::latest_time_anchor(self.storage.connection())?;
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
        check_text(item_id, "item_id", 1, 128)?;
        parse_resource_class(resource_class)?;
        parse_unit(unit)?;
        if quantity == 0 {
            return Err(KernelError::new(
                ErrorCode::QuantityZero,
                "stock quantity must be positive",
            ));
        }
        self.write(|tx| {
            let (conn, now) = (tx.conn, tx.now);
            let (mut ledger, mut stock_created, res_created) = load_allocation(tx)?;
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
            tx.event(kind::STOCK_REGISTERED, &payload)?;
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

    // -- status -------------------------------------------------------------

    pub fn status(&self) -> Result<DeviceStatus, KernelError> {
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            let conn = view.conn;
            // From the database: another process may have replaced the key since this one opened.
            let own = identity::load(conn)?;
            let mut capability_status_counts: BTreeMap<String, u32> = BTreeMap::new();
            for cap in kw_storage::list_capabilities(conn)? {
                *capability_status_counts.entry(cap.status).or_default() += 1;
            }
            let identity_state = kw_storage::local_identity(conn)?.state;
            let identity_diverged = !own.is_in_force(&*view.known_identity(own.id())?);
            let mut signing_purposes = Vec::new();
            if identity_state == IdentityStatus::Active.as_str() && !identity_diverged {
                let suite = own.signer.suite()?;
                // The recovery key signs the remaining purpose.
                let allowed = Purpose::ALL.into_iter().filter(|purpose| {
                    *purpose != Purpose::IdentityRecovery
                        && view.policy.check_sign(suite, *purpose).is_ok()
                });
                signing_purposes.extend(allowed.map(|purpose| purpose.name().to_owned()));
            }
            Ok(DeviceStatus {
                identity_id: own.id().to_string(),
                key_epoch: own.signer.key_epoch,
                key_id: own.signer.key_id.to_string(),
                suite: own.signer.suite.clone(),
                public_key: own.public_key.to_base64(),
                wr_key_id: own.wr_key.key_id().to_string(),
                identity_state,
                identity_diverged,
                signing_purposes,
                device_name: own.name.clone(),
                data_dir: self.data_dir.display().to_string(),
                event_count: kw_storage::event_count(conn)?,
                last_event_seq: kw_storage::last_event(conn)?.map(|event| event.seq),
                pending_outbox: kw_storage::outbox_pending_count(conn)?,
                time: view.time.clone(),
                table_counts: kw_storage::table_counts(conn)?,
                capability_status_counts,
                unaccepted_receipts: refused_receipts(conn)?.unaccepted,
            })
        })
    }
}

fn read_only() -> KernelError {
    KernelError::invalid_state("the device is open read-only; it can neither write nor sign")
}

fn parse_weave_digest(digest: &str) -> Result<[u8; 32], KernelError> {
    weave::parse_digest(digest).ok_or_else(|| {
        KernelError::new(
            ErrorCode::SchemaInvalid,
            "weave-record digest must be sha256:<64 lowercase hex>",
        )
    })
}

/// Rebuild the allocation ledger from the event log.
///
/// The ledger is the only mutable inventory model; reconstructing it from events
/// on every write makes projections provably derived from the audit log, whose chain is verified,
/// and avoids a second, divergent state store. Returned maps carry registration
/// timestamps for rows that need one.
pub(crate) type AllocationReplay = (
    AllocationLedger,
    BTreeMap<String, i64>,
    BTreeMap<String, i64>,
);

pub(crate) fn load_allocation(tx: &Tx) -> Result<AllocationReplay, KernelError> {
    let mut ledger = AllocationLedger::new();
    let mut stock_created: BTreeMap<String, i64> = BTreeMap::new();
    let mut reservation_created: BTreeMap<String, i64> = BTreeMap::new();
    for event in &*tx.ledger()? {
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
