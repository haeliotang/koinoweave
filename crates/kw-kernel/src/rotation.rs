// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A device's own keys: creating it, replacing its key, recovering it, replacing its KEK.
//!
//! Replacing a key is one transaction: records, binding, new secrets, deletion of the old ones,
//! the event, and a checkpoint signed by the new key. There is no moment at which the ledger
//! names a key that this device does not hold, and the new record can leave the device only
//! after the commit. For a recovery the recovery file is made durable before the commit.

use crate::authorize::recheck_all;
use crate::checkpoint;
use crate::clock::Clock;
use crate::context::{Pinned, Tx, timestamp};
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::exchange::compromised_receipts;
use crate::identity::{
    self, DEVICE_KEY, DeviceOptions, OwnIdentity, OwnKeys, RecoverySink, WEAVE_KEY, binding_row,
    check_name,
};
use crate::recorded::Recorded;
use crate::rekey::{
    Held, KeyChange, RecoverOptions, RotateOptions, UNKNOWN_USE_WARNING, new_identity,
    recover_identity, rotate_identity,
};
use crate::trust::{add_records, check_wr_key, import_records, insert_records};
use kw_contract::{
    BindingRole, ErrorCode, IdentityChain, KeyState, LedgerCheckpoint, OPERATIONAL_PURPOSES,
    OpenedRecovery, RevokeReason,
};
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Policy, SecretKey};
use kw_storage::DeviceCreation;
use kw_storage::device::RotationStep;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// What a rotation or recovery did. Everything in it is public.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyChangeReport {
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    pub suite: String,
    pub public_key: String,
    pub wr_key_id: String,
    /// `weave-record/1` exports need a new cosignature of their owner.
    pub wr_key_changed: bool,
    /// Every key that is declared compromised now.
    pub compromised_key_ids: Vec<String>,
    /// Canonical KW-005 checkpoint by the new key, to be kept elsewhere.
    pub checkpoint: String,
    /// `false`: another process has the database open, so the write-ahead log may still hold the
    /// old, sealed secret. The next writable open removes it.
    pub old_secret_erased: bool,
    /// After a recovery [`crate::UNKNOWN_USE_WARNING`], to be shown.
    pub warning: Option<String>,
    /// After a recovery the digests of the receipts in this ledger whose key is compromised now,
    /// with [`crate::COMPROMISED_RECEIPTS_WARNING`].
    pub compromised_receipts: Vec<String>,
}

/// The points of creating, rotating and recovering at which a crash is tested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStep {
    /// The new keys exist in memory only.
    Made,
    /// The recovery file is durable. Not part of a rotation.
    RecoveryStored,
    /// Everything is in the transaction, not committed.
    Written,
    /// Committed; the write-ahead log may still hold the old secret.
    Committed,
}

/// Called at every step; a crash test ends the process there. It gets nothing but the step.
type Observer<'a> = &'a dyn Fn(KeyStep);
type KekObserver<'a> = &'a dyn Fn(RotationStep);

pub(crate) fn create(
    data_dir: &Path,
    recovery: &dyn RecoverySink,
    clock: Arc<dyn Clock>,
    options: &DeviceOptions,
    at: Observer,
) -> Result<Device, KernelError> {
    make_device(data_dir, recovery, clock, &options.name, at, |now| {
        let policy = Policy::builtin();
        let mut change = new_identity(BindingRole::Device, options.suite, None, now, &policy)?;
        let key = change.new_recovery_key.take();
        let key = key.ok_or_else(|| KernelError::internal("a genesis without recovery key"))?;
        Ok((change, key))
    })
}

/// Keys in memory, recovery file, then the device. `make` returns the recovery key to keep.
fn make_device(
    data_dir: &Path,
    recovery: &dyn RecoverySink,
    clock: Arc<dyn Clock>,
    name: &str,
    at: Observer,
    make: impl FnOnce(i64) -> Result<(KeyChange, SecretKey), KernelError>,
) -> Result<Device, KernelError> {
    check_name(name)?;
    recovery.check(data_dir)?;
    let creation = DeviceCreation::begin(data_dir)?;
    let now = clock.now_unix();
    let (change, recovery_key) = make(now)?;
    at(KeyStep::Made);
    recovery.store(&change.chain, &recovery_key)?;
    drop(recovery_key);
    at(KeyStep::RecoveryStored);
    let (storage, own, keys) =
        identity::commit_new(creation, name, change, now, || at(KeyStep::Written))?;
    at(KeyStep::Committed);
    Ok(Device {
        storage,
        own,
        keys: Some(keys),
        data_dir: data_dir.to_path_buf(),
        clock,
    })
}

/// What a change of keys leaves to do after its commit.
struct Replaced {
    own: OwnIdentity,
    signing: SecretKey,
    new_weave: Option<WrSecretKey>,
    report: KeyChangeReport,
}

impl Device {
    /// [`Self::create`] for crash tests.
    #[doc(hidden)]
    pub fn create_observed(
        data_dir: &Path,
        recovery: &dyn RecoverySink,
        clock: Arc<dyn Clock>,
        options: &DeviceOptions,
        at: Observer,
    ) -> Result<Self, KernelError> {
        create(data_dir, recovery, clock, options, at)
    }

    /// Replace the operational key by a new one and destroy the old one. The WR key stays.
    ///
    /// Prepared deliveries name the old key and cannot be committed any more (`KW-8004`): cancel
    /// them and prepare them again. A rotation does not help against a key that others may know,
    /// nor after an old copy of the database was restored: both need a recovery.
    ///
    /// `checkpoints` are exported KW-005 checkpoints of this device. If one does not match, the
    /// ledger here is not the newest and nothing is changed (`KW-4006`); nor if its signature
    /// cannot be judged here (`KW-1006`, `KW-8001`, `KW-8002`).
    pub fn rotate_identity(
        &mut self,
        options: &RotateOptions,
        checkpoints: &[Vec<u8>],
    ) -> Result<KeyChangeReport, KernelError> {
        self.rotate_identity_observed(options, checkpoints, &|_| ())
    }

    /// [`Self::rotate_identity`] for crash tests.
    #[doc(hidden)]
    pub fn rotate_identity_observed(
        &mut self,
        options: &RotateOptions,
        checkpoints: &[Vec<u8>],
        at: Observer,
    ) -> Result<KeyChangeReport, KernelError> {
        let replaced = self.write(|tx| {
            let signing = tx.signing_key()?;
            // A record that ended the use of this key may have been taken out.
            Recorded::checked(tx)?;
            check_ledger(tx, checkpoints)?;
            let change = rotate_identity(
                &tx.known_identity(tx.own.id())?.chain,
                signing,
                &tx.secrets().weave,
                BindingRole::Device,
                options,
                tx.now,
                &tx.policy,
            )?;
            at(KeyStep::Made);
            let replaced = replace_keys(tx, change, kind::IDENTITY_ROTATED)?;
            at(KeyStep::Written);
            Ok(replaced)
        })?;
        self.adopt(replaced, at)
    }

    /// Replace the operational key by the authority of the recovery key: after a compromise,
    /// when the suite of the key is not trusted any more, after the database was restored from
    /// an old copy, or when others' records have stopped this identity (`KW-8012`). The key of
    /// this device and every key on another branch become compromised for everyone.
    ///
    /// `recovery` is asked to keep the recovery key with the new chain before the commit, also if
    /// the key stays the same: the file used until now is outdated afterwards. Show
    /// [`crate::OUTDATED_RECOVERY_WARNING`]. If this fails with that new file written, delete the
    /// new one and keep the old one.
    ///
    /// `checkpoints` are as for [`Self::rotate_identity`]. After restoring an old copy leave them
    /// out: this ledger will never match them.
    pub fn recover_identity(
        &mut self,
        opened: &OpenedRecovery,
        options: &RecoverOptions,
        recovery: &dyn RecoverySink,
        checkpoints: &[Vec<u8>],
    ) -> Result<KeyChangeReport, KernelError> {
        self.recover_identity_observed(opened, options, recovery, checkpoints, &|_| ())
    }

    /// [`Self::recover_identity`] for crash tests.
    #[doc(hidden)]
    pub fn recover_identity_observed(
        &mut self,
        opened: &OpenedRecovery,
        options: &RecoverOptions,
        recovery: &dyn RecoverySink,
        checkpoints: &[Vec<u8>],
        at: Observer,
    ) -> Result<KeyChangeReport, KernelError> {
        self.require_writable()?;
        recovery.check(&self.data_dir)?;
        let replaced = self.write(|tx| {
            check_ledger(tx, checkpoints)?;
            let change = recover_identity(
                opened,
                Some(Held {
                    chain: &tx.known_identity(tx.own.id())?.chain,
                    signer: &tx.own.signer,
                    weave: &tx.secrets().weave,
                }),
                BindingRole::Device,
                options,
                tx.now,
                &tx.policy,
            )?;
            at(KeyStep::Made);
            let recovery_key = change.new_recovery_key.as_ref();
            recovery.store(&change.chain, recovery_key.unwrap_or(&opened.recovery_key))?;
            at(KeyStep::RecoveryStored);
            let mut replaced = replace_keys(tx, change, kind::IDENTITY_RECOVERED)?;
            replaced.report.warning = Some(UNKNOWN_USE_WARNING.to_owned());
            replaced.report.compromised_receipts =
                compromised_receipts(tx, &kw_storage::list_receipts(tx.conn)?)?;
            at(KeyStep::Written);
            Ok(replaced)
        })?;
        self.adopt(replaced, at)
    }

    /// Recover an identity into a new data directory, without its old database. The new device
    /// has the identity and nothing else: trust, stock, capabilities and history start again.
    ///
    /// What the old device delivered is not known here, and a bundle does not bring it back: its
    /// receipts are refused, because their key is compromised now and this identity is no
    /// executor for itself. So a capability from before the recovery would look unused. If an
    /// imported bundle holds such a receipt, its capability cannot be delivered here any more
    /// (`KW-6001`); without one nothing shows it. Have open capabilities issued again:
    /// [`crate::UNKNOWN_USE_WARNING`], also in the report.
    ///
    /// The WR key was only in the old database, so there is always a new one.
    pub fn recover_new(
        data_dir: impl AsRef<Path>,
        opened: &OpenedRecovery,
        options: &RecoverOptions,
        recovery: &dyn RecoverySink,
        clock: Arc<dyn Clock>,
        name: &str,
    ) -> Result<(Self, KeyChangeReport), KernelError> {
        let data_dir = data_dir.as_ref();
        Self::recover_new_observed(data_dir, opened, options, recovery, clock, name, &|_| ())
    }

    /// [`Self::recover_new`] for crash tests.
    #[doc(hidden)]
    pub fn recover_new_observed(
        data_dir: &Path,
        opened: &OpenedRecovery,
        options: &RecoverOptions,
        recovery: &dyn RecoverySink,
        clock: Arc<dyn Clock>,
        name: &str,
        at: Observer,
    ) -> Result<(Self, KeyChangeReport), KernelError> {
        let device = make_device(data_dir, recovery, clock, name, at, |now| {
            let policy = Policy::builtin();
            let role = BindingRole::Device;
            let mut change = recover_identity(opened, None, role, options, now, &policy)?;
            let key = match change.new_recovery_key.take() {
                Some(key) => key,
                None => copy_of(&opened.recovery_key)?,
            };
            Ok((change, key))
        })?;
        let conn = device.storage.connection();
        let identity = Pinned::new(kw_storage::load_identity_chain(conn, device.own.id())?)?;
        let checkpoint = device.list_checkpoints()?.pop().unwrap_or_default();
        let mut report = report(&device.own, &identity, true, checkpoint);
        report.warning = Some(UNKNOWN_USE_WARNING.to_owned());
        Ok((device, report))
    }

    /// Stop this identity with its own key, for example before the device is taken out of use:
    /// nobody accepts anything new from it and this device signs nothing more (`KW-8012`), until
    /// a recovery. Only [`crate::revoke_identity`] ends an identity for ever.
    pub fn stop_identity(&mut self, reason: RevokeReason) -> Result<(), KernelError> {
        self.write(|tx| {
            let signing = tx.signing_key()?;
            // As in a rotation: the use of this key may have ended already.
            Recorded::checked(tx)?;
            let id = tx.own.id();
            let record = tx.known_identity(id)?.chain.revoke_operational(
                signing,
                reason,
                timestamp(tx.now)?,
                &tx.policy,
            )?;
            let report = import_records(tx, id, &[record.to_value()?])?;
            match report.issues.into_iter().next() {
                Some(issue) => Err(issue.error.into()),
                None => Ok(()),
            }
        })
    }

    /// Replace the key-encryption key that seals the secrets on this device. Nothing that others
    /// see changes, so there is no ledger event.
    ///
    /// After an error the device is opened again if possible. If that fails too, this handle can
    /// only read, and opening the device again shows why.
    pub fn rotate_kek(&mut self) -> Result<(), KernelError> {
        self.rotate_kek_observed(&|_| ())
    }

    /// [`Self::rotate_kek`] for crash tests.
    #[doc(hidden)]
    pub fn rotate_kek_observed(&mut self, at: KekObserver) -> Result<(), KernelError> {
        self.require_writable()?;
        let Some(mut keys) = self.keys.take() else {
            return Err(KernelError::internal("a writable device without keys"));
        };
        match kw_storage::device::rotate_kek_observed(&mut self.storage, &mut keys.keystore, at) {
            Ok(()) => {
                self.keys = Some(keys);
                Ok(())
            }
            Err(error) => {
                // The KEK in `keys` may be the one from before or not; the file system knows.
                if let Ok(device) = Self::open_with_clock(&self.data_dir, Arc::clone(&self.clock)) {
                    *self = device;
                }
                Err(error.into())
            }
        }
    }

    /// Use the new keys, now that they are committed.
    fn adopt(&mut self, replaced: Replaced, at: Observer) -> Result<KeyChangeReport, KernelError> {
        at(KeyStep::Committed);
        let Replaced {
            own,
            signing,
            new_weave,
            mut report,
        } = replaced;
        let old = self
            .keys
            .take()
            .ok_or_else(|| KernelError::internal("a writable device without keys"))?;
        self.keys = Some(OwnKeys {
            signing,
            weave: new_weave.unwrap_or(old.weave),
            keystore: old.keystore,
        });
        self.own = own;
        // The change is done; what is left is noted in the database for the next open.
        report.old_secret_erased = self.storage.truncate_wal().unwrap_or(false);
        Ok(report)
    }
}

/// `SecretKey` has no `Clone` on purpose; this is the one place that needs two.
fn copy_of(key: &SecretKey) -> Result<SecretKey, KernelError> {
    Ok(SecretKey::from_secret_bytes(
        key.suite(),
        &key.to_secret_bytes(),
    )?)
}

/// Every checkpoint must match this ledger. One that cannot be judged does not.
fn check_ledger(tx: &Tx, checkpoints: &[Vec<u8>]) -> Result<(), KernelError> {
    for bytes in checkpoints {
        let report = checkpoint::check(tx, &LedgerCheckpoint::parse_to_check(bytes)?)?;
        if report.outcome != "MATCH" {
            // `OTHER_LEDGER` has no code of its own.
            let code = report.code.as_deref().and_then(ErrorCode::from_code);
            return Err(KernelError::new(
                code.unwrap_or(ErrorCode::ReplayMismatch),
                format!(
                    "a checkpoint does not match this ledger ({}): {}",
                    report.outcome, report.detail
                ),
            ));
        }
    }
    Ok(())
}

/// Write everything that a rotation or recovery changes, with the event and the checkpoint.
fn replace_keys(tx: &Tx, change: KeyChange, event: &str) -> Result<Replaced, KernelError> {
    let id = tx.own.id();
    let known = tx.known_identity(id)?;
    let mut chain: IdentityChain = known.chain.clone();
    // Only the new record and its ancestors. Another branch has no effect any more.
    let added = add_records(tx, &mut chain, &change.line()?)?;
    if let Some(issue) = added.issues.into_iter().next() {
        return Err(issue.error.into());
    }
    let identity = Pinned::new(chain)?;
    if identity.chain.current_signer()? != *change.signer() {
        return Err(KernelError::internal("the new key is not in force"));
    }
    let KeyChange {
        signing,
        new_weave,
        binding,
        ..
    } = change;
    let own = OwnIdentity {
        name: tx.own.name.clone(),
        signer: binding.signature.signer.clone(),
        public_key: signing.public_key().clone(),
        purposes: OPERATIONAL_PURPOSES.to_vec(),
        wr_key: new_weave
            .as_ref()
            .map_or(tx.own.wr_key, |weave| *weave.public_key()),
    };

    kw_storage::update_identity_state(tx.conn, id, &identity.state)?;
    let records = insert_records(tx, &identity.chain, &added.added)?;
    check_wr_key(tx.conn, &binding)?;
    kw_storage::insert_interop_binding(tx.conn, &binding_row(&binding, tx.now)?)?;
    kw_storage::delete_secret(tx.conn, DEVICE_KEY)?;
    if new_weave.is_some() {
        kw_storage::delete_secret(tx.conn, WEAVE_KEY)?;
    }
    identity::put_secrets(
        tx.conn,
        &tx.secrets().keystore,
        &own,
        &signing,
        new_weave.as_ref(),
        tx.now,
    )?;
    tx.event(
        event,
        &events::IdentityKeyReplaced {
            identity_id: id.to_string(),
            key_epoch: own.signer.key_epoch,
            key_id: own.signer.key_id.to_string(),
            records,
            interop_binding: serde_json::to_value(&binding)?,
        },
    )?;
    let identity = tx.replace_identity(identity);
    recheck_all(tx)?;
    let checkpoint = checkpoint::append(tx.conn, tx.now, &tx.policy, &own.signer, &signing)?;
    let report = report(&own, &identity, new_weave.is_some(), checkpoint);
    Ok(Replaced {
        own,
        signing,
        new_weave,
        report,
    })
}

fn report(
    own: &OwnIdentity,
    identity: &Pinned,
    wr_key_changed: bool,
    checkpoint: String,
) -> KeyChangeReport {
    let compromised = |key: &&kw_contract::KeyEntry| key.state == KeyState::Compromised;
    KeyChangeReport {
        identity_id: own.id().to_string(),
        key_epoch: own.signer.key_epoch,
        key_id: own.signer.key_id.to_string(),
        suite: own.signer.suite.clone(),
        public_key: own.public_key.to_base64(),
        wr_key_id: own.wr_key.key_id().to_string(),
        wr_key_changed,
        compromised_key_ids: identity
            .state
            .keys
            .iter()
            .filter(compromised)
            .map(|key| key.key_id.to_string())
            .collect(),
        checkpoint,
        old_secret_erased: true,
        warning: None,
        compromised_receipts: Vec::new(),
    }
}
