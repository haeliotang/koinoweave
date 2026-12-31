// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device's own identity: storing a new one, loading it, and the recovery file.

use crate::checkpoint;
use crate::context::Pinned;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::rekey::KeyChange;
use kw_contract::{
    BindingRole, ErrorCode, IdentityChain, IdentityId, InteropKeyBinding, KeyRef,
    MAX_LARGE_FILE_BYTES, MIN_PASSPHRASE_CHARS, OPERATIONAL_PURPOSES, OpenedRecovery,
    VerifyContext, no_other_identities, open_recovery_file, seal_recovery_file,
};
use kw_crypto::kdf::KdfParams;
use kw_crypto::weave::{WrPublicKey, WrSecretKey};
use kw_crypto::{Policy, PublicKey, Purpose, SecretKey, Suite, Usage};
use kw_storage::{
    DeviceCreation, IdentityRow, InteropBindingRow, Keystore, SecretLabel, Storage, StorageError,
    files,
};
use rusqlite::Connection;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) const DEVICE_KEY: &str = "device-key";
pub(crate) const WEAVE_KEY: &str = "wr-interop";
pub(crate) const META_DEVICE_NAME: &str = "device_name";

/// Takes the recovery key when an identity is created or recovered. The key exists nowhere else:
/// the device does not store it.
pub trait RecoverySink {
    /// Find reasons to refuse before keys are made and before `data_dir` exists.
    fn check(&self, data_dir: &Path) -> Result<(), KernelError>;

    /// Keep the key and its chain durably. The identity changes only after this succeeded.
    fn store(&self, chain: &IdentityChain, recovery_key: &SecretKey) -> Result<(), KernelError>;
}

/// The recovery key in a new `kw-recovery-key/1` file under a passphrase.
///
/// The file system must know owners and modes, for writing it and for opening it: a copy on a FAT
/// or exFAT volume has to be copied back to a local one, with mode 0600, before a recovery.
pub struct RecoveryFile {
    path: PathBuf,
    passphrase: Zeroizing<String>,
}

impl RecoveryFile {
    pub fn new(path: impl Into<PathBuf>, passphrase: Zeroizing<String>) -> Self {
        Self {
            path: path.into(),
            passphrase,
        }
    }

    /// Read and decrypt the file (`KW-4004` for a wrong passphrase).
    pub fn open(&self) -> Result<OpenedRecovery, KernelError> {
        let bytes = files::read_private(&self.path, MAX_LARGE_FILE_BYTES)?;
        Ok(open_recovery_file(&bytes, &self.passphrase)?)
    }
}

impl RecoverySink for RecoveryFile {
    fn check(&self, data_dir: &Path) -> Result<(), KernelError> {
        if self.passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(KernelError::new(
                ErrorCode::SchemaInvalid,
                format!("the passphrase needs at least {MIN_PASSPHRASE_CHARS} characters"),
            ));
        }
        let refuse = |why: &str| {
            KernelError::invalid_state(format!("recovery file {}: {why}", self.path.display()))
        };
        if self.path.symlink_metadata().is_ok() {
            return Err(refuse("exists already"));
        }
        let parent = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let parent = parent
            .canonicalize()
            .map_err(|_| refuse("its directory does not exist"))?;
        // Compared as files, because one directory can have several paths, on macOS also after
        // resolving links. If the data directory does not exist yet, nothing is inside it.
        if let Ok(data_dir) = data_dir.metadata() {
            let is_data_dir = |dir: &Path| {
                dir.metadata()
                    .is_ok_and(|dir| (dir.dev(), dir.ino()) == (data_dir.dev(), data_dir.ino()))
            };
            if parent.ancestors().any(is_data_dir) {
                return Err(refuse("must not be inside the data directory"));
            }
        }
        // An interrupted attempt can leave a complete copy that nobody would think of later.
        if let Some(copy) = files::unfinished_copies(&self.path)?.first() {
            return Err(refuse(&format!(
                "an interrupted attempt left a copy of it, {}; delete that file first",
                copy.display()
            )));
        }
        files::check_private_target(&self.path).map_err(|error| {
            refuse(&format!(
                "a private file cannot be written there ({error}). FAT and exFAT volumes know no \
                 private files: write it to a local encrypted volume and copy it from there"
            ))
        })
    }

    fn store(&self, chain: &IdentityChain, recovery_key: &SecretKey) -> Result<(), KernelError> {
        let bytes =
            seal_recovery_file(chain, recovery_key, &self.passphrase, KdfParams::default())?;
        files::write_new(&self.path, &bytes)?;
        // What counts is what is in the file, not what was meant to be written.
        let opened = self.open()?;
        if opened.recovery_key.public_key() != recovery_key.public_key()
            || opened.chain.identity_id() != chain.identity_id()
        {
            return Err(KernelError::new(
                ErrorCode::KeyMismatch,
                "the recovery file does not hold the recovery key",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct DeviceOptions {
    pub name: String,
    /// Suite of the operational key.
    pub suite: Suite,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self {
            name: "koinod".to_owned(),
            suite: Suite::MlDsa87EcdsaP384,
        }
    }
}

/// Public facts about this device.
#[derive(Clone)]
pub(crate) struct OwnIdentity {
    pub name: String,
    /// The key this device holds. It is the key in force unless the identity has diverged.
    pub signer: KeyRef,
    pub public_key: PublicKey,
    pub purposes: Vec<Purpose>,
    pub wr_key: WrPublicKey,
}

impl OwnIdentity {
    pub fn id(&self) -> &IdentityId {
        &self.signer.identity_id
    }

    /// `KW-6001` if the stored secrets are not the ones this handle holds, because another
    /// process has replaced them since.
    pub fn require_current(&self, conn: &Connection) -> Result<(), KernelError> {
        let labels = kw_storage::list_secret_labels(conn)?;
        let stored = |name: &str, key_id: &str| {
            labels
                .iter()
                .any(|(label, _): &(SecretLabel, i64)| label.name == name && label.key_id == key_id)
        };
        if stored(DEVICE_KEY, self.signer.key_id.as_str())
            && stored(WEAVE_KEY, self.wr_key.key_id().as_str())
        {
            return Ok(());
        }
        Err(KernelError::invalid_state(
            "the keys of this device were replaced by another process; open the device again",
        ))
    }

    /// Is the identity ACTIVE with the key this device holds? `KW-8012` if not: then somebody
    /// else acted with a key of this identity, and nothing may be signed until a `recover`.
    /// The signed records decide; a row that says something else was changed (`KW-4002`).
    pub fn require_in_force(
        &self,
        conn: &Connection,
        identity: &Pinned,
    ) -> Result<(), KernelError> {
        check_row(&kw_storage::local_identity(conn)?, identity)?;
        if self.is_in_force(identity) {
            return Ok(());
        }
        Err(KernelError::new(
            ErrorCode::LocalIdentityDiverged,
            format!(
                "the device identity is {} and the key of this device is not in force; signing \
                 is stopped until a recovery",
                identity.state.status.as_str()
            ),
        ))
    }

    pub fn is_in_force(&self, identity: &Pinned) -> bool {
        identity.state.current_key().is_some_and(|key| {
            key.epoch == self.signer.key_epoch && key.key_id == self.signer.key_id
        })
    }
}

/// The row of the device's own identity must follow from its records.
fn check_row(row: &IdentityRow, identity: &Pinned) -> Result<(), KernelError> {
    let id = identity.chain.identity_id();
    if IdentityRow::new(id, true, &identity.state, row.pinned_at_unix) == *row {
        return Ok(());
    }
    let detail = "the local identity does not match its records".to_owned();
    Err(StorageError::Corrupt(detail).into())
}

/// The secrets of a device that is open for writing.
pub(crate) struct OwnKeys {
    pub signing: SecretKey,
    pub weave: WrSecretKey,
    pub keystore: Keystore,
}

pub(crate) fn check_name(name: &str) -> Result<(), KernelError> {
    crate::trust::check_text(name, "the device name", 1, 128)
}

/// The last step of making a device, after the recovery key is safe: the KEK file, then one
/// transaction with everything else. Whatever fails before its commit leaves no device behind.
pub(crate) fn commit_new(
    creation: DeviceCreation,
    name: &str,
    change: KeyChange,
    now: i64,
    before_commit: impl FnOnce(),
) -> Result<(Storage, OwnIdentity, OwnKeys), KernelError> {
    let policy = Policy::builtin();
    let line = change.line()?;
    let mut chain = IdentityChain::new(change.chain.identity_id().clone());
    let report = chain.import(&line, &policy, &no_other_identities)?;
    if let Some(issue) = report.issues.into_iter().next() {
        return Err(issue.error.into());
    }
    let identity = Pinned::new(chain)?;
    let KeyChange {
        signing,
        new_weave,
        binding,
        ..
    } = change;
    let weave = new_weave.ok_or_else(|| KernelError::internal("a new device without a WR key"))?;
    let own = OwnIdentity {
        name: name.to_owned(),
        signer: binding.signature.signer.clone(),
        public_key: signing.public_key().clone(),
        purposes: OPERATIONAL_PURPOSES.to_vec(),
        wr_key: *weave.public_key(),
    };
    let (storage, keystore, ()) = creation.commit(|conn, keystore| {
        let id = own.id();
        kw_storage::insert_identity(conn, &IdentityRow::new(id, true, &identity.state, now))?;
        for record in identity.chain.records() {
            kw_storage::insert_identity_record(conn, record, now)?;
        }
        put_secrets(conn, keystore, &own, &signing, Some(&weave), now)?;
        kw_storage::insert_interop_binding(conn, &binding_row(&binding, now)?)?;
        kw_storage::meta_set(conn, META_DEVICE_NAME, &own.name)?;
        let recovered = line.len() > 1;
        let payload = events::DeviceInitialized {
            identity_id: id.to_string(),
            device_name: own.name.clone(),
            identity_records: line,
            interop_binding: serde_json::to_value(&binding)?,
        };
        kw_storage::append_event(
            conn,
            kind::DEVICE_INITIALIZED,
            &events::payload(&payload)?,
            now,
        )?;
        if recovered {
            checkpoint::append(conn, now, &policy, &own.signer, &signing)?;
        }
        before_commit();
        Ok::<_, KernelError>(())
    })?;
    let keys = OwnKeys {
        signing,
        weave,
        keystore,
    };
    Ok((storage, own, keys))
}

/// Seal and store the secrets of `own`; the names must be free. `weave` is `None` if the WR key
/// is stored already.
pub(crate) fn put_secrets(
    conn: &Connection,
    keystore: &Keystore,
    own: &OwnIdentity,
    signing: &SecretKey,
    weave: Option<&WrSecretKey>,
    now: i64,
) -> Result<(), KernelError> {
    kw_storage::put_signing_secret(
        conn,
        keystore,
        DEVICE_KEY,
        &own.signer,
        &own.purposes,
        signing,
        now,
    )?;
    if let Some(weave) = weave {
        kw_storage::put_weave_secret(
            conn,
            keystore,
            WEAVE_KEY,
            own.id(),
            own.signer.key_epoch,
            weave,
            now,
        )?;
    }
    Ok(())
}

pub(crate) fn binding_row(
    binding: &InteropKeyBinding,
    now: i64,
) -> Result<InteropBindingRow, KernelError> {
    Ok(InteropBindingRow {
        identity_id: binding.identity_id.to_string(),
        role: match binding.role {
            BindingRole::Device => "device",
            BindingRole::Issuer => "issuer",
        }
        .to_owned(),
        wr_key_id: binding.wr_key_id.clone(),
        key_epoch: binding.signature.signer.key_epoch,
        canonical_json: binding.to_canonical()?,
        stored_at_unix: now,
    })
}

/// Read the device's identity. Which key is this device's own follows from the newest binding of
/// its WR key: the device makes one with each new key, and nobody else can. The identity records
/// alone do not say it, because another holder of a key may have added to them.
pub(crate) fn load(conn: &Connection) -> Result<OwnIdentity, KernelError> {
    let corrupt = |detail: &str| StorageError::Corrupt(detail.to_owned());
    let row = kw_storage::local_identity(conn)?;
    let id = IdentityId::parse(&row.identity_id).map_err(|_| corrupt("local identity id"))?;
    let identity = Pinned::new(kw_storage::load_identity_chain(conn, &id)?)?;
    check_row(&row, &identity)?;
    let newest = kw_storage::list_interop_bindings(conn, id.as_str())?
        .into_iter()
        .filter(|binding| binding.role == "device")
        .max_by_key(|binding| binding.key_epoch)
        .ok_or_else(|| corrupt("the device has no interop binding"))?;
    let binding = InteropKeyBinding::parse(newest.canonical_json.as_bytes())?;
    let policy = Policy::builtin();
    let verified = binding.verify(&VerifyContext::new(
        &identity.chain,
        &policy,
        Usage::History,
    ))?;
    if binding.role != BindingRole::Device || binding.identity_id != id {
        return Err(corrupt("the interop binding is not one of this device").into());
    }
    Ok(OwnIdentity {
        name: kw_storage::meta_require(conn, META_DEVICE_NAME)?,
        signer: binding.signature.signer,
        public_key: verified.signer.key,
        purposes: verified.signer.purposes,
        wr_key: verified.wr_key,
    })
}

/// Open the secrets that belong to `own`; any others are `KW-8004`.
pub(crate) fn open_keys(
    conn: &Connection,
    keystore: Keystore,
    own: &OwnIdentity,
) -> Result<OwnKeys, KernelError> {
    let signing =
        kw_storage::open_signing_secret(conn, &keystore, DEVICE_KEY, &own.signer, &own.purposes)?;
    let wr_key_id = own.wr_key.key_id();
    let weave =
        kw_storage::open_weave_secret(conn, &keystore, WEAVE_KEY, own.id(), wr_key_id.as_str())?;
    Ok(OwnKeys {
        signing,
        weave,
        keystore,
    })
}
