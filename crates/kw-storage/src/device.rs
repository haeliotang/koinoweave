// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The data directory as a whole: creating it, opening it for writing, replacing its KEK.
//!
//! ```text
//! data_dir/              0700
//!   kw.db                0600, with -wal and -shm
//!   keystore-<id>.key    0600, the KEK that `meta.kek_id` names
//!   creating-<id>        only during a creation: the KEK it made, which has sealed nothing yet
//!   device.lock          held during each function here, not while a device stays open
//! ```

use crate::files::{self, DeviceLock};
use crate::keystore::{self, KekId, Keystore};
use crate::{DATABASE_FILE, DatabaseState, Storage, StorageError, database_files, rows, schema};
use rusqlite::Connection;
use std::path::{Path, PathBuf};

/// A new data directory between the first check and the commit. The lock is held for the whole
/// time, so a second creator waits and is then refused before it has made anything.
#[derive(Debug)]
pub struct DeviceCreation {
    data_dir: PathBuf,
    _lock: DeviceLock,
}

impl DeviceCreation {
    /// Refuse (`KW-6001`) if there is a device already. Creates the directory and its lock file,
    /// nothing else, so an abandoned creation can be started again. Ask the user for input
    /// before this call, not while the lock is held.
    pub fn begin(data_dir: &Path) -> Result<Self, StorageError> {
        // Before anything is written: the directory may belong to an older generation.
        refuse_existing(data_dir)?;
        files::private_dir(data_dir)?;
        let lock = DeviceLock::acquire(data_dir)?;
        refuse_existing(data_dir)?;
        // A creation that stopped half-way marked its KEK, which sealed nothing. Any other KEK
        // beside a database without content is something else: probably the database was lost,
        // and a backup of it needs this KEK. The new device would delete it.
        if let Some(kek) = keystore::orphaned_kek_files(data_dir)?.first() {
            return Err(StorageError::KeyUnavailable(format!(
                "{} exists but {DATABASE_FILE} is missing or empty. Restore the database, or \
                 move the key file away to create a new device",
                kek.display()
            )));
        }
        Ok(Self {
            data_dir: data_dir.to_owned(),
            _lock: lock,
        })
    }

    /// Write the KEK file, then the schema and everything `init` adds in one transaction. If
    /// `init` fails, or the process ends before the commit, there is no device.
    pub fn commit<T, E: From<StorageError>>(
        self,
        init: impl FnOnce(&Connection, &Keystore) -> Result<T, E>,
    ) -> Result<(Storage, Keystore, T), E> {
        let database = self.data_dir.join(DATABASE_FILE);
        if !database.exists() {
            files::write_new(&database, b"")?;
        }
        // SQLite gives its companion files the mode of the database.
        for (file, meta) in database_files(&database)? {
            files::tighten(&file, &meta)?;
        }
        let kek_id = KekId::generate()?;
        let mark = keystore::creation_mark(&self.data_dir, &kek_id);
        files::write_new(&mark, b"")?;
        let keystore = Keystore::create(&self.data_dir, kek_id, || ())?;
        let result = Storage::connect(&database)
            .map_err(E::from)
            .and_then(|mut storage| {
                let value = storage.immediate_transaction(|conn| {
                    schema::create(conn)?;
                    rows::meta_set(conn, keystore::META_KEK_ID, &keystore.kek_id().to_string())?;
                    init(conn, &keystore)
                })?;
                Ok((storage, value))
            });
        match result {
            Ok((storage, value)) => {
                // The device exists whatever happens here; the next open tries again.
                let _ = std::fs::remove_file(&mark);
                let _ = files::sync_dir(&self.data_dir);
                Ok((storage, keystore, value))
            }
            Err(error) => {
                // A commit can report an error and still be durable, so look before deleting.
                if let Ok(DatabaseState::Uninitialized) = DatabaseState::read(&database) {
                    let _ = std::fs::remove_file(keystore.path());
                    let _ = std::fs::remove_file(&mark);
                }
                Err(error)
            }
        }
    }
}

fn refuse_existing(data_dir: &Path) -> Result<(), StorageError> {
    match DatabaseState::read(&data_dir.join(DATABASE_FILE))? {
        DatabaseState::Uninitialized => Ok(()),
        DatabaseState::Version(crate::SCHEMA_VERSION) => Err(StorageError::AlreadyInitialized(
            data_dir.display().to_string(),
        )),
        DatabaseState::Version(other) => Err(StorageError::unsupported_version(other)),
    }
}

/// Open an existing device for writing.
///
/// A missing or empty database (`KW-6004`) and one of another version (`KW-4002`) are refused
/// before anything is written. Then: take access away from other users, open the database, load
/// exactly the KEK it names, open every secret, and only after that finish what an interrupted
/// KEK rotation or a blocked WAL truncation left. If nothing was left, nothing is committed and
/// the database write lock is not taken.
pub fn open_device(data_dir: &Path) -> Result<(Storage, Keystore), StorageError> {
    let database = data_dir.join(DATABASE_FILE);
    DatabaseState::require_current(&database)?;
    let _lock = DeviceLock::acquire(data_dir)?;
    files::private_dir(data_dir)?;
    let storage = Storage::open(&database)?;
    let keystore = Keystore::load(data_dir, &keystore::stored_kek_id(storage.connection())?)?;
    keystore::check_all_secrets(storage.connection(), &keystore)?;
    storage.finish_wal_truncation()?;
    keystore::remove_other_kek_files(data_dir, &keystore)?;
    keystore::remove_creation_marks(data_dir)?;
    Ok((storage, keystore))
}

/// The points of [`rotate_kek`] at which a crash is tested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationStep {
    /// The new KEK is durable under a temporary name.
    KekWritten,
    /// The new KEK file is complete; the database still names the old one.
    KekPublished,
    /// Everything is sealed again, not committed.
    Rewrapped,
    Committed,
    WalTruncated,
    Verified,
    /// The old file is removed; the directory is not synced yet.
    OldKekRemoved,
}

impl RotationStep {
    pub const ALL: [Self; 7] = [
        Self::KekWritten,
        Self::KekPublished,
        Self::Rewrapped,
        Self::Committed,
        Self::WalTruncated,
        Self::Verified,
        Self::OldKekRemoved,
    ];
}

/// Replace the KEK: every secret is sealed again under a new one and the old file is deleted.
///
/// After a crash or an error at any point the next [`open_device`] finds the file that the
/// database names and removes the other one. On an error drop `storage` and `keystore` and open
/// the device again; `keystore` may be the old KEK of a database that names the new one already.
pub fn rotate_kek(storage: &mut Storage, keystore: &mut Keystore) -> Result<(), StorageError> {
    rotate_kek_observed(storage, keystore, &|_| ())
}

/// [`rotate_kek`] for crash tests: `at` is called at every step and may end the process.
pub fn rotate_kek_observed(
    storage: &mut Storage,
    keystore: &mut Keystore,
    at: &dyn Fn(RotationStep),
) -> Result<(), StorageError> {
    let data_dir = keystore
        .path()
        .parent()
        .unwrap_or(Path::new(""))
        .to_path_buf();
    let _lock = DeviceLock::acquire(&data_dir)?;

    let new = Keystore::create(&data_dir, KekId::generate()?, || {
        at(RotationStep::KekWritten)
    })?;
    at(RotationStep::KekPublished);

    storage.immediate_transaction(|conn| {
        keystore::rewrap(conn, keystore, &new)?;
        // From the file, not from memory: after the commit the file is all there is.
        let written = Keystore::load(&data_dir, new.kek_id())?;
        keystore::check_all_secrets(conn, &written)?;
        crate::request_wal_truncation(conn)?;
        at(RotationStep::Rewrapped);
        Ok::<_, StorageError>(())
    })?;
    at(RotationStep::Committed);

    storage.finish_wal_truncation()?;
    at(RotationStep::WalTruncated);

    // The old KEK goes only after the database on disk was seen to open without it.
    let reopened = Storage::open(storage.path())?;
    let active = Keystore::load(&data_dir, &keystore::stored_kek_id(reopened.connection())?)?;
    if active.kek_id() != new.kek_id() {
        return Err(StorageError::corrupt("the KEK rotation was not stored"));
    }
    keystore::check_all_secrets(reopened.connection(), &active)?;
    drop(reopened);
    at(RotationStep::Verified);

    // This also removes what an earlier interrupted rotation left.
    for path in keystore::other_kek_files(&data_dir, Some(active.kek_id()))? {
        std::fs::remove_file(path)?;
    }
    at(RotationStep::OldKekRemoved);
    files::sync_dir(&data_dir)?;
    *keystore = active;
    Ok(())
}
