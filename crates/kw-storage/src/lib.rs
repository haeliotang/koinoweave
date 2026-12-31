// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Local persistence for the Koinoweave edge kernel, schema version 6.
//!
//! - SQLite via `rusqlite` (bundled SQLite) for the hash-chained event log and the projections
//!   made from it ([`rows`], [`identity_rows`]).
//! - Secret keys sealed under a key-encryption key in a separate file ([`keystore`]).
//! - Creation, opening and KEK rotation of a data directory ([`device`]).
//! - Private, durable files ([`files`]).
//!
//! There are no migrations: a database of another version is refused and left as it is.
//!
//! ## Security boundary
//!
//! Secret keys are authenticated-encrypted. The rest of the database is protected only by file
//! permissions (directory 0700, files 0600). See `docs/security/threat-model.md`.

pub mod device;
pub mod files;
pub mod identity_rows;
pub mod keystore;
mod ledger_rows;
pub mod rows;
mod schema;

pub use device::{DeviceCreation, open_device, rotate_kek};
pub use identity_rows::*;
pub use keystore::{
    KekId, Keystore, SecretLabel, delete_secret, list_secret_labels, list_secret_names,
    open_signing_secret, open_weave_secret, put_signing_secret, put_weave_secret,
};
pub use ledger_rows::{LedgerRows, ledger_rows};
pub use rows::*;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior};
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The only schema version this build reads or writes (`PRAGMA user_version`).
pub const SCHEMA_VERSION: i64 = 6;

/// Name of the database inside a data directory.
pub const DATABASE_FILE: &str = "kw.db";

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// `meta` key: the write-ahead log still holds deleted secrets. The value counts requests.
const META_WAL_TRUNCATION: &str = "wal_truncation_pending";

/// Storage-layer failure with a stable code.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("SQLite error: {0}")]
    Sqlite(rusqlite::Error),
    #[error("database corrupt: {0}")]
    Corrupt(String),
    #[error("keystore unavailable: {0}")]
    KeyUnavailable(String),
    /// A file or directory that others can read or change, or that is not what it should be.
    #[error("unsafe file: {0}")]
    UnsafeFile(String),
    #[error("secret handling failed: {0}")]
    Secret(String),
    #[error("ledger error: {0}")]
    Ledger(#[from] kw_ledger::LedgerError),
    #[error("schema error: {0}")]
    Schema(String),
    /// Where, and what to do about it.
    #[error("no device at {0}")]
    NotInitialized(String),
    #[error("there is a device at {0} already")]
    AlreadyInitialized(String),
    #[error("{0}")]
    Crypto(#[from] kw_crypto::CryptoError),
}

impl StorageError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) | Self::Sqlite(_) => "KW-4001",
            Self::Corrupt(_) | Self::Schema(_) => "KW-4002",
            Self::KeyUnavailable(_) | Self::UnsafeFile(_) => "KW-4003",
            Self::Secret(_) => "KW-4004",
            Self::Ledger(_) => "KW-4005",
            Self::AlreadyInitialized(_) => "KW-6001",
            Self::NotInitialized(_) => "KW-6004",
            Self::Crypto(error) => error.code(),
        }
    }

    pub(crate) fn corrupt(detail: impl Into<String>) -> Self {
        Self::Corrupt(detail.into())
    }

    fn unsupported_version(version: i64) -> Self {
        Self::Schema(format!(
            "database schema version {version} is not the supported {SCHEMA_VERSION}; it was \
             left unchanged and is never migrated"
        ))
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt) => {
                Self::Corrupt(error.to_string())
            }
            _ => Self::Sqlite(error),
        }
    }
}

impl From<std::io::Error> for StorageError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

/// What a database file is, found without writing to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseState {
    /// Missing, empty, or without any schema: a creation that was not committed.
    Uninitialized,
    Version(i64),
}

impl DatabaseState {
    /// Look over a read-only connection. The file keeps its bytes also if its write-ahead log is
    /// not empty; SQLite may create `-wal` and `-shm` files beside it.
    pub fn read(path: &Path) -> Result<Self, StorageError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::Uninitialized),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() {
            return Err(StorageError::UnsafeFile(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if meta.len() == 0 {
            return Ok(Self::Uninitialized);
        }
        let conn = connect_read_only(path)?;
        let version = user_version(&conn)?;
        let objects: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))?;
        Ok(if version == 0 && objects == 0 {
            Self::Uninitialized
        } else {
            Self::Version(version)
        })
    }

    fn require_current(path: &Path) -> Result<(), StorageError> {
        match Self::read(path)? {
            Self::Version(SCHEMA_VERSION) => Ok(()),
            Self::Version(other) => Err(StorageError::unsupported_version(other)),
            Self::Uninitialized => {
                let keks = keystore::orphaned_kek_files(parent(path))?;
                let advice = match keks.first() {
                    None => "create one first".to_owned(),
                    // Its secrets are lost for good if the key file goes too.
                    Some(kek) => format!(
                        "its database is missing or empty, but {} is there: restore the database \
                         from a backup, and keep that file",
                        kek.display()
                    ),
                };
                Err(StorageError::NotInitialized(format!(
                    "{}; {advice}",
                    path.display()
                )))
            }
        }
    }
}

fn user_version(conn: &Connection) -> Result<i64, StorageError> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// SQLite needs its `-shm` file, and makes it, to read a database that others may write at the
/// same time. In a directory without write access nobody does, so there it can be told that the
/// file does not change, as long as everything is in the file itself.
fn connect_read_only(path: &Path) -> Result<Connection, StorageError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let mut name = path.as_os_str().to_owned();
    if !files::is_writable(parent(path)) {
        let companions = database_files(path)?;
        let has = |suffix: &str| {
            let companion = companions
                .iter()
                .find(|(file, _)| file.as_os_str().as_bytes().ends_with(suffix.as_bytes()));
            companion.is_some_and(|(_, meta)| meta.len() > 0)
        };
        if !has("-wal") {
            flags |= OpenFlags::SQLITE_OPEN_URI;
            name = immutable_uri(path).into();
        } else if !has("-shm") {
            return Err(StorageError::Io(format!(
                "{} has a log that cannot be read in a directory without write access; copy the \
                 data directory and open the copy",
                path.display()
            )));
        }
    }
    let conn = Connection::open_with_flags(name, flags)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // Closing the last connection normally moves the log into the database file.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    // Connection-local guard; it does not write to the database.
    conn.pragma_update(None, "query_only", true)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

/// `file:` URI for a file that nobody changes while it is open.
fn immutable_uri(path: &Path) -> String {
    let mut uri = "file:".to_owned();
    // `file://...` would name a host.
    if path.is_absolute() {
        uri.push_str("//");
    }
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'/' | b'.' | b'-' | b'_' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                uri.push(char::from(*byte));
            }
            _ => uri.push_str(&format!("%{byte:02X}")),
        }
    }
    uri + "?immutable=1"
}

/// `path` and its SQLite companions, as far as they exist.
fn database_files(path: &Path) -> Result<Vec<(PathBuf, fs::Metadata)>, StorageError> {
    let mut found = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let file = PathBuf::from(name);
        match fs::symlink_metadata(&file) {
            Ok(meta) => found.push((file, meta)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(found)
}

/// A local Koinoweave database.
pub struct Storage {
    conn: Connection,
    path: PathBuf,
}

impl Storage {
    /// Open an existing, current database for writing. [`open_device`] does this and also loads
    /// the keystore; use it for a device.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        DatabaseState::require_current(path)?;
        for (file, meta) in database_files(path)? {
            files::tighten(&file, &meta)?;
        }
        let storage = Self::connect(path)?;
        storage.check_content()?;
        Ok(storage)
    }

    /// Open an existing, current database strictly read-only.
    ///
    /// This never creates a database, changes a mode, writes a journal pragma or appends an
    /// event, and does not look for a keystore. Missing, empty, corrupt or incomplete
    /// databases, other versions, and files open to other users (`KW-4003`) are refused.
    ///
    /// The one trace it leaves is SQLite's: `-wal` (empty) and `-shm` beside the database, if they
    /// are not there and the directory allows it.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        DatabaseState::require_current(path)?;
        let dir = parent(path);
        files::check_mode(dir, &fs::metadata(dir)?)?;
        for (file, meta) in database_files(path)? {
            files::check_mode(&file, &meta)?;
        }
        let storage = Self {
            conn: connect_read_only(path)?,
            path: path.to_owned(),
        };
        storage.check_content()?;
        Ok(storage)
    }

    /// Open an ephemeral in-memory database with the current schema (tests, replay).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        schema::create(&conn)?;
        Ok(Self {
            conn,
            path: PathBuf::from(":memory:"),
        })
    }

    /// A writable connection with the settings of this crate, whatever the file contains.
    fn connect(path: &Path) -> Result<Self, StorageError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if mode != "wal" {
            // Only for a new file. Without a rollback journal: if creation stops here, a
            // left-over journal would keep the read-only look at the file from working.
            conn.pragma_update(None, "journal_mode", "MEMORY")?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
        }
        // On macOS a plain fsync does not empty the drive's cache.
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "fullfsync", "ON")?;
        conn.pragma_update(None, "checkpoint_fullfsync", "ON")?;
        // Overwrite deleted rows, so that a replaced sealed secret does not stay in free space.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(Self {
            conn,
            path: path.to_owned(),
        })
    }

    fn check_content(&self) -> Result<(), StorageError> {
        for table in schema::TABLES {
            let exists = self
                .conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |_| Ok(()),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StorageError::Schema(format!(
                    "database is missing required table `{table}`"
                )));
            }
        }
        let quick: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if quick != "ok" {
            return Err(StorageError::corrupt(format!(
                "SQLite quick_check reported: {quick}"
            )));
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Borrow the connection for reads.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Run `f` inside a SQLite transaction. The transaction commits if `f`
    /// returns `Ok`; any error rolls back both events and projections.
    pub fn transaction<T, E, F>(&mut self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&Connection) -> Result<T, E>,
    {
        self.transaction_with(TransactionBehavior::Deferred, f)
    }

    /// [`Self::transaction`] that takes the write lock first, so that what `f` reads cannot
    /// change before it writes, and a competing writer is waited for instead of failing it.
    pub fn immediate_transaction<T, E, F>(&mut self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&Connection) -> Result<T, E>,
    {
        self.transaction_with(TransactionBehavior::Immediate, f)
    }

    fn transaction_with<T, E: From<StorageError>>(
        &mut self,
        behavior: TransactionBehavior,
        f: impl FnOnce(&Connection) -> Result<T, E>,
    ) -> Result<T, E> {
        let tx = self
            .conn
            .transaction_with_behavior(behavior)
            .map_err(|e| E::from(StorageError::from(e)))?;
        let value = f(&tx)?;
        tx.commit().map_err(|e| E::from(StorageError::from(e)))?;
        Ok(value)
    }

    /// Empty the write-ahead log after a transaction that deleted or replaced a secret. `false`
    /// if other connections prevent it; the next writable open tries again. Physical erasure is
    /// not promised.
    pub fn truncate_wal(&self) -> Result<bool, StorageError> {
        let requests = meta_get(&self.conn, META_WAL_TRUNCATION)?;
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        if busy != 0 {
            return Ok(false);
        }
        if let Some(requests) = requests {
            // A request made since then stays.
            self.conn.execute(
                "DELETE FROM meta WHERE key = ?1 AND value = ?2",
                [META_WAL_TRUNCATION, &requests],
            )?;
        }
        Ok(true)
    }

    /// Truncate the log if that is still due. Otherwise takes no lock and writes nothing.
    fn finish_wal_truncation(&self) -> Result<(), StorageError> {
        if meta_get(&self.conn, META_WAL_TRUNCATION)?.is_some() {
            self.truncate_wal()?;
        }
        Ok(())
    }
}

/// Note, in the transaction that deletes a secret, that the log must be truncated.
fn request_wal_truncation(conn: &Connection) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?1, '1')
         ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
        [META_WAL_TRUNCATION],
    )?;
    Ok(())
}
