// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Encrypted local persistence for the Koinoweave edge kernel.
//!
//! - SQLite via `rusqlite` (bundled SQLite) for durable projections, a
//!   hash-chained event log, proposals, receipts, conflicts, outbox and time
//!   anchors.
//! - XChaCha20-Poly1305 sealing of secret values under a `0600` key file
//!   (see [`keystore`]).
//! - Transaction helper so kernel operations commit event + projection changes
//!   atomically.
//!
//! ## Security boundary (v0.1)
//!
//! Selected secret values are authenticated-encrypted. The database as a whole
//! is **not** SQLCipher-encrypted in v0.1; that is a documented deployment
//! hardening target. See `docs/security/threat-model.md`.

mod keystore;
pub mod rows;

pub use keystore::Keystore;
pub use rows::*;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::fs;
use std::path::{Path, PathBuf};

/// Current schema version (`PRAGMA user_version`).
pub const SCHEMA_VERSION: i64 = 5;

/// Tables that must exist before a read-only open is accepted: every table of the current
/// schema (a test compares this list with a freshly created database).
const REQUIRED_TABLES: [&str; 28] = [
    "meta",
    "events",
    "secrets",
    "trust_issuers",
    "peer_keys",
    "capabilities",
    "stock",
    "reservations",
    "proposals",
    "receipts",
    "conflicts",
    "reconciliation_runs",
    "outbox",
    "time_anchors",
    "weave_record_salts",
    "weave_export_state",
    "weave_export_history",
    "weave_export_chain",
    "weave_export_chain_history",
    "weave_record_opaque_ids",
    "weave_imports",
    "weave_import_records",
    "weave_pending_keys",
    "weave_chain_heads",
    "weave_intake_journal",
    "weave_intake_audit",
    "weave_issuer_keys",
    "weave_grant_derivations",
];

/// Storage-layer failure with a stable `KW-4xxx` code.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database corrupt: {0}")]
    Corrupt(String),
    #[error("keystore unavailable: {0}")]
    KeyUnavailable(String),
    #[error("secret handling failed: {0}")]
    Secret(String),
    #[error("ledger error: {0}")]
    Ledger(#[from] kw_ledger::LedgerError),
    #[error("schema error: {0}")]
    Schema(String),
}

impl StorageError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) | Self::Sqlite(_) => "KW-4001",
            Self::Corrupt(_) | Self::Schema(_) => "KW-4002",
            Self::KeyUnavailable(_) => "KW-4003",
            Self::Secret(_) => "KW-4004",
            Self::Ledger(_) => "KW-4005",
        }
    }

    pub(crate) fn corrupt(detail: impl Into<String>) -> Self {
        Self::Corrupt(detail.into())
    }

    pub(crate) fn key_unavailable(detail: impl Into<String>) -> Self {
        Self::KeyUnavailable(detail.into())
    }

    pub(crate) fn secret(detail: impl Into<String>) -> Self {
        Self::Secret(detail.into())
    }
}

impl From<std::io::Error> for StorageError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

/// A local Koinoweave database.
pub struct Storage {
    conn: Connection,
    path: PathBuf,
}

impl Storage {
    /// Open (or create) the database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path)?;
        Self::configure(&conn)?;
        Self::migrate(&conn)?;
        let quick: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if quick != "ok" {
            return Err(StorageError::corrupt(format!(
                "SQLite quick_check reported: {quick}"
            )));
        }
        Ok(Self { conn, path })
    }

    /// Open an **existing, initialized** database strictly read-only.
    ///
    /// This never creates a file, migrates a schema, writes a journal pragma,
    /// or appends an event. It rejects missing, empty, corrupted, wrong-version
    /// or schema-incomplete databases with an error and no filesystem mutation.
    /// Read-only opens are used by the T02 FFI boundary so that "display state"
    /// can never initialize a device.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(StorageError::Schema(format!(
                "database {} does not exist; read-only open never creates it",
                path.display()
            )));
        }
        if fs::metadata(&path)?.len() == 0 {
            return Err(StorageError::Schema(format!(
                "database {} is empty; read-only open never initializes it",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Connection-local guard; it does not write to the database.
        conn.pragma_update(None, "query_only", true)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(StorageError::Schema(format!(
                "database schema version {version} is not the supported {SCHEMA_VERSION}; read-only open never migrates"
            )));
        }
        for table in REQUIRED_TABLES {
            let exists = conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .is_some();
            if !exists {
                return Err(StorageError::Schema(format!(
                    "database is missing required table `{table}`"
                )));
            }
        }
        let quick: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if quick != "ok" {
            return Err(StorageError::corrupt(format!(
                "read-only quick_check reported: {quick}"
            )));
        }
        Ok(Self { conn, path })
    }

    /// Open an ephemeral in-memory database (tests, replay verification).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::configure(&conn)?;
        Self::migrate(&conn)?;
        Ok(Self {
            conn,
            path: PathBuf::from(":memory:"),
        })
    }

    fn configure(conn: &Connection) -> Result<(), StorageError> {
        // WAL is unavailable for in-memory databases; ignore the failure.
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(())
    }

    fn migrate(conn: &Connection) -> Result<(), StorageError> {
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StorageError::Schema(format!(
                "database schema version {version} is newer than supported {SCHEMA_VERSION}"
            )));
        }
        if version < 1 {
            conn.execute_batch(SCHEMA_SQL)?;
        }
        if version < 2 {
            conn.execute_batch(SCHEMA_V2_SQL)?;
        }
        if version < 3 {
            conn.execute_batch(SCHEMA_V3_SQL)?;
        }
        if version < 4 {
            conn.execute_batch(SCHEMA_V4_SQL)?;
        }
        if version < 5 {
            conn.execute_batch(SCHEMA_V5_SQL)?;
        }
        // Only a database below the current version is written to. Opening an up-to-date
        // database must not commit anything: commands open the device before they take the
        // intake lock, and a write here would invalidate another process's read snapshot
        // between its read and its write (SQLITE_BUSY that busy_timeout does not wait out).
        if version < SCHEMA_VERSION {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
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
        let tx = self
            .conn
            .transaction()
            .map_err(|e| E::from(StorageError::from(e)))?;
        let value = f(&tx)?;
        tx.commit().map_err(|e| E::from(StorageError::from(e)))?;
        Ok(value)
    }
}

const SCHEMA_V2_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS weave_record_salts (
    origin_instance TEXT NOT NULL,
    record_kind     TEXT NOT NULL,
    record_id       TEXT NOT NULL,
    salt            TEXT NOT NULL,
    PRIMARY KEY (origin_instance, record_kind, record_id)
);

CREATE TABLE IF NOT EXISTS weave_export_state (
    origin_instance            TEXT PRIMARY KEY,
    last_manifest_digest       TEXT NOT NULL,
    last_manifest_canonical    TEXT NOT NULL,
    pending_manifest_digest    TEXT,
    pending_manifest_canonical TEXT,
    pending_path               TEXT,
    history_count              INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS weave_export_history (
    origin_instance         TEXT NOT NULL,
    seq                     INTEGER NOT NULL,
    manifest_digest         TEXT NOT NULL,
    manifest_canonical      TEXT NOT NULL,
    created_at_unix         INTEGER NOT NULL,
    PRIMARY KEY (origin_instance, seq)
);
"#;

const SCHEMA_V3_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS weave_export_chain (
    origin_instance            TEXT NOT NULL,
    scope                      TEXT NOT NULL,
    epoch                      INTEGER NOT NULL,
    last_manifest_digest       TEXT NOT NULL,
    last_manifest_canonical    TEXT NOT NULL,
    pending_manifest_digest    TEXT,
    pending_manifest_canonical TEXT,
    pending_path               TEXT,
    pending_temp_path          TEXT,
    history_count              INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (origin_instance, scope, epoch)
);

CREATE TABLE IF NOT EXISTS weave_export_chain_history (
    origin_instance         TEXT NOT NULL,
    scope                   TEXT NOT NULL,
    epoch                   INTEGER NOT NULL,
    seq                     INTEGER NOT NULL,
    manifest_digest         TEXT NOT NULL,
    manifest_canonical      TEXT NOT NULL,
    created_at_unix         INTEGER NOT NULL,
    PRIMARY KEY (origin_instance, scope, epoch, seq)
);

INSERT OR IGNORE INTO weave_export_chain(
    origin_instance, scope, epoch, last_manifest_digest, last_manifest_canonical,
    pending_manifest_digest, pending_manifest_canonical, pending_path,
    pending_temp_path, history_count)
SELECT origin_instance, 'ledger', 1, last_manifest_digest, last_manifest_canonical,
       pending_manifest_digest, pending_manifest_canonical, pending_path,
       NULL, history_count
FROM weave_export_state;

INSERT OR IGNORE INTO weave_export_chain_history(
    origin_instance, scope, epoch, seq, manifest_digest, manifest_canonical, created_at_unix)
SELECT origin_instance, 'ledger', 1, seq, manifest_digest, manifest_canonical, created_at_unix
FROM weave_export_history;
"#;

const SCHEMA_V4_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS weave_record_opaque_ids (
    origin_instance TEXT NOT NULL,
    record_kind     TEXT NOT NULL,
    record_id       TEXT NOT NULL,
    opaque_id       TEXT NOT NULL,
    PRIMARY KEY (origin_instance, record_kind, record_id)
);
"#;

/// v5 (J2b, ADR 0007): side tables for received `weave-record/1` containers and for KW-001
/// capabilities derived from received grants. Additive only. Received originals are stored as
/// content-addressed files under `data_dir/weave/intake/`; these tables hold only the index,
/// digests and state. The ledger event kinds are unchanged.
const SCHEMA_V5_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS weave_imports (
    import_id                TEXT PRIMARY KEY,
    state                    TEXT NOT NULL CHECK (state IN ('accepted', 'pending')),
    form                     TEXT NOT NULL CHECK (form IN ('directory', 'zip')),
    origin_project           TEXT NOT NULL,
    origin_instance          TEXT NOT NULL,
    manifest_digest          TEXT NOT NULL,
    previous_manifest_digest TEXT,
    previous_import_id       TEXT,
    keyset_digest            TEXT NOT NULL,
    report_sha256            TEXT NOT NULL,
    verdict                  TEXT NOT NULL,
    chain_note               TEXT NOT NULL,
    imported_at_unix         INTEGER NOT NULL,
    accepted_at_unix         INTEGER
);
CREATE INDEX IF NOT EXISTS weave_imports_by_manifest ON weave_imports (manifest_digest);

CREATE TABLE IF NOT EXISTS weave_import_records (
    import_id               TEXT NOT NULL,
    position                INTEGER NOT NULL,
    origin_project          TEXT,
    origin_instance         TEXT,
    record_id               TEXT,
    kind                    TEXT,
    digest                  TEXT,
    verdict                 TEXT NOT NULL,
    errors                  TEXT NOT NULL,
    notices                 TEXT NOT NULL,
    grant_action            TEXT,
    ticket_ref              TEXT,
    revokes_origin_project  TEXT,
    revokes_origin_instance TEXT,
    revokes_id              TEXT,
    revokes_digest          TEXT,
    effective_at            TEXT,
    PRIMARY KEY (import_id, position)
);
CREATE INDEX IF NOT EXISTS weave_import_records_by_digest ON weave_import_records (digest);

CREATE TABLE IF NOT EXISTS weave_pending_keys (
    import_id     TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    key_id        TEXT NOT NULL,
    key_type      TEXT NOT NULL,
    PRIMARY KEY (import_id, record_digest)
);

CREATE TABLE IF NOT EXISTS weave_chain_heads (
    origin_project  TEXT NOT NULL,
    origin_instance TEXT NOT NULL,
    manifest_digest TEXT NOT NULL,
    import_id       TEXT NOT NULL,
    PRIMARY KEY (origin_project, origin_instance, manifest_digest)
);

CREATE TABLE IF NOT EXISTS weave_intake_journal (
    op_id           TEXT PRIMARY KEY,
    op              TEXT NOT NULL,
    import_id       TEXT,
    temp_path       TEXT,
    started_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS weave_intake_audit (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    at_unix       INTEGER NOT NULL,
    action        TEXT NOT NULL,
    subject       TEXT NOT NULL,
    decision      TEXT NOT NULL,
    code          TEXT,
    detail        TEXT NOT NULL,
    report_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS weave_issuer_keys (
    key_id             TEXT PRIMARY KEY,
    issuer_id          TEXT NOT NULL,
    public_key_hex     TEXT NOT NULL,
    policy_digest      TEXT NOT NULL,
    valid_from_unix    INTEGER NOT NULL,
    valid_until_unix   INTEGER,
    created_at_unix    INTEGER NOT NULL,
    declaration        BLOB,
    declaration_digest TEXT,
    ingested_at_unix   INTEGER
);

CREATE TABLE IF NOT EXISTS weave_grant_derivations (
    grant_digest            TEXT PRIMARY KEY,
    grant_origin_project    TEXT NOT NULL,
    grant_origin_instance   TEXT NOT NULL,
    grant_id                TEXT NOT NULL,
    ticket_ref              TEXT NOT NULL,
    envelope_id             TEXT NOT NULL UNIQUE,
    capability_digest       TEXT NOT NULL,
    issuer_key_id           TEXT NOT NULL,
    derived_at_unix         INTEGER NOT NULL,
    UNIQUE (grant_origin_project, grant_origin_instance, ticket_ref)
);
"#;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq             INTEGER PRIMARY KEY,
    event_id        TEXT UNIQUE NOT NULL,
    prev_hash       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    hash            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);

CREATE TABLE IF NOT EXISTS secrets (
    name            TEXT PRIMARY KEY,
    sealed          BLOB NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trust_issuers (
    issuer_id               TEXT NOT NULL,
    key_id                  TEXT PRIMARY KEY,
    public_key_hex          TEXT NOT NULL,
    accepted_policy_digests TEXT NOT NULL,
    valid_from_unix         INTEGER,
    valid_until_unix        INTEGER,
    revoked_at_unix         INTEGER,
    added_at_unix           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_keys (
    key_id         TEXT PRIMARY KEY,
    public_key_hex TEXT NOT NULL,
    label          TEXT NOT NULL,
    added_at_unix  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS capabilities (
    envelope_id               TEXT PRIMARY KEY,
    canonical_digest          TEXT UNIQUE NOT NULL,
    issuer_id                 TEXT NOT NULL,
    key_id                    TEXT NOT NULL,
    policy_digest             TEXT NOT NULL,
    protocol_version          TEXT NOT NULL,
    action                    TEXT NOT NULL,
    resource_class            TEXT NOT NULL,
    unit                      TEXT NOT NULL,
    maximum_quantity          INTEGER NOT NULL,
    maximum_offline_uses      INTEGER NOT NULL,
    minimum_witnesses         INTEGER NOT NULL,
    allow_pending_review      INTEGER NOT NULL,
    time_policy               TEXT NOT NULL,
    not_before_unix           INTEGER NOT NULL,
    expires_at_unix           INTEGER NOT NULL,
    status                    TEXT NOT NULL,
    canonical_json            TEXT NOT NULL,
    imported_at_unix          INTEGER NOT NULL,
    local_uses                INTEGER NOT NULL DEFAULT 0,
    local_executed_quantity   INTEGER NOT NULL DEFAULT 0,
    conflict_flag             INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS stock (
    item_id            TEXT PRIMARY KEY,
    resource_class     TEXT NOT NULL,
    unit               TEXT NOT NULL,
    total              INTEGER NOT NULL,
    reserved           INTEGER NOT NULL,
    delivered          INTEGER NOT NULL,
    registered_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reservations (
    reservation_id    TEXT PRIMARY KEY,
    item_id           TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    quantity          INTEGER NOT NULL,
    purpose           TEXT NOT NULL,
    status            TEXT NOT NULL,
    created_at_unix   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
    proposal_id        TEXT PRIMARY KEY,
    capability_digest  TEXT NOT NULL,
    item_id            TEXT NOT NULL,
    quantity           INTEGER NOT NULL,
    reservation_id     TEXT NOT NULL,
    receipt_id         TEXT NOT NULL,
    operation_id       TEXT NOT NULL,
    receipt_draft_json TEXT NOT NULL,
    status             TEXT NOT NULL,
    created_at_unix    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts (
    receipt_id              TEXT PRIMARY KEY,
    receipt_digest          TEXT UNIQUE NOT NULL,
    capability_digest       TEXT NOT NULL,
    operation_id            TEXT NOT NULL,
    quantity                INTEGER NOT NULL,
    resource_class          TEXT NOT NULL,
    unit                    TEXT NOT NULL,
    executor_key_id         TEXT NOT NULL,
    executed_at_unix        INTEGER NOT NULL,
    time_confidence         TEXT NOT NULL,
    execution_status        TEXT NOT NULL,
    witness_count           INTEGER NOT NULL,
    verified_witness_count  INTEGER NOT NULL,
    canonical_json          TEXT NOT NULL,
    origin                  TEXT NOT NULL,
    received_at_unix        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receipts_capability ON receipts(capability_digest);
CREATE INDEX IF NOT EXISTS idx_receipts_operation ON receipts(operation_id);

CREATE TABLE IF NOT EXISTS conflicts (
    conflict_id       TEXT PRIMARY KEY,
    capability_id     TEXT NOT NULL,
    capability_digest TEXT NOT NULL,
    kind              TEXT NOT NULL,
    severity          TEXT NOT NULL,
    detail_json       TEXT NOT NULL,
    detected_at_unix  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reconciliation_runs (
    run_id           TEXT PRIMARY KEY,
    digest           TEXT NOT NULL,
    generated_at_unix INTEGER NOT NULL,
    report_json      TEXT NOT NULL,
    created_at_unix  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox (
    outbox_id        TEXT PRIMARY KEY,
    kind             TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    created_at_unix  INTEGER NOT NULL,
    attempts         INTEGER NOT NULL DEFAULT 0,
    delivered_at_unix INTEGER
);
CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox(delivered_at_unix);

CREATE TABLE IF NOT EXISTS time_anchors (
    anchor_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source              TEXT NOT NULL,
    anchored_at_unix    INTEGER NOT NULL,
    uncertainty_seconds INTEGER NOT NULL,
    recorded_at_unix    INTEGER NOT NULL
);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage() -> (tempfile::TempDir, Storage) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("kw.db")).unwrap();
        (dir, storage)
    }

    /// The table list a read-only open requires must follow the schema.
    #[test]
    fn required_tables_match_the_current_schema() {
        let (_dir, storage) = temp_storage();
        let mut statement = storage
            .connection()
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .unwrap();
        let actual: std::collections::BTreeSet<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let required = REQUIRED_TABLES.iter().map(|t| t.to_string()).collect();
        assert_eq!(actual, required);
    }

    #[test]
    fn read_only_open_refuses_writes() {
        let (dir, storage) = temp_storage();
        drop(storage);
        let storage = Storage::open_read_only(dir.path().join("kw.db")).unwrap();
        assert!(meta_set(storage.connection(), "device_id", "dev-1").is_err());
        assert_eq!(meta_get(storage.connection(), "device_id").unwrap(), None);
    }

    /// An older schema or a missing table is refused, never migrated or repaired.
    #[test]
    fn read_only_open_never_migrates_or_repairs() {
        for damage in [
            "PRAGMA user_version = 4",
            "DROP TABLE weave_grant_derivations",
        ] {
            let (dir, storage) = temp_storage();
            storage.connection().execute_batch(damage).unwrap();
            drop(storage);
            let path = dir.path().join("kw.db");
            let before = fs::read(&path).unwrap();
            let error = Storage::open_read_only(&path).err().expect(damage);
            assert_eq!(error.code(), "KW-4002", "{damage}: {error}");
            assert_eq!(fs::read(&path).unwrap(), before, "{damage}");
        }
    }

    #[test]
    fn meta_roundtrip_and_persistence() {
        let (dir, storage) = temp_storage();
        assert_eq!(meta_get(storage.connection(), "device_id").unwrap(), None);
        meta_set(storage.connection(), "device_id", "dev-1").unwrap();
        meta_set(storage.connection(), "device_id", "dev-2").unwrap();
        assert_eq!(
            meta_require(storage.connection(), "device_id").unwrap(),
            "dev-2"
        );
        assert_eq!(
            meta_require(storage.connection(), "missing")
                .unwrap_err()
                .code(),
            "KW-4002"
        );
        drop(storage);
        let storage = Storage::open(dir.path().join("kw.db")).unwrap();
        assert_eq!(
            meta_require(storage.connection(), "device_id").unwrap(),
            "dev-2"
        );
    }

    #[test]
    fn event_chain_persists_and_is_idempotent() {
        let (_dir, mut storage) = temp_storage();
        storage
            .transaction::<_, StorageError, _>(|conn| {
                append_event(conn, "device_initialized", r#"{"device":"a"}"#, 100)?;
                append_event(conn, "stock_registered", r#"{"item":"food-1"}"#, 101)?;
                Ok(())
            })
            .unwrap();
        // Same event content appended again: no new row, the original record is
        // returned (idempotent append).
        let dup = append_event(
            storage.connection(),
            "device_initialized",
            r#"{"device":"a"}"#,
            100,
        )
        .unwrap();
        assert_eq!(dup.seq, 1);
        assert_eq!(event_count(storage.connection()).unwrap(), 2);
        verify_event_chain(storage.connection()).unwrap();

        let events = list_events(storage.connection()).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[1].prev_hash, events[0].hash);
        // Tamper with a stored row: chain verification must fail.
        storage
            .connection()
            .execute("UPDATE events SET payload_json = '{}' WHERE seq = 1", [])
            .unwrap();
        assert_eq!(
            verify_event_chain(storage.connection()).unwrap_err().code(),
            "KW-4005"
        );
    }

    #[test]
    fn transaction_rolls_back_on_error() {
        let (_dir, mut storage) = temp_storage();
        let result: Result<(), StorageError> = storage.transaction(|conn| {
            meta_set(conn, "rollback_probe", "yes")?;
            append_event(conn, "probe", "{}", 1)?;
            Err(StorageError::Schema("intentional".to_owned()))
        });
        assert!(result.is_err());
        assert_eq!(
            meta_get(storage.connection(), "rollback_probe").unwrap(),
            None
        );
        assert_eq!(event_count(storage.connection()).unwrap(), 0);
    }

    #[test]
    fn secrets_roundtrip() {
        let (_dir, storage) = temp_storage();
        put_secret(storage.connection(), "device-key", b"sealed-bytes", 5).unwrap();
        assert_eq!(
            get_secret(storage.connection(), "device-key").unwrap(),
            Some(b"sealed-bytes".to_vec())
        );
        assert_eq!(get_secret(storage.connection(), "other").unwrap(), None);
        assert_eq!(
            list_secret_names(storage.connection()).unwrap(),
            vec!["device-key".to_owned()]
        );
    }

    #[test]
    fn trust_and_peer_crud() {
        let (_dir, storage) = temp_storage();
        let conn = storage.connection();
        upsert_trust_issuer(
            conn,
            &TrustIssuerRow {
                issuer_id: "issuer-1".to_owned(),
                key_id: "key-1".to_owned(),
                public_key_hex: "00".repeat(32),
                accepted_policy_digests: vec!["sha256:".to_owned() + &"a".repeat(64)],
                valid_from_unix: None,
                valid_until_unix: None,
                revoked_at_unix: None,
                added_at_unix: 10,
            },
        )
        .unwrap();
        let row = get_trust_issuer(conn, "key-1").unwrap().unwrap();
        assert_eq!(row.accepted_policy_digests.len(), 1);
        assert_eq!(list_trust_issuers(conn).unwrap().len(), 1);

        upsert_peer_key(
            conn,
            &PeerKeyRow {
                key_id: "peer-1".to_owned(),
                public_key_hex: "11".repeat(32),
                label: "station B".to_owned(),
                added_at_unix: 11,
            },
        )
        .unwrap();
        assert_eq!(list_peer_keys(conn).unwrap().len(), 1);
    }

    #[test]
    fn table_counts_reports_known_tables() {
        let (_dir, storage) = temp_storage();
        let counts = table_counts(storage.connection()).unwrap();
        assert_eq!(counts.get("events"), Some(&0));
        assert!(counts.contains_key("capabilities"));
    }
}

#[cfg(test)]
mod weave_migration_tests {
    use super::*;

    #[test]
    fn schema_v3_migrates_from_v1_and_v2_and_adds_weave_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kw.db");
        let storage = Storage::open(&path).unwrap();
        let version: i64 = storage
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        for table in [
            "weave_record_salts",
            "weave_export_state",
            "weave_export_history",
            "weave_export_chain",
            "weave_export_chain_history",
            "weave_record_opaque_ids",
        ] {
            let exists: i64 = storage
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(exists, 1, "{table} missing after fresh migration");
        }
        // v3 path: drop only the v4 opaque table and reopen.
        storage
            .connection()
            .execute_batch(
                "DROP TABLE weave_record_opaque_ids;
                 PRAGMA user_version = 3;",
            )
            .unwrap();
        drop(storage);
        let storage = Storage::open(&path).unwrap();
        let version: i64 = storage
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let exists: i64 = storage
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='weave_record_opaque_ids'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);
        // v2 path: drop the v3 and v4 tables and reopen.
        storage
            .connection()
            .execute_batch(
                "DROP TABLE weave_export_chain;
                 DROP TABLE weave_export_chain_history;
                 DROP TABLE weave_record_opaque_ids;
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        drop(storage);
        let storage = Storage::open(&path).unwrap();
        let version: i64 = storage
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let exists: i64 = storage
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='weave_export_chain'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);
        // v1 path: drop all weave tables and reopen.
        storage
            .connection()
            .execute_batch(
                "DROP TABLE weave_record_salts;
                 DROP TABLE weave_export_state;
                 DROP TABLE weave_export_history;
                 DROP TABLE weave_export_chain;
                 DROP TABLE weave_export_chain_history;
                 DROP TABLE weave_record_opaque_ids;
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        drop(storage);
        let storage = Storage::open(&path).unwrap();
        let version: i64 = storage
            .connection()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let exists: i64 = storage
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='weave_export_chain'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);
    }
}
