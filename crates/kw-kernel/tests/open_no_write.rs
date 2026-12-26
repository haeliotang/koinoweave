// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Opening an initialised, up-to-date device commits nothing to its database and never asks
//! for its write lock.
//!
//! `kw` commands open the device before they take the intake lock. A commit there (for example
//! rewriting `PRAGMA user_version` on every open) lands between another process's read and its
//! write inside a deferred transaction, and that process gets SQLITE_BUSY that `busy_timeout`
//! does not wait out.
//!
//! The witness is `PRAGMA data_version` read on a second connection held open across the
//! reopen: SQLite changes it on that connection exactly when another connection commits to the
//! file. Unlike file mtime or WAL size it does not depend on timestamp granularity, page reuse
//! or checkpoints.
//!
//! `data_version` does not move for a statement that takes the write lock and changes no page
//! (an UPDATE to the same values, a DELETE of no row, an empty BEGIN IMMEDIATE), yet the lock
//! alone can fail that other process the same way. So a second test reopens the device while
//! another connection holds the write lock: any statement that needs it fails there.

mod common;

use common::*;
use kw_kernel::Device;
use rusqlite::Connection;

fn data_version(conn: &Connection) -> i64 {
    conn.query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn reopening_an_up_to_date_device_writes_nothing() {
    let dir = device_dir(0);
    let first = Device::open(dir.path()).unwrap();
    let identity_id = first.identity_id().to_owned();
    drop(first);

    let observer = Connection::open(dir.path().join("kw.db")).unwrap();
    let before = data_version(&observer);
    // The witness itself: a commit from another connection does change it.
    let writer = Connection::open(dir.path().join("kw.db")).unwrap();
    writer
        .execute_batch("CREATE TABLE witness_probe(x); DROP TABLE witness_probe;")
        .unwrap();
    drop(writer);
    let after_probe = data_version(&observer);
    assert_ne!(
        before, after_probe,
        "data_version must see another connection's commit"
    );

    let again = Device::open(dir.path()).unwrap();
    assert_eq!(again.identity_id(), identity_id);
    drop(again);
    assert_eq!(
        data_version(&observer),
        after_probe,
        "opening an up-to-date device committed to the database"
    );
    let version: i64 = observer
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, kw_storage::SCHEMA_VERSION);
}

#[test]
fn reopening_an_up_to_date_device_takes_no_write_lock() {
    let dir = device_dir(0);
    drop(Device::open(dir.path()).unwrap());

    let holder = Connection::open(dir.path().join("kw.db")).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    // The witness itself: a write that changes nothing does need the lock.
    let writer = Connection::open(dir.path().join("kw.db")).unwrap();
    writer.busy_timeout(std::time::Duration::ZERO).unwrap();
    assert!(
        writer.execute_batch("DELETE FROM meta WHERE 0").is_err(),
        "the write lock must be held"
    );
    drop(writer);

    let again = Device::open(dir.path());
    assert!(
        again.is_ok(),
        "opening an up-to-date device asked for the write lock: {:?}",
        again.err()
    );
    holder.execute_batch("ROLLBACK").unwrap();
}

/// There is no migration: a database of any other version belongs to another generation of the
/// protocol and is left exactly as it is.
#[test]
fn another_schema_version_is_refused_and_left_unchanged() {
    let dir = device_dir(0);
    for version in [
        kw_storage::SCHEMA_VERSION - 1,
        kw_storage::SCHEMA_VERSION + 1,
    ] {
        let conn = Connection::open(dir.path().join("kw.db")).unwrap();
        conn.pragma_update(None, "user_version", version).unwrap();
        drop(conn);
        let files = || -> Vec<_> {
            let mut files: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                // SQLite may make its -shm and -wal files to read a WAL database.
                .filter(|path| path.ends_with("kw.db") || path.extension().unwrap() == "key")
                .map(|path| (path.clone(), std::fs::read(path).unwrap()))
                .collect();
            files.sort();
            assert_eq!(files.len(), 2);
            files
        };
        let before = files();
        assert_eq!(code(Device::open(dir.path())), "KW-4002");
        assert_eq!(code(Device::open_existing_readonly(dir.path())), "KW-4002");
        assert!(before == files(), "a refused open changed the directory");
    }
}
