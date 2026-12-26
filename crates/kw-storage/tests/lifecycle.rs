// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Creating and opening a data directory: what is refused, and that a refusal writes nothing.

mod common;

use common::*;
use kw_storage::*;
use rusqlite::Connection;
use rusqlite::config::DbConfig;
use std::path::Path;

fn pragma(conn: &Connection, name: &str) -> i64 {
    conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
        .unwrap()
}

/// `kw.db` and every KEK file, old or new name. SQLite may add `-wal` and `-shm`.
fn protected(dir: &Path) -> Vec<(String, Vec<u8>)> {
    snapshot(dir)
        .into_iter()
        .filter(|(name, _)| name == "kw.db" || name.starts_with("keystore"))
        .collect()
}

fn every_open_fails(dir: &Path, code: &str) {
    let database = dir.join(DATABASE_FILE);
    assert_eq!(open_device(dir).err().unwrap().code(), code);
    assert_eq!(Storage::open(&database).err().unwrap().code(), code);
    assert_eq!(
        Storage::open_read_only(&database).err().unwrap().code(),
        code
    );
}

#[test]
fn a_created_device_opens_again_with_its_secrets() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("nested/device");
    let (storage, keystore) = create(&dir);
    assert_secrets(&storage, &keystore);
    drop((storage, keystore));

    let (storage, keystore) = open_device(&dir).unwrap();
    assert_secrets(&storage, &keystore);
    let conn = storage.connection();
    assert_eq!(pragma(conn, "user_version"), SCHEMA_VERSION);
    assert_eq!(pragma(conn, "synchronous"), 2);
    assert_eq!(pragma(conn, "fullfsync"), 1);
    assert_eq!(pragma(conn, "checkpoint_fullfsync"), 1);
    assert_eq!(pragma(conn, "secure_delete"), 1);
    assert_eq!(pragma(conn, "foreign_keys"), 1);
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal, "wal");

    assert_eq!(mode(&dir), 0o700);
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        assert_eq!(mode(&path), 0o600, "{}", path.display());
    }
}

/// Neither secret is anywhere on disk in clear text, nor is it in any `Debug` text.
#[test]
fn no_file_and_no_debug_text_contains_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    let signing = KEYS.signing.to_secret_bytes();
    let weave = KEYS.weave.to_secret_bytes();
    for (name, bytes) in snapshot(dir.path()) {
        for secret in [&signing[..32], &weave[..]] {
            assert!(!bytes.windows(32).any(|part| part == secret), "{name}");
        }
    }
    let file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(keystore.path()).unwrap()).unwrap();
    assert!(!format!("{keystore:?}").contains(file["key"].as_str().unwrap()));
    drop(storage);
}

#[test]
fn a_missing_or_empty_device_is_kw_6004_and_nothing_is_written() {
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("missing");
    every_open_fails(&missing, "KW-6004");
    assert!(!missing.exists());

    let empty = parent.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    every_open_fails(&empty, "KW-6004");
    assert!(snapshot(&empty).is_empty());

    std::fs::write(empty.join("kw.db"), b"").unwrap();
    std::fs::write(empty.join("keystore.key"), [7; 32]).unwrap();
    let before = snapshot(&empty);
    let (dir_mode, file_mode) = (mode(&empty), mode(&empty.join("kw.db")));
    every_open_fails(&empty, "KW-6004");
    assert_eq!(snapshot(&empty), before);
    assert_eq!(mode(&empty), dir_mode);
    assert_eq!(mode(&empty.join("kw.db")), file_mode);
}

/// A database of an older generation, with the KEK file of that time.
fn older_device(version: i64, unflushed_log: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("keystore.key"), [7; 32]).unwrap();
    let conn = Connection::open(dir.path().join("kw.db")).unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, unflushed_log)
        .unwrap();
    conn.execute_batch(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE secrets (name TEXT PRIMARY KEY, sealed BLOB NOT NULL);
         INSERT INTO meta VALUES ('device_id', 'old');
         INSERT INTO secrets VALUES ('device-signing-key', x'01020304');",
    )
    .unwrap();
    conn.pragma_update(None, "user_version", version).unwrap();
    drop(conn);
    dir
}

fn an_older_version_is_refused_unchanged(version: i64) {
    for unflushed_log in [false, true] {
        let dir = older_device(version, unflushed_log);
        let log = dir.path().join("kw.db-wal");
        let log_before = std::fs::read(&log).ok();
        assert_eq!(
            log_before.as_ref().is_some_and(|log| !log.is_empty()),
            unflushed_log
        );
        let before = protected(dir.path());
        let modes = (mode(dir.path()), mode(&dir.path().join("kw.db")));

        every_open_fails(dir.path(), "KW-4002");
        assert_eq!(
            DeviceCreation::begin(dir.path()).unwrap_err().code(),
            "KW-4002"
        );

        assert_eq!(protected(dir.path()), before);
        if unflushed_log {
            assert_eq!(std::fs::read(&log).ok(), log_before);
        }
        assert_eq!((mode(dir.path()), mode(&dir.path().join("kw.db"))), modes);
        assert!(!dir.path().join("device.lock").exists());
    }
}

#[test]
fn schema_version_1_is_refused_unchanged() {
    an_older_version_is_refused_unchanged(1);
}

#[test]
fn schema_version_2_is_refused_unchanged() {
    an_older_version_is_refused_unchanged(2);
}

#[test]
fn schema_version_3_is_refused_unchanged() {
    an_older_version_is_refused_unchanged(3);
}

#[test]
fn schema_version_4_is_refused_unchanged() {
    an_older_version_is_refused_unchanged(4);
}

#[test]
fn schema_version_5_is_refused_unchanged() {
    an_older_version_is_refused_unchanged(5);
}

#[test]
fn a_newer_version_and_an_unversioned_schema_are_refused_unchanged() {
    an_older_version_is_refused_unchanged(7);
    an_older_version_is_refused_unchanged(0);
}

#[test]
fn a_file_that_is_no_database_is_refused_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("kw.db"), b"not a database".repeat(400)).unwrap();
    let before = snapshot(dir.path());
    every_open_fails(dir.path(), "KW-4002");
    assert!(DeviceCreation::begin(dir.path()).is_err());
    assert_eq!(snapshot(dir.path()), before);
}

#[test]
fn a_database_without_a_required_table_is_refused_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let conn = Connection::open(dir.path().join("kw.db")).unwrap();
    conn.execute_batch("DROP TABLE weave_grant_derivations")
        .unwrap();
    drop(conn);
    let before = protected(dir.path());
    every_open_fails(dir.path(), "KW-4002");
    assert_eq!(protected(dir.path()), before);
}

#[test]
fn a_symlinked_database_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let database = dir.path().join("kw.db");
    let moved = dir.path().join("elsewhere.db");
    std::fs::rename(&database, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &database).unwrap();
    every_open_fails(dir.path(), "KW-4003");
}

#[test]
fn a_writable_open_takes_access_away_from_others() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let database = dir.path().join("kw.db");
    set_mode(dir.path(), 0o755);
    set_mode(&database, 0o644);
    drop(open_device(dir.path()).unwrap());
    assert_eq!(mode(dir.path()), 0o700);
    assert_eq!(mode(&database), 0o600);
}

#[test]
fn a_read_only_open_refuses_loose_modes_and_changes_none() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let database = dir.path().join("kw.db");
    for (path, loose, good) in [
        (dir.path(), 0o750, 0o700),
        (database.as_path(), 0o604, 0o600),
    ] {
        set_mode(path, loose);
        assert_eq!(
            Storage::open_read_only(&database).err().unwrap().code(),
            "KW-4003"
        );
        assert_eq!(mode(path), loose);
        set_mode(path, good);
    }
    Storage::open_read_only(&database).unwrap();
}

/// The read-only surface needs no KEK, writes nothing and refuses every write.
#[test]
fn a_read_only_open_works_without_a_keystore_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    for file in kek_files(dir.path()) {
        std::fs::remove_file(file).unwrap();
    }
    let before = protected(dir.path());
    let storage = Storage::open_read_only(dir.path().join("kw.db")).unwrap();
    assert!(meta_set(storage.connection(), "x", "y").is_err());
    assert!(append_event(storage.connection(), "k", "{}", 1).is_err());
    assert_eq!(meta_get(storage.connection(), "x").unwrap(), None);
    drop(storage);
    assert_eq!(protected(dir.path()), before);
}

/// `data_version` changes on an open connection exactly when another one commits. The held
/// write lock makes every statement fail that asks for it.
#[test]
fn reopening_commits_nothing_and_takes_no_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let holder = Connection::open(dir.path().join("kw.db")).unwrap();
    let before = pragma(&holder, "data_version");
    let files = protected(dir.path());

    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
    drop(storage);
    holder.execute_batch("ROLLBACK").unwrap();

    assert_eq!(pragma(&holder, "data_version"), before);
    assert_eq!(protected(dir.path()), files);
}

// ---- creation

#[test]
fn a_second_creation_is_refused_and_leaves_the_device_intact() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let before = protected(dir.path());
    let error = DeviceCreation::begin(dir.path()).unwrap_err();
    assert_eq!(error.code(), "KW-6001");
    assert_eq!(protected(dir.path()), before);
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
}

/// IDS-01: of several creators at the same time one wins, the others get an error, and the
/// database, the KEK and the secrets are those of the winner.
#[test]
fn concurrent_creation_has_one_winner() {
    let _ = &*KEYS;
    for _ in 0..10 {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("device");
        let results: Vec<Result<String, String>> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|n| {
                    let dir = &dir;
                    scope.spawn(move || {
                        let creation =
                            DeviceCreation::begin(dir).map_err(|e| e.code().to_owned())?;
                        creation
                            .commit(|conn, keystore| {
                                put_secrets(conn, keystore)?;
                                meta_set(conn, "creator", &n.to_string())
                            })
                            .map(|_| n.to_string())
                            .map_err(|e| e.code().to_owned())
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let winners: Vec<_> = results.iter().flatten().collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(
            results
                .iter()
                .flat_map(|r| r.as_ref().err())
                .all(|code| code == "KW-6001")
        );
        let (storage, keystore) = open_device(&dir).unwrap();
        assert_eq!(
            &meta_require(storage.connection(), "creator").unwrap(),
            winners[0]
        );
        assert_secrets(&storage, &keystore);
        assert_eq!(kek_files(&dir).len(), 1);
    }
}

#[test]
fn a_failed_creation_leaves_no_device_and_can_be_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let error = DeviceCreation::begin(dir.path())
        .unwrap()
        .commit(|conn, keystore| {
            put_secrets(conn, keystore)?;
            Err::<(), _>(StorageError::Schema("stop".to_owned()))
        })
        .err()
        .unwrap();
    assert!(error.to_string().contains("stop"));
    every_open_fails(dir.path(), "KW-6004");
    assert!(kek_files(dir.path()).is_empty());

    let (storage, keystore) = create(dir.path());
    assert_secrets(&storage, &keystore);
}

/// A KEK beside a missing database may be the only way to use a backup of the database.
#[test]
fn creation_refuses_beside_a_kek_without_database_and_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let backup = tempfile::tempdir().unwrap();
    let database = dir.path().join("kw.db");
    std::fs::copy(&database, backup.path().join("kw.db")).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(dir.path().join(format!("kw.db{suffix}")));
    }
    let before = snapshot(dir.path());
    let error = DeviceCreation::begin(dir.path()).unwrap_err();
    assert_eq!(error.code(), "KW-4003");
    assert_eq!(snapshot(dir.path()), before);

    std::fs::copy(backup.path().join("kw.db"), &database).unwrap();
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
}

/// The process ends inside the creating transaction. The test starts itself as the child.
#[test]
fn a_crash_during_creation_leaves_no_device_and_can_be_repeated() {
    if let Ok(dir) = std::env::var("KW_TEST_CREATE_IN") {
        let _ = DeviceCreation::begin(Path::new(&dir)).unwrap().commit(
            |conn, keystore| -> Result<(), StorageError> {
                put_secrets(conn, keystore)?;
                std::process::exit(42)
            },
        );
        unreachable!();
    }
    let dir = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_crash_during_creation_leaves_no_device_and_can_be_repeated",
        ])
        .env("KW_TEST_CREATE_IN", dir.path())
        .output()
        .unwrap()
        .status;
    assert_eq!(status.code(), Some(42));
    every_open_fails(dir.path(), "KW-6004");
    assert_eq!(kek_files(dir.path()).len(), 1);

    let (storage, keystore) = create(dir.path());
    drop((storage, keystore));
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
    assert_eq!(kek_files(dir.path()), [keystore.path()]);
}

/// R4-2: a database that lost its content is not an unfinished creation. A new device would
/// delete the KEK that a backup of the database needs.
#[test]
fn a_kek_beside_an_emptied_database_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let database = dir.path().join("kw.db");
    let backup = std::fs::read(&database).unwrap();
    let kek = kek_files(dir.path());

    // Only the first page, as when the file is copied without its log; and nothing at all.
    let page = tempfile::tempdir().unwrap();
    let conn = Connection::open(page.path().join("kw.db")).unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    drop(conn);
    let first_page = std::fs::read(page.path().join("kw.db")).unwrap();
    assert!(!first_page.is_empty());
    for content in [&first_page[..], b""] {
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.path().join(format!("kw.db{suffix}")));
        }
        std::fs::write(&database, content).unwrap();
        every_open_fails(dir.path(), "KW-6004");
        let error = open_device(dir.path()).err().unwrap().to_string();
        assert!(error.contains("restore the database"), "{error}");
        assert!(!error.contains("create one"), "{error}");
        let error = DeviceCreation::begin(dir.path()).unwrap_err();
        assert_eq!(error.code(), "KW-4003");
        assert_eq!(kek_files(dir.path()), kek);
    }

    std::fs::write(&database, backup).unwrap();
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
}

/// R4-3: an empty database file from elsewhere does not keep its loose mode.
#[test]
fn creation_takes_over_an_empty_database_file_privately() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("kw.db"), b"").unwrap();
    set_mode(&dir.path().join("kw.db"), 0o644);
    let device = create(dir.path());
    for name in snapshot(dir.path()).keys() {
        assert_eq!(mode(&dir.path().join(name)), 0o600, "{name}");
    }
    drop(device);
    Storage::open_read_only(dir.path().join("kw.db")).unwrap();
}

/// R4-4: what a read-only open may leave is SQLite's two files, and in a directory without write
/// access, such as evidence on a read-only volume, it needs neither.
#[test]
fn a_read_only_open_adds_only_the_files_of_sqlite() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("100% ä?#");
    drop(create(&dir));
    let database = dir.join("kw.db");
    let clean = || {
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.join(format!("kw.db{suffix}")));
        }
        snapshot(&dir)
    };
    let before = clean();
    drop(Storage::open_read_only(&database).unwrap());
    let mut after = snapshot(&dir);
    assert_eq!(after.remove("kw.db-wal").unwrap_or_default(), b"");
    after.remove("kw.db-shm");
    assert_eq!(after, before);

    let before = clean();
    set_mode(&dir, 0o500);
    let opened = Storage::open_read_only(&database).map(|storage| {
        meta_get(storage.connection(), "kek_id").unwrap().unwrap();
    });
    set_mode(&dir, 0o700);
    opened.unwrap();
    assert_eq!(snapshot(&dir), before);

    // What is only in the log is not passed over in silence.
    let (storage, _keystore) = open_device(&dir).unwrap();
    meta_set(storage.connection(), "late", "1").unwrap();
    let copy = tempfile::tempdir().unwrap();
    for name in ["kw.db", "kw.db-wal"] {
        std::fs::copy(dir.join(name), copy.path().join(name)).unwrap();
    }
    set_mode(copy.path(), 0o500);
    let error = Storage::open_read_only(copy.path().join("kw.db")).err();
    set_mode(copy.path(), 0o700);
    let error = error.unwrap();
    assert_eq!(error.code(), "KW-4001");
    assert!(error.to_string().contains("copy the"), "{error}");
}
