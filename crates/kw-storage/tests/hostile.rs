// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sealed secrets, KEK files and databases with changed bytes. A secret opens as what it was or
//! not at all, and a refused open deletes nothing. See `kw-contract/tests/hostile/mutate.rs` for
//! how to run more of them.

mod common;
#[path = "../../kw-contract/tests/hostile/mutate.rs"]
mod mutate;

use common::*;
use kw_storage::{StorageError, open_device};
use mutate::{LIMITS, Limits, campaign, check, mutant, mutate_bytes};
use rusqlite::params;
use std::fs;

#[test]
fn sealed_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    let conn = storage.connection();
    let read = |name: &str| -> Vec<u8> {
        let sql = "SELECT sealed FROM secrets WHERE name = ?1";
        conn.query_row(sql, [name], |row| row.get(0)).unwrap()
    };
    let write = |name: &str, sealed: &[u8]| {
        let sql = "UPDATE secrets SET sealed = ?1 WHERE name = ?2";
        conn.execute(sql, params![sealed, name]).unwrap();
    };
    let sealed = [read(SIGNING), read(WEAVE)];
    let keys = &*KEYS;
    campaign("sealed secret", 300, |rng| {
        let index = rng.below(2);
        let name = [SIGNING, WEAVE][index];
        let changed = if rng.one_in(10) {
            sealed[1 - index].clone()
        } else {
            mutate_bytes(&sealed[index], &[&sealed[1 - index]], rng)
        };
        if changed == sealed[index] {
            return;
        }
        write(name, &changed);
        let code = check(&changed, &LIMITS, StorageError::code, |_| {
            if name == SIGNING {
                kw_storage::open_signing_secret(conn, &keystore, name, &keys.signer, &PURPOSES)
                    .map(drop)
            } else {
                let id = &keys.identity_id;
                kw_storage::open_weave_secret(conn, &keystore, name, id, &weave_id()).map(drop)
            }
        });
        assert_eq!(code, Err("KW-4004"));
        write(name, &sealed[index]);
    });
    assert_secrets(&storage, &keystore);
}

#[test]
fn changed_kek_files() {
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let path = kek_files(dir.path()).remove(0);
    let original = fs::read(&path).unwrap();
    let seeds = [serde_json::from_slice(&original).unwrap()];
    campaign("KEK file", 60, |rng| {
        let input = mutant(&seeds, 0, rng);
        fs::write(&path, &input).unwrap();
        let before = snapshot(dir.path());
        match check(&input, &LIMITS, StorageError::code, |_| {
            open_device(dir.path())
        }) {
            Ok((storage, keystore)) => {
                let read: serde_json::Value = serde_json::from_slice(&input).unwrap();
                assert_eq!(read, seeds[0]);
                assert_secrets(&storage, &keystore);
            }
            Err(code) => {
                assert!(["KW-4003", "KW-4004"].contains(&code), "{code}");
                let names = |files: &std::collections::BTreeMap<String, Vec<u8>>| {
                    let names = files.keys().filter(|name| name.contains("keystore-"));
                    names.cloned().collect::<Vec<_>>()
                };
                let after = snapshot(dir.path());
                assert_eq!(names(&after), names(&before));
                assert_eq!(after["kw.db"], before["kw.db"]);
                assert_eq!(fs::read(&path).unwrap(), input);
            }
        }
    });
    fs::write(&path, &original).unwrap();
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
}

/// Not foreign input in normal use, but a damaged disk or a restored copy may look like this.
#[test]
fn damaged_databases() {
    let limits = Limits {
        fixed: 64 << 20,
        ..LIMITS
    };
    let dir = tempfile::tempdir().unwrap();
    drop(create(dir.path()));
    let database = dir.path().join("kw.db");
    let original = fs::read(&database).unwrap();
    let kek = kek_files(dir.path());
    // KW-8001: the damage is in the name of a suite.
    let codes = [
        "KW-4001", "KW-4002", "KW-4003", "KW-4004", "KW-6004", "KW-8001",
    ];
    campaign("damaged database", 80, |rng| {
        let mut bytes = original.clone();
        for _ in 0..=rng.below(20) {
            // The header and the schema are in the first pages.
            let range = [100, 4096, bytes.len()][rng.below(3)];
            let at = rng.below(range);
            bytes[at] = rng.next() as u8;
        }
        if rng.one_in(5) {
            bytes.truncate(rng.below(original.len()));
        }
        for name in ["kw.db-wal", "kw.db-shm"] {
            let _ = fs::remove_file(dir.path().join(name));
        }
        fs::write(&database, &bytes).unwrap();
        if let Err(code) = check(b"", &limits, StorageError::code, |_| {
            open_device(dir.path())
        }) {
            assert!(codes.contains(&code), "{code}");
            assert_eq!(kek_files(dir.path()), kek);
        }
    });
}
