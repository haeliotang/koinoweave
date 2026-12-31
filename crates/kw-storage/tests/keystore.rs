// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sealed secrets, the KEK file, and KEK rotation with a crash at every step.

mod common;

use common::*;
use kw_contract::KeyRef;
use kw_crypto::Purpose;
use kw_storage::device::{RotationStep, rotate_kek_observed};
use kw_storage::*;
use rusqlite::{Connection, params};
use std::path::Path;

/// The code of opening the signing key with the expectations of the test device.
fn signing_code(storage: &Storage, keystore: &Keystore) -> &'static str {
    match open_signing_secret(
        storage.connection(),
        keystore,
        SIGNING,
        &KEYS.signer,
        &PURPOSES,
    ) {
        Ok(_) => "ok",
        Err(error) => error.code(),
    }
}

fn sealed(conn: &Connection, name: &str) -> Vec<u8> {
    conn.query_row("SELECT sealed FROM secrets WHERE name = ?1", [name], |r| {
        r.get(0)
    })
    .unwrap()
}

// ---- KWS2

#[test]
fn the_sealed_form_is_kws2_with_kek_id_and_nonce() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    let first = sealed(storage.connection(), SIGNING);
    assert_eq!(&first[..5], b"KWS2\x01");
    let kek_id = keystore.kek_id().to_string();
    assert_eq!(kek_id.len(), 32);
    assert_eq!(hex::encode(&first[5..21]), kek_id);
    assert_eq!(first.len(), 21 + 24 + 96 + 16);
    // A second seal of the same secret has another nonce.
    delete_secret(storage.connection(), SIGNING).unwrap();
    delete_secret(storage.connection(), WEAVE).unwrap();
    put_secrets(storage.connection(), &keystore).unwrap();
    assert_ne!(sealed(storage.connection(), SIGNING)[21..45], first[21..45]);
}

/// IDS-06: nothing of the row can be changed.
#[test]
fn a_changed_row_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut storage, keystore) = create(dir.path());
    let other_identity = format!("kwi2-{}", "cd".repeat(32));
    let other_key = KEYS.other_signer.key_id.to_string();
    let changes: [(&str, &dyn rusqlite::ToSql); 7] = [
        ("identity_id", &other_identity),
        ("key_epoch", &4),
        ("key_id", &other_key),
        ("suite", &"id-MLDSA65-Ed25519-SHA512"),
        ("suite", &"ed25519"),
        ("purposes", &"identity-control"),
        (
            "purposes",
            &"identity-control,ledger-checkpoint,receipt-execute",
        ),
    ];
    for (column, value) in changes {
        let result: Result<(), StorageError> = storage.transaction(|conn| {
            conn.execute(
                &format!("UPDATE secrets SET {column} = ?1 WHERE name = ?2"),
                params![value, SIGNING],
            )?;
            let error =
                open_signing_secret(conn, &keystore, SIGNING, &KEYS.signer, &PURPOSES).unwrap_err();
            assert!(
                ["KW-4004", "KW-8006"].contains(&error.code()),
                "{column}: {error}"
            );
            Err(StorageError::Schema("undo".to_owned()))
        });
        result.unwrap_err();
        assert_eq!(signing_code(&storage, &keystore), "ok");
    }
    // The name is authenticated too.
    storage
        .transaction(|conn| {
            conn.execute("UPDATE secrets SET name = 'x' WHERE name = ?1", [SIGNING])?;
            let error =
                open_signing_secret(conn, &keystore, "x", &KEYS.signer, &PURPOSES).unwrap_err();
            assert_eq!(error.code(), "KW-4004");
            Err::<(), _>(StorageError::Schema("undo".to_owned()))
        })
        .unwrap_err();
    // A change of any byte: magic, algorithm, KEK id, nonce, ciphertext, tag, length.
    let good = sealed(storage.connection(), SIGNING);
    let mut bad: Vec<Vec<u8>> = [0, 4, 5, 20, 21, 44, 45, good.len() - 1]
        .into_iter()
        .map(|at| {
            let mut bytes = good.clone();
            bytes[at] ^= 1;
            bytes
        })
        .collect();
    bad.push(good[..good.len() - 1].to_vec());
    bad.push(good[..44].to_vec());
    bad.push(Vec::new());
    for bytes in bad {
        storage
            .connection()
            .execute(
                "UPDATE secrets SET sealed = ?1 WHERE name = ?2",
                params![bytes, SIGNING],
            )
            .unwrap();
        assert_eq!(signing_code(&storage, &keystore), "KW-4004");
    }
    // A device with a secret that does not open is not opened, and nothing is deleted.
    drop(storage);
    let files = kek_files(dir.path());
    assert_eq!(open_device(dir.path()).err().unwrap().code(), "KW-4004");
    assert_eq!(kek_files(dir.path()), files);
}

#[test]
fn exchanged_blobs_do_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    let conn = storage.connection();
    put_signing_secret(
        conn,
        &keystore,
        "second",
        &KEYS.other_signer,
        &PURPOSES,
        &KEYS.other,
        1,
    )
    .unwrap();
    let (a, b) = (sealed(conn, SIGNING), sealed(conn, "second"));
    for (name, blob) in [(SIGNING, &b), ("second", &a), (WEAVE, &a)] {
        conn.execute(
            "UPDATE secrets SET sealed = ?1 WHERE name = ?2",
            params![blob, name],
        )
        .unwrap();
    }
    assert_eq!(signing_code(&storage, &keystore), "KW-4004");
    let error =
        open_signing_secret(conn, &keystore, "second", &KEYS.other_signer, &PURPOSES).unwrap_err();
    assert_eq!(error.code(), "KW-4004");
    let error =
        open_weave_secret(conn, &keystore, WEAVE, &KEYS.identity_id, &weave_id()).unwrap_err();
    assert_eq!(error.code(), "KW-4004");
}

/// A complete, authentic row of another key, epoch or purpose set is not what was asked for.
#[test]
fn an_authentic_secret_of_another_key_is_kw_8004() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    let conn = storage.connection();
    let wrong_epoch = KeyRef {
        key_epoch: 4,
        ..KEYS.signer.clone()
    };
    let wider = [
        Purpose::ReceiptExecute,
        Purpose::IdentityControl,
        Purpose::CapabilityIssue,
    ];
    for (name, signer, purposes) in [
        (SIGNING, &KEYS.other_signer, &PURPOSES[..]),
        (SIGNING, &wrong_epoch, &PURPOSES[..]),
        (SIGNING, &KEYS.signer, &wider[..]),
        (WEAVE, &KEYS.signer, &PURPOSES[..]),
    ] {
        let error = open_signing_secret(conn, &keystore, name, signer, purposes).unwrap_err();
        assert_eq!(error.code(), "KW-8004");
    }
    for (name, id) in [(WEAVE, "ed25519:00"), (SIGNING, weave_id().as_str())] {
        let error = open_weave_secret(conn, &keystore, name, &KEYS.identity_id, id).unwrap_err();
        assert_eq!(error.code(), "KW-8004");
    }
    // Sealing a key under the name of another one is refused as well.
    let error = put_signing_secret(
        conn,
        &keystore,
        "third",
        &KEYS.signer,
        &PURPOSES,
        &KEYS.other,
        1,
    )
    .unwrap_err();
    assert_eq!(error.code(), "KW-8004");
}

#[test]
fn a_secret_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    assert!(put_secrets(storage.connection(), &keystore).is_err());
    assert_secrets(&storage, &keystore);
    assert_eq!(
        list_secret_names(storage.connection()).unwrap(),
        [SIGNING, WEAVE]
    );
    assert!(delete_secret(storage.connection(), "none").is_err());
}

/// After deletion and truncation the sealed bytes are in no file of the directory.
#[test]
fn a_deleted_secret_leaves_the_database_and_its_log() {
    let dir = tempfile::tempdir().unwrap();
    let (mut storage, _keystore) = create(dir.path());
    let blob = sealed(storage.connection(), SIGNING);
    let present = || {
        snapshot(dir.path())
            .values()
            .any(|bytes| bytes.windows(48).any(|part| part == &blob[45..93]))
    };
    assert!(present());
    storage
        .immediate_transaction(|conn| delete_secret(conn, SIGNING))
        .unwrap();

    // A reader blocks the truncation; the request stays until an open succeeds with it.
    let reader = Connection::open(dir.path().join("kw.db")).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM meta;")
        .unwrap();
    storage
        .connection()
        .busy_timeout(std::time::Duration::ZERO)
        .unwrap();
    assert!(!storage.truncate_wal().unwrap());
    assert!(present());
    reader.execute_batch("ROLLBACK").unwrap();
    drop(reader);
    let (reopened, _) = open_device(dir.path()).unwrap();
    assert!(!present());
    let pending = "SELECT count(*) FROM meta WHERE key = 'wal_truncation_pending'";
    let count: i64 = reopened
        .connection()
        .query_row(pending, [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    drop(storage);
}

// ---- KEK file

/// IDS-07: without its KEK a device does not open, and no new KEK appears.
#[test]
fn a_missing_kek_is_an_error_that_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    let path = keystore.path().to_owned();
    drop(storage);
    let away = dir.path().join("moved-away");
    std::fs::rename(&path, &away).unwrap();
    // Another KEK file is no replacement, and is not deleted either.
    let foreign = tempfile::tempdir().unwrap();
    let (_, other) = create(foreign.path());
    let stray = dir.path().join(other.path().file_name().unwrap());
    std::fs::copy(other.path(), &stray).unwrap();
    let database = std::fs::read(dir.path().join("kw.db")).unwrap();

    let error = open_device(dir.path()).err().unwrap();
    assert_eq!(error.code(), "KW-4003");
    assert!(error.to_string().contains("is missing"), "{error}");
    assert_eq!(kek_files(dir.path()), std::slice::from_ref(&stray));
    assert_eq!(std::fs::read(dir.path().join("kw.db")).unwrap(), database);

    // With the right file back it opens, and only then the stray one goes.
    std::fs::rename(&away, &path).unwrap();
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
    assert_eq!(kek_files(dir.path()), [path]);
}

/// The content of another KEK under the right name and id: wrong key, nothing deleted.
#[test]
fn a_wrong_kek_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    drop(storage);
    let foreign = tempfile::tempdir().unwrap();
    let (_, other) = create(foreign.path());
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(other.path()).unwrap()).unwrap();
    std::fs::copy(other.path(), keystore.path()).unwrap();
    // Id in the file and in the name differ.
    assert_eq!(open_device(dir.path()).err().unwrap().code(), "KW-4003");
    file["kek_id"] = keystore.kek_id().to_string().into();
    std::fs::write(keystore.path(), file.to_string()).unwrap();
    assert_eq!(open_device(dir.path()).err().unwrap().code(), "KW-4004");
    assert_eq!(kek_files(dir.path()), [keystore.path()]);
}

#[test]
fn a_loose_linked_or_damaged_kek_file_is_refused_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    drop(storage);
    let path = keystore.path();
    let good = std::fs::read(path).unwrap();
    let refused = |what: &str| {
        let error = open_device(dir.path()).err().expect(what);
        assert_eq!(error.code(), "KW-4003", "{what}: {error}");
        let text = String::from_utf8(good.clone()).unwrap();
        let key = &text[text.find("\"key\":\"").unwrap() + 7..][..12];
        assert!(!error.to_string().contains(key), "{what}");
    };
    for loose in [0o644, 0o640, 0o602] {
        set_mode(path, loose);
        refused("loose mode");
        assert_eq!(mode(path), loose, "not repaired: others may have read it");
    }
    set_mode(path, 0o600);

    let real = dir.path().join("real");
    std::fs::rename(path, &real).unwrap();
    std::os::unix::fs::symlink(&real, path).unwrap();
    refused("symlink");
    std::fs::remove_file(path).unwrap();
    std::fs::rename(&real, path).unwrap();

    let text = String::from_utf8(good.clone()).unwrap();
    for (what, content) in [
        ("empty", String::new()),
        ("truncated", text[..text.len() / 2].to_owned()),
        ("other format", text.replace("kek/2", "kek/1")),
        ("unknown member", text.replacen('{', "{\"x\":1,", 1)),
        ("wrong type", text.replacen("\"key\":\"", "\"key\":[\"", 1)),
        ("short key", text.replace("=\"", "\"")),
        ("large", format!("{text}{}", " ".repeat(2000))),
    ] {
        std::fs::write(path, content).unwrap();
        refused(what);
        assert!(path.exists());
    }
    std::fs::write(path, &good).unwrap();
    drop(open_device(dir.path()).unwrap());
}

// ---- KEK rotation

#[test]
fn rotation_replaces_the_kek_and_keeps_the_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let (mut storage, mut keystore) = create(dir.path());
    let old_blob = sealed(storage.connection(), SIGNING);
    let old_path = keystore.path().to_owned();
    for _ in 0..2 {
        let before = keystore.kek_id().clone();
        rotate_kek(&mut storage, &mut keystore).unwrap();
        assert_ne!(*keystore.kek_id(), before);
        assert_secrets(&storage, &keystore);
        assert_eq!(kek_files(dir.path()), [keystore.path()]);
    }
    for (name, bytes) in snapshot(dir.path()) {
        assert!(
            !bytes.windows(48).any(|part| part == &old_blob[45..93]),
            "{name} holds a secret sealed under the old KEK"
        );
    }
    drop(storage);
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
    assert!(!old_path.exists());
}

/// A process that still has the old KEK cannot seal under it.
#[test]
fn sealing_with_a_replaced_kek_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (mut storage, mut keystore) = create(dir.path());
    let (mut other_storage, mut other_keystore) = open_device(dir.path()).unwrap();
    rotate_kek(&mut storage, &mut keystore).unwrap();
    let error = put_signing_secret(
        other_storage.connection(),
        &other_keystore,
        "new",
        &KEYS.other_signer,
        &PURPOSES,
        &KEYS.other,
        1,
    )
    .unwrap_err();
    assert_eq!(error.code(), "KW-4003");
    let error = rotate_kek(&mut other_storage, &mut other_keystore).unwrap_err();
    assert_eq!(error.code(), "KW-4003");
    drop((storage, other_storage));
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
    assert_eq!(kek_files(dir.path()).len(), 1);
}

#[test]
fn rotation_does_not_start_with_a_secret_that_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut storage, mut keystore) = create(dir.path());
    let old_path = keystore.path().to_owned();
    storage
        .connection()
        .execute("UPDATE secrets SET key_epoch = 9 WHERE name = ?1", [WEAVE])
        .unwrap();
    let error = rotate_kek(&mut storage, &mut keystore).unwrap_err();
    assert_eq!(error.code(), "KW-4004");
    assert!(old_path.exists());
    assert_eq!(signing_code(&storage, &keystore), "ok");
}

/// Ends the process inside a rotation when the environment asks for it.
fn crash_child() -> bool {
    let (Ok(dir), Ok(step)) = (
        std::env::var("KW_TEST_ROTATE_IN"),
        std::env::var("KW_TEST_CRASH_AT"),
    ) else {
        return false;
    };
    let (mut storage, mut keystore) = open_device(Path::new(&dir)).unwrap();
    // Without destructors: SQLite does not close, no temporary is removed.
    rotate_kek_observed(&mut storage, &mut keystore, &|at| {
        if format!("{at:?}") == step {
            std::process::exit(42);
        }
    })
    .unwrap();
    panic!("step {step} was not reached");
}

/// The process ends at each step of a rotation. The device then opens with every secret, under
/// one KEK, and can be rotated again.
#[test]
fn a_crash_at_any_step_of_a_rotation_loses_nothing() {
    if crash_child() {
        return;
    }
    for step in RotationStep::ALL {
        let dir = tempfile::tempdir().unwrap();
        let (storage, keystore) = create(dir.path());
        let old = keystore.kek_id().clone();
        drop(storage);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_crash_at_any_step_of_a_rotation_loses_nothing",
                "--nocapture",
            ])
            .env("KW_TEST_ROTATE_IN", dir.path())
            .env("KW_TEST_CRASH_AT", format!("{step:?}"))
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(42),
            "{step:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let left = kek_files(dir.path()).len();
        let removed = step == RotationStep::OldKekRemoved;
        assert_eq!(left, if removed { 1 } else { 2 }, "{step:?}");

        let (mut storage, mut keystore) = open_device(dir.path()).unwrap();
        assert_secrets(&storage, &keystore);
        let committed = !matches!(
            step,
            RotationStep::KekWritten | RotationStep::KekPublished | RotationStep::Rewrapped
        );
        assert_eq!(*keystore.kek_id() != old, committed, "{step:?}");
        assert_eq!(kek_files(dir.path()), [keystore.path()], "{step:?}");

        rotate_kek(&mut storage, &mut keystore).unwrap();
        drop(storage);
        let (storage, keystore) = open_device(dir.path()).unwrap();
        assert_secrets(&storage, &keystore);
        assert_eq!(kek_files(dir.path()), [keystore.path()], "{step:?}");
    }
}

/// The file of the new KEK is all that is left after a rotation. If it holds another key than the
/// one the secrets were sealed with, the rotation fails, and the old KEK is still there.
#[test]
fn a_rotation_ends_only_after_the_new_file_opened_every_secret() {
    for step in [
        RotationStep::KekPublished,
        RotationStep::Committed,
        RotationStep::WalTruncated,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (mut storage, mut keystore) = create(dir.path());
        let old = keystore.path().to_owned();
        let good = std::cell::RefCell::new(None);
        let error = rotate_kek_observed(&mut storage, &mut keystore, &|at| {
            if at == step {
                let files = kek_files(dir.path());
                let new = files.into_iter().find(|path| *path != old).unwrap();
                let bytes = std::fs::read(&new).unwrap();
                let mut file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let first: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&old).unwrap()).unwrap();
                file["key"] = first["key"].clone();
                std::fs::write(&new, file.to_string()).unwrap();
                good.replace(Some((new, bytes)));
            }
        })
        .unwrap_err();
        assert_eq!(error.code(), "KW-4004", "{step:?}");
        assert!(old.exists(), "{step:?}");
        drop(storage);
        // After the commit the database names the new file; with its real content it opens.
        if step != RotationStep::KekPublished {
            let (new, bytes) = good.take().unwrap();
            assert_eq!(open_device(dir.path()).err().unwrap().code(), "KW-4004");
            assert!(old.exists(), "{step:?}");
            std::fs::write(new, bytes).unwrap();
        }
        let (storage, keystore) = open_device(dir.path()).unwrap();
        assert_secrets(&storage, &keystore);
        assert_eq!(kek_files(dir.path()), [keystore.path()], "{step:?}");
    }
}

/// The database names the KEK to keep. If that is not the new one any more, nothing is deleted.
#[test]
fn a_rotation_that_was_not_stored_deletes_no_kek() {
    let dir = tempfile::tempdir().unwrap();
    let (mut storage, mut keystore) = create(dir.path());
    let old = keystore.kek_id().to_string();
    let database = storage.path().to_owned();
    let sealed_before: Vec<(String, Vec<u8>)> = [SIGNING, WEAVE]
        .map(|name| (name.to_owned(), sealed(storage.connection(), name)))
        .into();
    let error = rotate_kek_observed(&mut storage, &mut keystore, &|at| {
        if at == RotationStep::WalTruncated {
            let conn = Connection::open(&database).unwrap();
            for (name, blob) in &sealed_before {
                conn.execute(
                    "UPDATE secrets SET sealed = ?2 WHERE name = ?1",
                    params![name, blob],
                )
                .unwrap();
            }
            conn.execute("UPDATE meta SET value = ?1 WHERE key = 'kek_id'", [&old])
                .unwrap();
        }
    })
    .unwrap_err();
    assert_eq!(error.code(), "KW-4002");
    assert_eq!(kek_files(dir.path()).len(), 2);
    drop(storage);
    let (storage, keystore) = open_device(dir.path()).unwrap();
    assert_secrets(&storage, &keystore);
}

#[test]
fn a_kek_path_that_is_no_regular_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, keystore) = create(dir.path());
    drop(storage);
    let path = keystore.path();
    let good = std::fs::read(path).unwrap();
    let refused = |what: &str| {
        let error = open_device(dir.path()).err().expect(what);
        assert_eq!(error.code(), "KW-4003", "{what}: {error}");
        assert!(error.to_string().contains("not a regular file"), "{error}");
    };
    std::fs::remove_file(path).unwrap();
    std::fs::create_dir(path).unwrap();
    set_mode(path, 0o700);
    refused("directory");
    std::fs::remove_dir(path).unwrap();
    let made = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(path)
        .status()
        .unwrap();
    assert!(made.success());
    refused("FIFO");
    std::fs::remove_file(path).unwrap();
    std::fs::write(path, good).unwrap();
    set_mode(path, 0o600);
    drop(open_device(dir.path()).unwrap());
}
