// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A device made of fixed test keys. No key is generated except the KEK.

#![allow(dead_code)]

use kw_contract::{IdentityId, KeyRef};
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Purpose, SecretKey, Suite};
use kw_storage::{DeviceCreation, Keystore, Storage, StorageError};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const SIGNING: &str = "device-key";
pub const WEAVE: &str = "wr-interop";
pub const PURPOSES: [Purpose; 2] = [Purpose::ReceiptExecute, Purpose::IdentityControl];

pub struct Keys {
    pub identity_id: IdentityId,
    pub signing: SecretKey,
    pub signer: KeyRef,
    /// A key the device does not use.
    pub other: SecretKey,
    pub other_signer: KeyRef,
    pub weave: WrSecretKey,
}

pub static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let identity_id = IdentityId::parse(&format!("kwi2-{}", "ab".repeat(32))).unwrap();
    let signing = SecretKey::generate(Suite::MlDsa87EcdsaP384).unwrap();
    let other = SecretKey::generate(Suite::MlDsa65Ed25519).unwrap();
    Keys {
        signer: KeyRef::new(identity_id.clone(), 3, signing.public_key()),
        other_signer: KeyRef::new(identity_id.clone(), 3, other.public_key()),
        identity_id,
        signing,
        other,
        weave: WrSecretKey::generate().unwrap(),
    }
});

pub fn weave_id() -> String {
    KEYS.weave.public_key().key_id().to_string()
}

pub fn put_secrets(conn: &Connection, keystore: &Keystore) -> Result<(), StorageError> {
    let keys = &*KEYS;
    kw_storage::put_signing_secret(
        conn,
        keystore,
        SIGNING,
        &keys.signer,
        &PURPOSES,
        &keys.signing,
        1,
    )?;
    kw_storage::put_weave_secret(conn, keystore, WEAVE, &keys.identity_id, 3, &keys.weave, 1)
}

pub fn create(dir: &Path) -> (Storage, Keystore) {
    let (storage, keystore, ()) = DeviceCreation::begin(dir)
        .unwrap()
        .commit(put_secrets)
        .unwrap();
    (storage, keystore)
}

/// Open both secrets and compare them with the originals.
pub fn assert_secrets(storage: &Storage, keystore: &Keystore) {
    let keys = &*KEYS;
    let conn = storage.connection();
    let signing =
        kw_storage::open_signing_secret(conn, keystore, SIGNING, &keys.signer, &PURPOSES).unwrap();
    assert_eq!(signing.to_secret_bytes(), keys.signing.to_secret_bytes());
    let weave =
        kw_storage::open_weave_secret(conn, keystore, WEAVE, &keys.identity_id, &weave_id())
            .unwrap();
    assert_eq!(weave.to_secret_bytes(), keys.weave.to_secret_bytes());
}

/// Name and content of every file in `dir`.
pub fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// Every KEK file, complete or not.
pub fn kek_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("keystore-"))
        .collect();
    files.sort();
    files
}

pub fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

pub fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}
