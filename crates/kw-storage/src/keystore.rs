// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The key-encryption key (KEK), its file, and the secrets sealed under it.
//!
//! ## What this protects against
//!
//! The device's secret keys are stored in the database, sealed with XChaCha20-Poly1305 under a
//! random KEK that lives in a separate `0600` file. An attacker who copies only the database
//! obtains ciphertext. The name, identity, epoch, key id and purposes of a secret are
//! authenticated with it, so a changed, exchanged or relabelled row does not open (`KW-4004`).
//!
//! ## What this does NOT protect against
//!
//! - An attacker who can read the KEK file **and** the database.
//! - An unlocked device, a running process, or memory extraction.
//! - Reading the rest of the database: it relies on file permissions.
//! - Restoring an old copy of the whole directory.
//! - Physical erasure: deleting a file or a row does not guarantee that flash storage or a
//!   backup forgets it.
//!
//! These limits are recorded in `docs/security/threat-model.md`; they must not be
//! marketed away.

use crate::{StorageError, files, rows};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use kw_contract::{IdentityId, KeyRef};
use kw_crypto::aead::{self, AeadKey, NONCE_LEN, Nonce};
use kw_crypto::weave::{WrPublicKey, WrSecretKey};
use kw_crypto::{Purpose, SecretKey, Suite};
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEK_FORMAT: &str = "kw-keystore-kek/2";
/// Far above the real size of about 140 bytes.
const KEK_FILE_LIMIT: usize = 1024;
/// `meta` key naming the KEK under which every secret of the database is sealed.
pub(crate) const META_KEK_ID: &str = "kek_id";

const MAGIC: &[u8; 4] = b"KWS2";
/// The one algorithm of `KWS2`: XChaCha20-Poly1305.
const AEAD_ID: u8 = 1;
const KEK_ID_LEN: usize = 16;
const NONCE_AT: usize = MAGIC.len() + 1 + KEK_ID_LEN;
const HEADER_LEN: usize = NONCE_AT + NONCE_LEN;

/// Names one KEK: 32 lower-case hex digits, random, not derived from the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KekId([u8; KEK_ID_LEN]);

impl KekId {
    pub(crate) fn generate() -> Result<Self, StorageError> {
        Ok(Self(**kw_crypto::rng::array()?))
    }

    fn parse(text: &str) -> Option<Self> {
        let mut bytes = [0; KEK_ID_LEN];
        hex::decode_to_slice(text, &mut bytes).ok()?;
        let id = Self(bytes);
        (id.to_string() == text).then_some(id)
    }

    fn file_name(&self) -> String {
        format!("keystore-{self}.key")
    }
}

impl fmt::Display for KekId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// `keystore-<kek_id>.key`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct KekFile {
    format: String,
    kek_id: String,
    key: String,
}

/// The KEK of an open device.
pub struct Keystore {
    kek_id: KekId,
    key: AeadKey,
    path: PathBuf,
}

impl fmt::Debug for Keystore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keystore")
            .field("path", &self.path)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Keystore {
    /// Make a KEK with this new id and its file. `before_publish` runs when the content is durable but the file
    /// does not have its name yet.
    pub(crate) fn create(
        data_dir: &Path,
        kek_id: KekId,
        before_publish: impl FnOnce(),
    ) -> Result<Self, StorageError> {
        let key = AeadKey::generate()?;
        let file = KekFile {
            format: KEK_FORMAT.to_owned(),
            kek_id: kek_id.to_string(),
            key: BASE64.encode(key.to_secret_bytes()),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(KEK_FILE_LIMIT));
        serde_json::to_writer(&mut *bytes, &file)
            .map_err(|_| StorageError::KeyUnavailable("cannot encode the KEK file".to_owned()))?;
        let path = data_dir.join(kek_id.file_name());
        files::write_new_with(&path, &bytes, before_publish)?;
        Ok(Self { kek_id, key, path })
    }

    /// Load the KEK with this id. A missing file is an error: another KEK could not open
    /// anything, so none is ever made for an existing database.
    pub(crate) fn load(data_dir: &Path, kek_id: &KekId) -> Result<Self, StorageError> {
        let path = data_dir.join(kek_id.file_name());
        if fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Err(StorageError::KeyUnavailable(format!(
                "{} is missing; restore it from a backup of this data directory. \
                 Nothing was changed",
                path.display()
            )));
        }
        let bytes = files::read_private(&path, KEK_FILE_LIMIT)?;
        // The parser's message could quote the key, so it is not passed on.
        let malformed =
            || StorageError::KeyUnavailable(format!("{} is not a valid KEK file", path.display()));
        let file: KekFile = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        if file.format != KEK_FORMAT || file.kek_id != kek_id.to_string() {
            return Err(malformed());
        }
        let key = Zeroizing::new(BASE64.decode(&file.key).map_err(|_| malformed())?);
        let key = AeadKey::from_secret_bytes(&key).map_err(|_| malformed())?;
        Ok(Self {
            kek_id: kek_id.clone(),
            key,
            path,
        })
    }

    pub fn kek_id(&self) -> &KekId {
        &self.kek_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn seal(&self, label: &SecretLabel, plaintext: &[u8]) -> Result<Vec<u8>, StorageError> {
        let nonce = Nonce::generate()?;
        let mut sealed = Vec::with_capacity(HEADER_LEN + plaintext.len() + aead::TAG_LEN);
        sealed.extend_from_slice(MAGIC);
        sealed.push(AEAD_ID);
        sealed.extend_from_slice(&self.kek_id.0);
        sealed.extend_from_slice(nonce.as_bytes());
        let aad = label.associated_data(&sealed);
        let ciphertext = aead::seal(&self.key, nonce, &aad, plaintext)
            .map_err(|_| StorageError::Secret("sealing failed".to_owned()))?;
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    fn open(&self, label: &SecretLabel, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        let refuse =
            |reason: &str| StorageError::Secret(format!("secret `{}` {reason}", label.name));
        let Some((header, ciphertext)) = sealed.split_at_checked(HEADER_LEN) else {
            return Err(refuse("is too short"));
        };
        if !header.starts_with(MAGIC) || header[MAGIC.len()] != AEAD_ID {
            return Err(refuse("has an unknown format"));
        }
        if header[MAGIC.len() + 1..NONCE_AT] != self.kek_id.0 {
            return Err(refuse("is sealed under another KEK"));
        }
        let mut nonce = [0; NONCE_LEN];
        nonce.copy_from_slice(&header[NONCE_AT..]);
        aead::open(
            &self.key,
            &nonce,
            &label.associated_data(header),
            ciphertext,
        )
        .map_err(|_| refuse("does not open: wrong key, or it was changed"))
    }
}

/// What a secret is. Stored beside it in clear text and authenticated with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretLabel {
    pub name: String,
    pub identity_id: String,
    pub key_epoch: u32,
    pub key_id: String,
    /// A suite id, or `ed25519` for a `weave-record/1` key. Not in the associated data: the key
    /// id depends on it and is compared with the opened key.
    pub suite: String,
    pub purposes: String,
}

/// `suite` of a `weave-record/1` key, which belongs to no KW suite.
const WEAVE_SUITE: &str = kw_crypto::weave::ALGORITHM;

impl SecretLabel {
    pub fn signing(name: &str, signer: &KeyRef, purposes: &[Purpose]) -> Self {
        Self {
            name: name.to_owned(),
            identity_id: signer.identity_id.as_str().to_owned(),
            key_epoch: signer.key_epoch,
            key_id: signer.key_id.as_str().to_owned(),
            suite: signer.suite.clone(),
            purposes: rows::purposes_text(purposes),
        }
    }

    /// `key_epoch` is the identity's epoch when the key was made.
    pub fn weave(name: &str, identity_id: &IdentityId, key_epoch: u32, key: &WrPublicKey) -> Self {
        Self {
            name: name.to_owned(),
            identity_id: identity_id.as_str().to_owned(),
            key_epoch,
            key_id: key.key_id().to_string(),
            suite: WEAVE_SUITE.to_owned(),
            purposes: String::new(),
        }
    }

    /// The first six columns of a query.
    fn map(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            name: row.get(0)?,
            identity_id: row.get(1)?,
            key_epoch: row.get(2)?,
            key_id: row.get(3)?,
            suite: row.get(4)?,
            purposes: row.get(5)?,
        })
    }

    /// `header` and every field, each with its length, so that no two labels give equal bytes.
    fn associated_data(&self, header: &[u8]) -> Vec<u8> {
        let mut aad = header.to_vec();
        for field in [
            self.name.as_bytes(),
            self.identity_id.as_bytes(),
            &self.key_epoch.to_le_bytes(),
            self.key_id.as_bytes(),
            self.purposes.as_bytes(),
        ] {
            aad.extend_from_slice(&(field.len() as u64).to_le_bytes());
            aad.extend_from_slice(field);
        }
        aad
    }
}

/// An opened secret whose public key is the one its label names.
enum Opened {
    Signing(SecretKey),
    Weave(WrSecretKey),
}

struct SealedRow {
    label: SecretLabel,
    sealed: Vec<u8>,
}

impl SealedRow {
    fn map(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            label: SecretLabel::map(row)?,
            sealed: row.get(6)?,
        })
    }

    fn get(conn: &Connection, name: &str) -> Result<Self, StorageError> {
        conn.query_row(
            "SELECT name, identity_id, key_epoch, key_id, suite, purposes, sealed
             FROM secrets WHERE name = ?1",
            [name],
            Self::map,
        )
        .optional()?
        .ok_or_else(|| StorageError::Secret(format!("there is no secret `{name}`")))
    }

    fn all(conn: &Connection) -> Result<Vec<Self>, StorageError> {
        let mut statement = conn.prepare(
            "SELECT name, identity_id, key_epoch, key_id, suite, purposes, sealed
             FROM secrets ORDER BY name",
        )?;
        let rows = statement.query_map([], Self::map)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn open(&self, keystore: &Keystore) -> Result<Opened, StorageError> {
        let bytes = keystore.open(&self.label, &self.sealed)?;
        let (key_id, opened) = if self.label.suite == WEAVE_SUITE {
            let key = WrSecretKey::from_secret_bytes(&bytes)?;
            (key.public_key().key_id().to_string(), Opened::Weave(key))
        } else {
            let key = SecretKey::from_secret_bytes(Suite::from_id(&self.label.suite)?, &bytes)?;
            (key.public_key().key_id().to_string(), Opened::Signing(key))
        };
        if key_id != self.label.key_id {
            return Err(StorageError::Secret(format!(
                "secret `{}` is not the key its row names",
                self.label.name
            )));
        }
        Ok(opened)
    }
}

/// The KEK id stored in the database.
pub(crate) fn stored_kek_id(conn: &Connection) -> Result<KekId, StorageError> {
    let text = rows::meta_require(conn, META_KEK_ID)?;
    KekId::parse(&text).ok_or_else(|| StorageError::corrupt("malformed kek_id"))
}

/// Another process may have replaced the KEK since this one was loaded. A secret sealed under
/// the old one would be lost with it.
fn check_kek_is_current(conn: &Connection, keystore: &Keystore) -> Result<(), StorageError> {
    if stored_kek_id(conn)? == keystore.kek_id {
        Ok(())
    } else {
        Err(StorageError::KeyUnavailable(
            "the KEK was replaced by another process; open the device again".to_owned(),
        ))
    }
}

fn insert(
    conn: &Connection,
    keystore: &Keystore,
    label: &SecretLabel,
    secret: &[u8],
    now_unix: i64,
) -> Result<(), StorageError> {
    check_kek_is_current(conn, keystore)?;
    conn.execute(
        "INSERT INTO secrets(name, identity_id, key_epoch, key_id, suite, purposes, sealed,
             created_at_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            label.name,
            label.identity_id,
            label.key_epoch,
            label.key_id,
            label.suite,
            label.purposes,
            keystore.seal(label, secret)?,
            now_unix
        ],
    )?;
    Ok(())
}

/// Seal the operational key `signer` names (`KW-8004` if it is another one). The name must be
/// free: replacing a key is [`delete_secret`] and this, in one transaction.
pub fn put_signing_secret(
    conn: &Connection,
    keystore: &Keystore,
    name: &str,
    signer: &KeyRef,
    purposes: &[Purpose],
    key: &SecretKey,
    now_unix: i64,
) -> Result<(), StorageError> {
    let suite = Suite::from_id(&signer.suite)?;
    key.public_key()
        .check_claim(suite, signer.key_id.as_str())?;
    let label = SecretLabel::signing(name, signer, purposes);
    insert(conn, keystore, &label, &key.to_secret_bytes(), now_unix)
}

/// Seal a `weave-record/1` key. `key_epoch` is the identity's epoch at this moment; the key
/// stays when the identity rotates.
pub fn put_weave_secret(
    conn: &Connection,
    keystore: &Keystore,
    name: &str,
    identity_id: &IdentityId,
    key_epoch: u32,
    key: &WrSecretKey,
    now_unix: i64,
) -> Result<(), StorageError> {
    let label = SecretLabel::weave(name, identity_id, key_epoch, key.public_key());
    insert(conn, keystore, &label, &key.to_secret_bytes(), now_unix)
}

/// Open the operational key that must be `signer` with these purposes, as the identity records
/// say. A consistent row of another key, for example an older one put back, is `KW-8004`.
pub fn open_signing_secret(
    conn: &Connection,
    keystore: &Keystore,
    name: &str,
    signer: &KeyRef,
    purposes: &[Purpose],
) -> Result<SecretKey, StorageError> {
    let row = SealedRow::get(conn, name)?;
    let opened = row.open(keystore)?;
    match opened {
        Opened::Signing(key) if row.label == SecretLabel::signing(name, signer, purposes) => {
            Ok(key)
        }
        _ => Err(kw_crypto::CryptoError::KeyMismatch.into()),
    }
}

/// Open the `weave-record/1` key that must belong to this identity and have this id.
pub fn open_weave_secret(
    conn: &Connection,
    keystore: &Keystore,
    name: &str,
    identity_id: &IdentityId,
    wr_key_id: &str,
) -> Result<WrSecretKey, StorageError> {
    let row = SealedRow::get(conn, name)?;
    match row.open(keystore)? {
        Opened::Weave(key)
            if row.label.identity_id == identity_id.as_str() && row.label.key_id == wr_key_id =>
        {
            Ok(key)
        }
        _ => Err(kw_crypto::CryptoError::KeyMismatch.into()),
    }
}

/// Delete a secret. After the commit call [`crate::Storage::truncate_wal`], because the
/// write-ahead log still holds the row; if that is impossible the next open does it.
pub fn delete_secret(conn: &Connection, name: &str) -> Result<(), StorageError> {
    if conn.execute("DELETE FROM secrets WHERE name = ?1", [name])? == 0 {
        return Err(StorageError::Secret(format!("there is no secret `{name}`")));
    }
    crate::request_wal_truncation(conn)
}

pub fn list_secret_names(conn: &Connection) -> Result<Vec<String>, StorageError> {
    Ok(SealedRow::all(conn)?
        .into_iter()
        .map(|row| row.label.name)
        .collect())
}

/// What the stored secrets are and when each was stored, without opening them. Read-only
/// callers and replay use it; only opening a secret authenticates its label.
pub fn list_secret_labels(conn: &Connection) -> Result<Vec<(SecretLabel, i64)>, StorageError> {
    let mut statement = conn.prepare(
        "SELECT name, identity_id, key_epoch, key_id, suite, purposes, created_at_unix
         FROM secrets ORDER BY name",
    )?;
    let rows = statement.query_map([], |row| Ok((SecretLabel::map(row)?, row.get(6)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Open every secret and compare its public key.
pub(crate) fn check_all_secrets(
    conn: &Connection,
    keystore: &Keystore,
) -> Result<(), StorageError> {
    for row in SealedRow::all(conn)? {
        row.open(keystore)?;
    }
    Ok(())
}

/// Seal every secret again under `new` and name it as the KEK of the database.
pub(crate) fn rewrap(
    conn: &Connection,
    old: &Keystore,
    new: &Keystore,
) -> Result<(), StorageError> {
    check_kek_is_current(conn, old)?;
    for row in SealedRow::all(conn)? {
        let secret = match row.open(old)? {
            Opened::Signing(key) => key.to_secret_bytes(),
            Opened::Weave(key) => key.to_secret_bytes(),
        };
        conn.execute(
            "UPDATE secrets SET sealed = ?2 WHERE name = ?1",
            params![row.label.name, new.seal(&row.label, &secret)?],
        )?;
    }
    rows::meta_set(conn, META_KEK_ID, &new.kek_id.to_string())
}

/// Files in `data_dir` that are KEK files or unfinished ones, without the one of `keep`.
pub(crate) fn other_kek_files(
    data_dir: &Path,
    keep: Option<&KekId>,
) -> Result<Vec<PathBuf>, StorageError> {
    let keep = keep.map(|id| data_dir.join(id.file_name()));
    Ok(kek_files(data_dir)?
        .into_iter()
        .map(|(_, path)| path)
        .filter(|path| Some(path) != keep.as_ref())
        .collect())
}

/// Every KEK file, complete or not, with its id. None if there is no directory.
fn kek_files(data_dir: &Path) -> Result<Vec<(KekId, PathBuf)>, StorageError> {
    let entries = match fs::read_dir(data_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // A write that never got its name counts too.
        let id = files::temp_base(&name)
            .unwrap_or(&name)
            .strip_prefix("keystore-")
            .and_then(|rest| rest.strip_suffix(".key"))
            .and_then(KekId::parse);
        if let Some(id) = id {
            found.push((id, entry.path()));
        }
    }
    Ok(found)
}

/// Exists while a device is created with the KEK `kek_id`: until the commit that KEK has sealed
/// nothing.
pub(crate) fn creation_mark(data_dir: &Path, kek_id: &KekId) -> PathBuf {
    data_dir.join(format!("{CREATION_MARK}{kek_id}"))
}

const CREATION_MARK: &str = "creating-";

/// KEK files that no unfinished creation accounts for. Beside a database without content they are
/// what is left of a device, and a backup of its database needs them.
pub(crate) fn orphaned_kek_files(data_dir: &Path) -> Result<Vec<PathBuf>, StorageError> {
    let mut files = kek_files(data_dir)?;
    files.retain(|(id, _)| !creation_mark(data_dir, id).exists());
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

/// Remove what creations left, now that there is a device that opens.
pub(crate) fn remove_creation_marks(data_dir: &Path) -> Result<(), StorageError> {
    for entry in fs::read_dir(data_dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(CREATION_MARK)
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Remove KEK files that no secret needs. Only after every secret was opened under `active`,
/// and with the device lock held: another process may be about to name one of them.
pub(crate) fn remove_other_kek_files(
    data_dir: &Path,
    active: &Keystore,
) -> Result<(), StorageError> {
    let others = other_kek_files(data_dir, Some(&active.kek_id))?;
    for path in &others {
        fs::remove_file(path)?;
    }
    if !others.is_empty() {
        files::sync_dir(data_dir)?;
    }
    Ok(())
}
