// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Local secret sealing and key-file handling.
//!
//! ## What this protects against
//!
//! Secret material stored in the database (device signing seeds, future
//! credential seeds) is sealed with XChaCha20-Poly1305 under a random key stored
//! in a separate `0600` key file. An attacker who copies only the database file
//! obtains ciphertext, not seeds. Tampering with sealed material fails
//! authentication (`KW-4004`).
//!
//! ## What this does NOT protect against
//!
//! - An attacker who can read the key file **and** the database.
//! - An unlocked device, a running process, or memory extraction.
//! - Full-database encryption: v0.1 seals selected secret values and relies on
//!   file-system permissions for the rest of the database. SQLCipher-grade
//!   full-database encryption is a deployment hardening target, not a v0.1
//!   claim.
//! - Verifiable deletion: deleting a file does not guarantee physical erasure on
//!   flash storage. No duress-wipe guarantee is offered.
//!
//! These limits are recorded in `docs/security/threat-model.md`; they must not be
//! marketed away.

use crate::StorageError;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEY_FILE_BYTES: usize = 32;
const SEALED_VERSION: u8 = 1;
const NONCE_BYTES: usize = 24;
const SEALED_OVERHEAD: usize = 1 + NONCE_BYTES + 16;

/// A 256-bit local key-encryption key loaded from a `0600` file.
///
/// `Debug` is manual: the key material is never rendered.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Keystore {
    key: [u8; KEY_FILE_BYTES],
    #[zeroize(skip)]
    path: PathBuf,
}

impl std::fmt::Debug for Keystore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keystore")
            .field("path", &self.path)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Keystore {
    /// Load the key file, creating it with random bytes and `0600` permissions
    /// if it does not exist.
    pub fn load_or_create(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            Self::load(&path)
        } else {
            Self::create(&path)
        }
    }

    /// Load an existing key file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        let bytes = fs::read(&path).map_err(|e| {
            StorageError::key_unavailable(format!("cannot read {}: {e}", path.display()))
        })?;
        if bytes.len() != KEY_FILE_BYTES {
            return Err(StorageError::key_unavailable(format!(
                "{} must contain exactly {KEY_FILE_BYTES} bytes",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path)
                .map_err(|e| {
                    StorageError::key_unavailable(format!("cannot stat {}: {e}", path.display()))
                })?
                .permissions()
                .mode()
                & 0o777;
            if mode & 0o077 != 0 {
                return Err(StorageError::key_unavailable(format!(
                    "{} has insecure permissions {mode:o}; expected 0600",
                    path.display()
                )));
            }
        }
        let mut key = [0u8; KEY_FILE_BYTES];
        key.copy_from_slice(&bytes);
        let mut bytes = bytes;
        bytes.zeroize();
        Ok(Self { key, path })
    }

    fn create(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                StorageError::key_unavailable(format!("cannot create {}: {e}", parent.display()))
            })?;
        }
        let mut key = [0u8; KEY_FILE_BYTES];
        UnwrapErr(SysRng).fill_bytes(&mut key);

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|e| {
            StorageError::key_unavailable(format!("cannot create {}: {e}", path.display()))
        })?;
        file.write_all(&key)
            .and_then(|_| file.sync_all())
            .map_err(|e| StorageError::key_unavailable(format!("cannot write key file: {e}")))?;
        Ok(Self {
            key,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Seal `plaintext` with additional authenticated data `aad`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, StorageError> {
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        let mut nonce = [0u8; NONCE_BYTES];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| StorageError::secret("sealing failed"))?;
        let mut out = Vec::with_capacity(SEALED_OVERHEAD + plaintext.len());
        out.push(SEALED_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Open previously sealed bytes. Any authentication failure is `KW-4004`.
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, StorageError> {
        if sealed.len() <= SEALED_OVERHEAD - 16 {
            return Err(StorageError::secret("sealed blob is too short"));
        }
        if sealed[0] != SEALED_VERSION {
            return Err(StorageError::secret(format!(
                "unsupported sealed-secret version {}",
                sealed[0]
            )));
        }
        let nonce = &sealed[1..1 + NONCE_BYTES];
        let ciphertext = &sealed[1 + NONCE_BYTES..];
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| StorageError::secret("authenticated decryption failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.key");
        (dir, path)
    }

    #[test]
    fn creates_0600_and_roundtrips() {
        let (_dir, path) = temp();
        let store = Keystore::load_or_create(&path).unwrap();
        let sealed = store.seal(b"device seed", b"device-signing-key").unwrap();
        assert_ne!(sealed, b"device seed");
        assert!(!sealed.windows(11).any(|w| w == b"device seed"));
        assert_eq!(
            store.open(&sealed, b"device-signing-key").unwrap(),
            b"device seed"
        );
        // Reloading the same key file decrypts the same blob.
        drop(store);
        let store = Keystore::load(&path).unwrap();
        assert_eq!(
            store.open(&sealed, b"device-signing-key").unwrap(),
            b"device seed"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn aad_mismatch_and_tamper_fail() {
        let (_dir, path) = temp();
        let store = Keystore::load_or_create(&path).unwrap();
        let sealed = store.seal(b"secret", b"aad-1").unwrap();
        assert_eq!(store.open(&sealed, b"aad-2").unwrap_err().code(), "KW-4004");

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert_eq!(
            store.open(&tampered, b"aad-1").unwrap_err().code(),
            "KW-4004"
        );

        let mut short = sealed;
        short.truncate(10);
        assert!(store.open(&short, b"aad-1").is_err());
    }

    #[test]
    fn rejects_wrong_key_size_and_insecure_permissions() {
        let (_dir, path) = temp();
        fs::write(&path, b"too short").unwrap();
        assert_eq!(Keystore::load(&path).unwrap_err().code(), "KW-4003");
        fs::write(&path, [9u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(Keystore::load(&path).unwrap_err().code(), "KW-4003");
        }
    }

    #[test]
    fn two_keystores_do_not_interoperate() {
        let (_dir, path_a) = temp();
        let dir_b = tempfile::tempdir().unwrap();
        let path_b = dir_b.path().join("keystore.key");
        let a = Keystore::load_or_create(&path_a).unwrap();
        let b = Keystore::load_or_create(&path_b).unwrap();
        let sealed = a.seal(b"x", b"").unwrap();
        assert!(b.open(&sealed, b"").is_err());
    }
}
