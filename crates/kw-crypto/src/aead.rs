// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! XChaCha20-Poly1305 with random 192-bit nonces.

use crate::error::{CryptoError, Result};
use crate::rng;
use chacha20poly1305::aead::{Aead as _, Payload};
use chacha20poly1305::{KeyInit as _, XChaCha20Poly1305, XNonce};
use std::fmt;
use zeroize::Zeroizing;

/// The algorithm name for file formats.
pub const ALGORITHM: &str = "XChaCha20-Poly1305";
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Sealing or opening failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AeadError {
    /// Wrong key, nonce or associated data, or a changed ciphertext.
    #[error("sealed data does not open")]
    Open,
    #[error("data is too large to seal")]
    TooLarge,
}

/// A 256-bit sealing key: redacted in `Debug`, not cloneable, zeroized on drop.
pub struct AeadKey(Zeroizing<[u8; KEY_LEN]>);

impl AeadKey {
    pub fn generate() -> Result<Self> {
        rng::array().map(Self)
    }

    /// Import exactly 32 bytes, else `KW-8006`.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes = bytes
            .try_into()
            .map_err(|_| CryptoError::SecretKeyMalformed("length"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub(crate) fn from_array(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(bytes)
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_vec())
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.0.as_slice().into())
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey(<redacted>)")
    }
}

/// A fresh random nonce. [`seal`] consumes it and it can be neither cloned nor chosen, so it
/// serves once. It exists before sealing because headers that contain it are associated data.
#[derive(Debug)]
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    pub fn generate() -> Result<Self> {
        rng::array().map(|bytes| Self(*bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

/// Encrypt and authenticate. Returns the ciphertext with the tag appended.
pub fn seal(
    key: &AeadKey,
    nonce: Nonce,
    aad: &[u8],
    plaintext: &[u8],
) -> std::result::Result<Vec<u8>, AeadError> {
    seal_raw(key, &nonce.0, aad, plaintext)
}

pub(crate) fn seal_raw(
    key: &AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> std::result::Result<Vec<u8>, AeadError> {
    key.cipher()
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError::TooLarge)
}

/// Check and decrypt.
pub fn open(
    key: &AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> std::result::Result<Zeroizing<Vec<u8>>, AeadError> {
    key.cipher()
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| AeadError::Open)
}
