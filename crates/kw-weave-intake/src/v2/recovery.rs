// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The recovery file of a weave identity, `kw-weave-recovery-key/1`: the recovery key, encrypted
//! with a passphrase, beside the identity log as it was when the key was made.
//!
//! The same construction as `kw-recovery-key/1` (KW-004 section 6) with a domain of its own, so
//! neither file opens as the other.

use crate::error::{IntakeError, Result, codes};
use crate::v2::identity::Log;
use kw_bridge_weave::wr;
use kw_contract::MIN_PASSPHRASE_CHARS;
use kw_crypto::aead::{self, NONCE_LEN, Nonce};
use kw_crypto::kdf::{self, KdfParams};
use kw_crypto::weave2::{Weave2SecretKey, Weave2Suite};
use kw_kernel::{RecoveryFile, RecoverySink as _};
use kw_storage::files;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const FORMAT: &str = "kw-weave-recovery-key/1";
const AAD_DOMAIN: &[u8] = b"koinoweave/2/weave-recovery-file\n";
const AEAD_NAME: &str = "xchacha20-poly1305";
const MAX_BYTES: usize = 64 * 1024 * 1024;

fn bad(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::WEAVE_IDENTITY, format!("recovery file: {message}"))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    identity: String,
    suite: String,
    kdf: Kdf,
    aead: String,
    nonce: String,
    log: Vec<Value>,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    alg: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

impl Document {
    fn canonical(&self) -> Result<Vec<u8>> {
        let value = serde_json::to_value(self).map_err(bad)?;
        Ok(wr::canonical(&value)?.into_bytes())
    }

    /// Everything but the ciphertext.
    fn aad(&self) -> Result<Vec<u8>> {
        let mut value = serde_json::to_value(self).map_err(bad)?;
        if let Some(object) = value.as_object_mut() {
            object.remove("ciphertext");
        }
        let mut aad = AAD_DOMAIN.to_vec();
        aad.extend(wr::canonical(&value)?.into_bytes());
        Ok(aad)
    }
}

/// A recovery file by its path, and the passphrase for it.
pub struct RecoveryPath {
    path: PathBuf,
    passphrase: Zeroizing<String>,
}

/// What an opened recovery file has. The log grants nothing by itself.
pub struct Opened {
    pub key: Weave2SecretKey,
    pub log: Log,
}

impl RecoveryPath {
    pub fn new(path: impl Into<PathBuf>, passphrase: Zeroizing<String>) -> Self {
        Self {
            path: path.into(),
            passphrase,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reasons to refuse before keys are made. The file must not be beside the keys it is the
    /// way out for, so not in any of `dirs`.
    pub(crate) fn check(&self, dirs: &[&Path]) -> Result<()> {
        // The same rules as for the recovery file of a device.
        let file = RecoveryFile::new(&self.path, self.passphrase.clone());
        for dir in dirs {
            file.check(dir)
                .map_err(|e| bad(format!("[{}] {}", e.code(), e.detail())))?;
        }
        Ok(())
    }

    /// Write the file durably, and open it again.
    pub(crate) fn store(&self, log: &Log, key: &Weave2SecretKey) -> Result<()> {
        if self.passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(bad("the passphrase is too short"));
        }
        let params = KdfParams::default();
        let salt = kw_crypto::rng::array::<{ kdf::SALT_LEN }>().map_err(bad)?;
        let nonce = Nonce::generate().map_err(bad)?;
        let mut document = Document {
            format: FORMAT.to_owned(),
            identity: log.identity().to_owned(),
            suite: key.suite().id().to_owned(),
            kdf: Kdf {
                alg: kdf::ALGORITHM.to_owned(),
                m_kib: params.m_kib(),
                t: params.t(),
                p: params.p(),
                salt: wr::b64_encode(salt.as_slice()),
            },
            aead: AEAD_NAME.to_owned(),
            nonce: wr::b64_encode(nonce.as_bytes()),
            log: log.values().to_vec(),
            ciphertext: String::new(),
        };
        let sealing = kdf::derive(self.passphrase.as_bytes(), &salt, params).map_err(bad)?;
        let sealed =
            aead::seal(&sealing, nonce, &document.aad()?, &key.to_secret_bytes()).map_err(bad)?;
        document.ciphertext = wr::b64_encode(&sealed);
        files::write_new(&self.path, &document.canonical()?).map_err(bad)?;
        if self.open()?.key.key_id() == key.key_id() {
            Ok(())
        } else {
            Err(bad("the written file has another key"))
        }
    }

    pub fn open(&self) -> Result<Opened> {
        let bytes = files::read_private(&self.path, MAX_BYTES).map_err(bad)?;
        let document: Document = serde_json::from_slice(&bytes).map_err(bad)?;
        // One spelling only, so no member can hide behind another.
        if document.canonical()? != **bytes {
            return Err(bad("not in canonical form"));
        }
        let suite = Weave2Suite::SlhDsa;
        if document.format != FORMAT
            || document.suite != suite.id()
            || document.kdf.alg != kdf::ALGORITHM
            || document.aead != AEAD_NAME
        {
            return Err(bad(format!("not a {FORMAT} file of a known algorithm")));
        }
        let salt = array::<{ kdf::SALT_LEN }>(&document.kdf.salt)?;
        let nonce = array::<NONCE_LEN>(&document.nonce)?;
        let ciphertext =
            wr::b64_decode(&document.ciphertext).ok_or_else(|| bad("ciphertext encoding"))?;
        let params =
            KdfParams::new(document.kdf.m_kib, document.kdf.t, document.kdf.p).map_err(bad)?;
        let sealing = kdf::derive(self.passphrase.as_bytes(), &salt, params).map_err(bad)?;
        let secret = aead::open(&sealing, &nonce, &document.aad()?, &ciphertext)
            .map_err(|_| bad("wrong passphrase or damaged file"))?;
        let key = Weave2SecretKey::from_secret_bytes(suite, &secret).map_err(bad)?;
        let log = Log::from_values(document.log)?;
        if log.identity() != document.identity || log.recovery() != key.key_id() {
            return Err(bad("its key does not fit its log"));
        }
        Ok(Opened { key, log })
    }
}

fn array<const N: usize>(text: &str) -> Result<[u8; N]> {
    wr::b64_decode(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| bad("encoding of a header member"))
}
