// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Recovery file `kw-recovery-key/1`: the recovery secret, encrypted with a passphrase, beside the
//! public records it belongs to (`kw-004-identity-0.2.md` section 6). Bytes only: file modes,
//! durable writing, reading a passphrase and the order of steps belong to the caller.

use crate::chain::IdentityChain;
use crate::error::{ContractError, ErrorCode};
use crate::identity::{CheckedRecord, RecordBody, invalid};
use crate::keys::IdentityId;
use crate::strict;
use crate::util::{
    MAX_LARGE_FILE_BYTES, canonical_text, canonical_without, decode_base64_array, encode_base64,
    require, typed,
};
use kw_crypto::aead::{self, Nonce};
use kw_crypto::kdf::{self, KdfError, KdfParams};
use kw_crypto::{PublicKey, SecretKey, Suite};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const RECOVERY_FILE_FORMAT: &str = "kw-recovery-key/1";
/// Least length of a passphrase in Unicode code points.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

const AAD_DOMAIN: &str = "koinoweave/2/recovery-file\n";
const AEAD_NAME: &str = "xchacha20-poly1305";
const MAX_CHAIN: usize = 256;
/// The 96-byte secret key encoding and the 16-byte tag.
const CIPHERTEXT_LEN: usize = 112;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryFile {
    format: String,
    identity_id: IdentityId,
    suite: String,
    kdf: KdfHeader,
    aead: String,
    nonce: String,
    chain: Vec<Value>,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfHeader {
    alg: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

impl RecoveryFile {
    fn aad(&self) -> Result<Vec<u8>, ContractError> {
        let mut aad = AAD_DOMAIN.as_bytes().to_vec();
        aad.extend(canonical_without(self, &[&["ciphertext"]])?);
        Ok(aad)
    }
}

/// An opened recovery file.
#[derive(Debug)]
pub struct OpenedRecovery {
    pub recovery_key: SecretKey,
    /// The chain in the file, checked without a crypto policy. It grants nothing by itself: for a
    /// `recover`, import its records together with the new one, which vouches for them.
    pub chain: IdentityChain,
}

/// Encrypt the recovery key in force at the chain's last `recover` (or genesis) and return the
/// whole file. The result was opened again and compared before it is returned; the caller still
/// has to read back what it wrote.
///
/// `KW-8007` if the chain has no such record, `KW-8004` if the key is another one, `KW-1001` for a
/// passphrase shorter than [`MIN_PASSPHRASE_CHARS`].
pub fn seal_recovery_file(
    chain: &IdentityChain,
    recovery_key: &SecretKey,
    passphrase: &str,
    params: KdfParams,
) -> Result<Vec<u8>, ContractError> {
    require(
        passphrase.chars().count() >= MIN_PASSPHRASE_CHARS,
        "passphrase length",
    )?;
    let base = chain
        .recovery_base()
        .ok_or_else(|| invalid("the chain has no single last recovery-signed record"))?;
    if recovery_key_in_force(&chain.path_to(&base)) != Some(recovery_key.public_key()) {
        return Err(mismatch());
    }
    let salt = kw_crypto::rng::array::<{ kdf::SALT_LEN }>()?;
    let nonce = Nonce::generate()?;
    let mut file = RecoveryFile {
        format: RECOVERY_FILE_FORMAT.to_owned(),
        identity_id: chain.identity_id().clone(),
        suite: Suite::SlhDsaSha2_192s.id().to_owned(),
        kdf: KdfHeader {
            alg: kdf::ALGORITHM.to_owned(),
            m_kib: params.m_kib(),
            t: params.t(),
            p: params.p(),
            salt: encode_base64(salt.as_slice()),
        },
        aead: AEAD_NAME.to_owned(),
        nonce: encode_base64(nonce.as_bytes()),
        chain: chain
            .path_to(&base)
            .into_iter()
            .map(|checked| checked.record().to_value())
            .collect::<Result<_, _>>()?,
        ciphertext: String::new(),
    };
    let key = kdf::derive(passphrase.as_bytes(), &salt, params).map_err(kdf_error)?;
    let sealed = aead::seal(&key, nonce, &file.aad()?, &recovery_key.to_secret_bytes())
        .map_err(|_| decrypt_failed())?;
    file.ciphertext = encode_base64(&sealed);
    let bytes = canonical_text(&file)?.into_bytes();
    let opened = open_recovery_file(&bytes, passphrase)?;
    if opened.recovery_key.public_key() != recovery_key.public_key() {
        return Err(mismatch());
    }
    Ok(bytes)
}

/// Open a recovery file. Codes: `KW-1001` size, JSON, schema or KDF bounds; `KW-1002` another
/// `format`; `KW-4004` wrong passphrase or any change; `KW-8006` bad secret encoding; the code of
/// the first chain record that is not valid; `KW-8007` if the chain is not one line in ascending
/// order that ends at a `recover` or genesis; `KW-8004` if identity or key do not fit the chain.
///
/// The passphrase is used as given. The caller removes the one trailing line break of a
/// passphrase file.
pub fn open_recovery_file(bytes: &[u8], passphrase: &str) -> Result<OpenedRecovery, ContractError> {
    let document = strict::parse_object(bytes, MAX_LARGE_FILE_BYTES)?;
    match document.get("format").and_then(Value::as_str) {
        Some(RECOVERY_FILE_FORMAT) => {}
        Some(_) => {
            return Err(ContractError::new(
                ErrorCode::UnsupportedProtocol,
                format!("expected format `{RECOVERY_FILE_FORMAT}`"),
            ));
        }
        None => {
            return Err(ContractError::schema("`format` is missing or not a string"));
        }
    }
    let file: RecoveryFile = typed(&document)?;
    let suite = Suite::SlhDsaSha2_192s;
    require(file.suite == suite.id(), "suite")?;
    require(file.kdf.alg == kdf::ALGORITHM, "kdf.alg")?;
    require(file.aead == AEAD_NAME, "aead")?;
    require(
        (1..=MAX_CHAIN).contains(&file.chain.len()) && file.chain.iter().all(Value::is_object),
        "chain",
    )?;
    let salt = decode_base64_array::<{ kdf::SALT_LEN }>(&file.kdf.salt)?;
    let nonce = decode_base64_array::<{ aead::NONCE_LEN }>(&file.nonce)?;
    let ciphertext = decode_base64_array::<CIPHERTEXT_LEN>(&file.ciphertext)?;
    let params = KdfParams::new(file.kdf.m_kib, file.kdf.t, file.kdf.p).map_err(kdf_error)?;

    let key = kdf::derive(passphrase.as_bytes(), &salt, params).map_err(kdf_error)?;
    let secret =
        aead::open(&key, &nonce, &file.aad()?, &ciphertext).map_err(|_| decrypt_failed())?;
    let recovery_key = SecretKey::from_secret_bytes(suite, &secret)?;

    // The chain speaks for its own identity; whether the file names the same one comes last.
    let chain_id = file.chain[0]
        .get("identity_id")
        .and_then(Value::as_str)
        .and_then(|id| IdentityId::parse(id).ok())
        .unwrap_or_else(|| file.identity_id.clone());
    let chain = IdentityChain::load_line(chain_id, &file.chain)?;
    let line = chain.records();
    if !line.last().is_some_and(|last| {
        matches!(
            last.record().body,
            RecordBody::Genesis { .. } | RecordBody::Recover { .. }
        )
    }) {
        return Err(invalid("the chain does not end at a recover or genesis"));
    }
    if *chain.identity_id() != file.identity_id
        || recovery_key_in_force(&line) != Some(recovery_key.public_key())
    {
        return Err(mismatch());
    }
    Ok(OpenedRecovery {
        recovery_key,
        chain,
    })
}

fn recovery_key_in_force<'a>(path: &[&'a CheckedRecord]) -> Option<&'a PublicKey> {
    path.iter().rev().find_map(|checked| checked.recovery_key())
}

fn mismatch() -> ContractError {
    ContractError::new(
        ErrorCode::KeyMismatch,
        "identity or recovery key does not fit the record chain",
    )
}

fn decrypt_failed() -> ContractError {
    ContractError::new(
        ErrorCode::SecretDecryptFailed,
        "wrong passphrase or damaged recovery file",
    )
}

fn kdf_error(error: KdfError) -> ContractError {
    let code = match error {
        KdfError::Parameters | KdfError::Passphrase => ErrorCode::SchemaInvalid,
        // Not a wrong passphrase: the operator can retry with more free memory.
        KdfError::Memory => ErrorCode::StorageKeyUnavailable,
    };
    ContractError::new(code, "key derivation from the passphrase failed")
}
