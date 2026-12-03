// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's KW-001 capability issuer key (J2b, ADR 0007).
//!
//! `weave issuer init` creates the key outside the database (0600, `O_NOFOLLOW`, never
//! replacing a file), registers it in the KW-001 issuer trust registry through the same
//! function as `kw trust add`, and writes its self-signed `program` key declaration naming the
//! organization owner. The owner co-signs it with `weave owner cosign-program`
//! ([`kw_bridge_weave::owner::cosign_program`]); `weave issuer ingest` checks both signatures
//! and enables it, after which exports carry the declaration.

use crate::error::{IntakeError, Result, codes};
use crate::fsio;
use ed25519_dalek::SigningKey;
use kw_bridge_weave::record::{self, RecordSpec};
use kw_bridge_weave::wr;
use kw_kernel::Device;
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::{Value, json};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroize as _;

/// The issuer policy every derived KW-001 capability carries (ADR 0007). Its digest is the
/// `policy_digest` registered with the issuer and written into `authority.policy_digest`.
/// Constraints come from here, never from the grant's audit text.
pub const POLICY_NAME: &str = "koinoweave weave grant derivation/1";
pub const POLICY_MAXIMUM_OFFLINE_USES: u32 = 1;
pub const POLICY_MINIMUM_WITNESSES: u32 = 0;
pub const POLICY_ALLOW_PENDING_REVIEW: bool = true;
pub const POLICY_TIME_POLICY: &str = "STRICT";

/// Canonical policy bytes and their `sha256:` digest.
pub fn policy() -> (Vec<u8>, String) {
    let value = json!({
        "policy": POLICY_NAME,
        "maximum_offline_uses": POLICY_MAXIMUM_OFFLINE_USES,
        "minimum_witnesses": POLICY_MINIMUM_WITNESSES,
        "allow_pending_review": POLICY_ALLOW_PENDING_REVIEW,
        "time_policy": POLICY_TIME_POLICY,
    });
    let bytes = wr::canonical(&value)
        .expect("policy is canonical JSON")
        .into_bytes();
    let digest = crate::sha256_prefixed(&bytes);
    (bytes, digest)
}

fn key_file_error(message: impl Into<String>) -> IntakeError {
    IntakeError::new(codes::ISSUER_KEY_FILE, message)
}

/// Read an issuer key file: a regular file (no link followed), owner-only, exactly 32 bytes.
pub fn load_key(path: &Path) -> Result<SigningKey> {
    let file = fsio::open_regular(path).map_err(|e| key_file_error(e.message))?;
    let mode = file.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(key_file_error(format!(
            "{}: permissions {:o} are too open; the key file must be 0600",
            path.display(),
            mode & 0o777
        )));
    }
    let mut seed = fsio::read_regular(path, 32).map_err(|e| key_file_error(e.message))?;
    if seed.len() != 32 {
        seed.zeroize();
        return Err(key_file_error(format!(
            "{}: not a 32-byte key",
            path.display()
        )));
    }
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(&seed);
    seed.zeroize();
    let key = SigningKey::from_bytes(&fixed);
    fixed.zeroize();
    Ok(key)
}

fn write_key(path: &Path, key: &SigningKey) -> Result<()> {
    let mut seed = key.to_bytes();
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.write_all(&seed)?;
        file.sync_all()
    })();
    seed.zeroize();
    result.map_err(|error| key_file_error(format!("{}: {error}", path.display())))
}

/// WR key id of a signing key.
pub fn key_id(key: &SigningKey) -> String {
    wr::key_id(&key.verifying_key().to_bytes())
}

fn owner_key_id(data_dir: &Path) -> Result<String> {
    let path = data_dir.join(kw_bridge_weave::OWNER_DECLARATION_COPY_PATH);
    let bytes = std::fs::read(&path).map_err(|_| {
        IntakeError::new(
            codes::ISSUER_REFUSED,
            "the organization owner declaration is missing; run `kw weave owner cosign` first",
        )
    })?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| IntakeError::new(codes::ISSUER_REFUSED, format!("owner declaration: {e}")))?;
    value
        .pointer("/body/key")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| IntakeError::new(codes::ISSUER_REFUSED, "owner declaration has no key"))
}

/// The self-signed `program` declaration of an issuer key.
pub fn declaration(key: &SigningKey, owner_key_id: &str, recorded_at: &str) -> Result<Vec<u8>> {
    let public = key.verifying_key().to_bytes();
    let key_id = wr::key_id(&public);
    let suffix = key_id.strip_prefix("ed25519:").unwrap_or(&key_id);
    let spec = RecordSpec {
        kind: kw_bridge_weave::KIND_KEY_DECLARED.to_owned(),
        id: format!("koinoweave-issuer-key-declared-{suffix}"),
        origin_instance: key_id.clone(),
        actor_type: "program".to_owned(),
        actor_key: key_id.clone(),
        stage: "accepted".to_owned(),
        recorded_at: recorded_at.to_owned(),
        occurred_at: None,
        body: json!({
            "algorithm": "ed25519",
            "key": key_id,
            "key_type": "program",
            "owner": owner_key_id,
            "public_key": wr::b64_encode(&public),
        }),
        refs: Vec::new(),
        labels: Some(json!({"sensitivity": "public"})),
        salt: None,
    };
    let mut value = record::build(&spec)?;
    record::sign(&mut value, &key_id, key)?;
    Ok(record::file_bytes(&value)?)
}

/// Result of `weave issuer init`.
#[derive(Clone, Debug)]
pub struct Init {
    pub issuer_id: String,
    pub key_id: String,
    pub key_path: PathBuf,
    pub declaration_path: PathBuf,
    pub policy_digest: String,
}

/// `kw weave issuer init`. With `adopt`, `key_path` is an existing key file (0600) instead of
/// a new one; the default path always generates a fresh key.
#[allow(clippy::too_many_arguments)]
pub fn init(
    device: &mut Device,
    issuer_id: &str,
    key_path: &Path,
    adopt: bool,
    declaration_path: &Path,
    now: i64,
    valid_until: Option<i64>,
) -> Result<Init> {
    let data_dir = device.data_dir().to_path_buf();
    let owner = owner_key_id(&data_dir)?;
    if declaration_path.exists() {
        return Err(IntakeError::new(
            codes::ISSUER_REFUSED,
            format!("{} already exists", declaration_path.display()),
        ));
    }
    let key = if adopt {
        load_key(key_path)?
    } else {
        let key = SigningKey::generate(&mut rand_core::UnwrapErr(getrandom::SysRng));
        write_key(key_path, &key)?;
        key
    };
    let key_id = key_id(&key);
    let (_, policy_digest) = policy();
    let public_hex = hex::encode(key.verifying_key().to_bytes());
    let refused = |message: String| IntakeError::new(codes::ISSUER_REFUSED, message);
    // The kernel registry commits in its own transaction, so the two writes cannot share one.
    // The weave row is written first and the registration second; an init interrupted between
    // them, or before the declaration is written, is finished by running it again with
    // `--adopt` on the same key and the same options (the row's own times are reused, so the
    // declaration comes out byte-identical). A registration that fails outright removes the
    // row again. A registration that was revoked or changed since is never re-created here.
    let existing: Option<(String, String, String, i64, Option<i64>, i64)> = device
        .storage()
        .connection()
        .query_row(
            "SELECT issuer_id, public_key_hex, policy_digest, valid_from_unix, valid_until_unix, \
             created_at_unix FROM weave_issuer_keys WHERE key_id = ?1",
            [&key_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let registered = device
        .list_trusted_issuers()
        .map_err(|e| refused(format!("[{}] {}", e.code(), e.detail())))?
        .into_iter()
        .find(|row| row.key_id == key_id);
    let (valid_from, created_at, register) = match existing {
        None => {
            device.storage().connection().execute(
                "INSERT INTO weave_issuer_keys (key_id, issuer_id, public_key_hex, policy_digest, \
                 valid_from_unix, valid_until_unix, created_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    key_id,
                    issuer_id,
                    public_hex,
                    policy_digest,
                    now,
                    valid_until,
                    now
                ],
            )?;
            crate::fault("N-after-row");
            (now, now, true)
        }
        Some((row_issuer, row_public, row_policy, row_from, row_until, row_created))
            if adopt
                && row_issuer == issuer_id
                && row_public == public_hex
                && row_policy == policy_digest
                && row_until == valid_until =>
        {
            let register = match &registered {
                None => true,
                Some(row)
                    if row.issuer_id == issuer_id
                        && row.public_key_hex == public_hex
                        && row.accepted_policy_digests == [policy_digest.clone()]
                        && row.valid_from_unix == Some(row_from)
                        && row.valid_until_unix == valid_until
                        && row.revoked_at_unix.is_none() =>
                {
                    false
                }
                Some(_) => {
                    return Err(refused(format!(
                        "{key_id}: its trust registration was revoked or changed since; not re-registered"
                    )));
                }
            };
            (row_from, row_created, register)
        }
        Some(_) => {
            return Err(refused(format!(
                "{key_id} is already registered as a capability issuer"
            )));
        }
    };
    if register {
        // The same function as `kw trust add`; there is no second insertion path.
        if let Err(e) = device.add_trusted_issuer(
            issuer_id,
            &key_id,
            &public_hex,
            vec![policy_digest.clone()],
            Some(valid_from),
            valid_until,
        ) {
            device
                .storage()
                .connection()
                .execute("DELETE FROM weave_issuer_keys WHERE key_id = ?1", [&key_id])?;
            return Err(refused(format!("[{}] {}", e.code(), e.detail())));
        }
    }
    crate::fault("N-after-register");
    let bytes = declaration(&key, &owner, &wr::ts_from_unix(created_at)?)?;
    fsio::write_new(declaration_path, &bytes)?;
    Ok(Init {
        issuer_id: issuer_id.to_owned(),
        key_id,
        key_path: key_path.to_path_buf(),
        declaration_path: declaration_path.to_path_buf(),
        policy_digest,
    })
}

/// One registered issuer key.
#[derive(Clone, Debug)]
pub struct IssuerRow {
    pub key_id: String,
    pub issuer_id: String,
    pub public_key_hex: String,
    pub policy_digest: String,
    pub valid_from_unix: i64,
    pub valid_until_unix: Option<i64>,
    pub declaration_digest: Option<String>,
}

pub fn get(conn: &Connection, key_id: &str) -> Result<Option<IssuerRow>> {
    Ok(conn
        .query_row(
            "SELECT key_id, issuer_id, public_key_hex, policy_digest, valid_from_unix, valid_until_unix, \
             declaration_digest FROM weave_issuer_keys WHERE key_id = ?1",
            [key_id],
            |row| {
                Ok(IssuerRow {
                    key_id: row.get(0)?,
                    issuer_id: row.get(1)?,
                    public_key_hex: row.get(2)?,
                    policy_digest: row.get(3)?,
                    valid_from_unix: row.get(4)?,
                    valid_until_unix: row.get(5)?,
                    declaration_digest: row.get(6)?,
                })
            },
        )
        .optional()?)
}

pub fn list_ingested(conn: &Connection) -> Result<Vec<String>> {
    let mut statement = conn.prepare(
        "SELECT key_id FROM weave_issuer_keys WHERE declaration IS NOT NULL ORDER BY key_id",
    )?;
    let rows = statement
        .query_map([], |row| row.get(0))?
        .collect::<std::result::Result<Vec<String>, _>>()?;
    Ok(rows)
}

/// `kw weave issuer ingest <cosigned declaration>`: check the declaration is the registered
/// issuer key's `program` declaration owned by this device's owner, signed by the key itself
/// and co-signed by the owner (exactly two signatures), then enable it.
pub fn ingest(device: &Device, bytes: &[u8], now: i64) -> Result<String> {
    let refuse = |why: String| IntakeError::new(codes::ISSUER_REFUSED, why);
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| refuse(format!("not JSON: {e}")))?;
    if record::file_bytes(&value)? != bytes {
        return Err(refuse("not a canonical record file".to_owned()));
    }
    let text = |pointer: &str| value.pointer(pointer).and_then(Value::as_str).unwrap_or("");
    let key_id = text("/body/key").to_owned();
    let conn = device.storage().connection();
    let Some(row) = get(conn, &key_id)? else {
        return Err(refuse(format!(
            "{key_id}: not a registered issuer key (run `kw weave issuer init`)"
        )));
    };
    let owner = owner_key_id(device.data_dir())?;
    if text("/kind") != kw_bridge_weave::KIND_KEY_DECLARED
        || text("/body/key_type") != "program"
        || text("/actor/type") != "program"
        || text("/actor/key") != key_id
        || text("/body/owner") != owner
    {
        return Err(refuse(format!(
            "{key_id}: not a program declaration owned by {owner}"
        )));
    }
    let public: [u8; 32] = hex::decode(&row.public_key_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| refuse("registered public key is malformed".to_owned()))?;
    if text("/body/public_key") != wr::b64_encode(&public) {
        return Err(refuse(
            "declared public key differs from the registered key".to_owned(),
        ));
    }
    let own = ed25519_dalek::VerifyingKey::from_bytes(&public)
        .map_err(|_| refuse("registered public key is not a point".to_owned()))?;
    let owner_declaration: Value = serde_json::from_slice(&std::fs::read(
        device
            .data_dir()
            .join(kw_bridge_weave::OWNER_DECLARATION_COPY_PATH),
    )?)
    .map_err(|e| refuse(format!("owner declaration: {e}")))?;
    let owner_public: [u8; 32] = base64_decode(
        owner_declaration
            .pointer("/body/public_key")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )
    .ok_or_else(|| refuse("owner public key is malformed".to_owned()))?;
    let owner_verifying = ed25519_dalek::VerifyingKey::from_bytes(&owner_public)
        .map_err(|_| refuse("owner public key is not a point".to_owned()))?;
    let sigs = value
        .get("sigs")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if sigs != 2
        || !record::verify_signature(&value, &key_id, &own)?
        || !record::verify_signature(&value, &owner, &owner_verifying)?
    {
        return Err(refuse(
            "the declaration must carry exactly the issuer's own signature and the owner co-signature"
                .to_owned(),
        ));
    }
    let digest = wr::record_digest(&value)?;
    if let Some(existing) = &row.declaration_digest {
        if existing == &digest {
            return Ok(digest);
        }
        return Err(refuse(format!(
            "{key_id}: a different declaration ({existing}) is already ingested; one key id, one declaration"
        )));
    }
    conn.execute(
        "UPDATE weave_issuer_keys SET declaration = ?2, declaration_digest = ?3, ingested_at_unix = ?4 \
         WHERE key_id = ?1",
        rusqlite::params![key_id, bytes, digest, now],
    )?;
    Ok(digest)
}

fn base64_decode(text: &str) -> Option<[u8; 32]> {
    use base64_engine::Engine as _;
    base64_engine::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()?
        .try_into()
        .ok()
}

use base64 as base64_engine;
