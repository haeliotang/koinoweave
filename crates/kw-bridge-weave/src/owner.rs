// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Owner key creation and device-key co-signature.
//!
//! The owner key is deliberately outside the Koinoweave database and the
//! `secrets` table. Only the public declaration is copied into the receiver's
//! local keyset; the export itself uses only the sealed WR key of the device.

use crate::error::WeaveError;
use crate::record::{self, RecordSpec};
use crate::wr;
use kw_crypto::weave::{WrPublicKey, WrSecretKey};
use kw_kernel::Device;
use kw_storage::files;
use serde_json::json;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Result of `weave owner init`.
#[derive(Clone, Debug)]
pub struct OwnerInit {
    pub owner_key_id: String,
    pub owner_key_path: PathBuf,
    pub declaration_path: PathBuf,
    pub keyset_path: PathBuf,
}

/// Result of `weave owner cosign`.
#[derive(Clone, Debug)]
pub struct DeviceCosign {
    pub owner_key_id: String,
    pub device_key_id: String,
    pub declaration_path: PathBuf,
}

fn write_secure(path: &Path, bytes: &[u8]) -> Result<(), WeaveError> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), WeaveError> {
    let parent = path
        .parent()
        .ok_or_else(|| WeaveError::Container("path has no parent".to_owned()))?;
    fs::create_dir_all(parent)?;
    let temp = path.with_extension("tmp");
    let mut file = fs::File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temp, path)?;
    Ok(files::sync_dir(parent)?)
}

fn owner_spec(key: &WrPublicKey, recorded_at: &str) -> RecordSpec {
    let key_id = &key.key_id().to_string();
    RecordSpec {
        kind: crate::KIND_KEY_DECLARED.to_owned(),
        id: crate::OWNER_DECLARATION_ID.to_owned(),
        origin_instance: key_id.to_owned(),
        actor_type: "organization".to_owned(),
        actor_key: key_id.to_owned(),
        stage: "accepted".to_owned(),
        recorded_at: recorded_at.to_owned(),
        occurred_at: None,
        body: json!({
            "algorithm": "ed25519",
            "key": key_id,
            "key_type": "organization",
            "public_key": wr::b64_encode(key.as_bytes()),
        }),
        refs: Vec::new(),
        labels: Some(json!({"sensitivity": "public"})),
        salt: None,
    }
}

/// Generate an organization owner key and its self-signed declaration.
pub fn init_owner(
    out: &Path,
    keyset_out: &Path,
    recorded_at: &str,
) -> Result<OwnerInit, WeaveError> {
    if out.exists() {
        let mut entries = fs::read_dir(out)?;
        if entries.next().is_some() {
            return Err(WeaveError::OutputExists(out.to_path_buf()));
        }
    }
    if keyset_out.exists() {
        let mut entries = fs::read_dir(keyset_out)?;
        if entries.next().is_some() {
            return Err(WeaveError::OutputExists(keyset_out.to_path_buf()));
        }
    }
    fs::create_dir_all(out)?;
    fs::create_dir_all(keyset_out)?;
    let key = WrSecretKey::generate()?;
    let owner_key_id = key.public_key().key_id().to_string();
    let key_path = out.join("owner.key");
    write_secure(&key_path, &key.to_secret_bytes())?;
    let mut declaration = record::build(&owner_spec(key.public_key(), recorded_at))?;
    record::sign(&mut declaration, &key)?;
    let declaration_path = out.join("owner.declaration.json");
    atomic_write(&declaration_path, &record::file_bytes(&declaration)?)?;
    fs::write(
        keyset_out.join("owner-declaration.json"),
        record::file_bytes(&declaration)?,
    )?;
    Ok(OwnerInit {
        owner_key_id,
        owner_key_path: key_path,
        declaration_path,
        keyset_path: keyset_out.to_path_buf(),
    })
}

/// Load an owner key and its declaration.
pub fn load_owner(
    owner_dir: &Path,
) -> Result<(WrSecretKey, String, serde_json::Value), WeaveError> {
    let key_path = owner_dir.join("owner.key");
    let declaration_path = owner_dir.join("owner.declaration.json");
    // Like every other key file: regular, ours and closed to others, or it is not used.
    let seed = files::read_private(&key_path, 64)
        .map_err(|error| WeaveError::OwnerKey(format!("{}: {error}", key_path.display())))?;
    let key = WrSecretKey::from_secret_bytes(&seed)
        .map_err(|_| WeaveError::OwnerKey("owner.key must be 32 bytes".to_owned()))?;
    let declaration: serde_json::Value = serde_json::from_slice(&fs::read(&declaration_path)?)?;
    let key_id = key.public_key().key_id().to_string();
    let declared = declaration
        .get("body")
        .and_then(|body| body.get("key"))
        .and_then(|value| value.as_str());
    if declared != Some(key_id.as_str()) {
        return Err(WeaveError::OwnerKey(
            "owner.key does not match owner.declaration.json".to_owned(),
        ));
    }
    Ok((key, key_id, declaration))
}

/// Build, sign and persist the owner-co-signed device declaration.
pub fn cosign_device(
    owner_dir: &Path,
    data_dir: &Path,
    device: &Device,
    recorded_at: &str,
    replace: bool,
) -> Result<DeviceCosign, WeaveError> {
    let (owner_key, owner_key_id, owner_declaration) = load_owner(owner_dir)?;
    let device_key_id = device.wr_key_id();
    let declaration_path = data_dir.join(crate::DEVICE_DECLARATION_PATH);
    if declaration_path.exists() && !replace {
        return Err(WeaveError::AlreadyCosigned);
    }
    let suffix = device_key_id
        .strip_prefix("ed25519:")
        .unwrap_or(&device_key_id);
    let declaration_id = format!(
        "koinoweave-device-key-declared-{suffix}-{}",
        kw_crypto::rng::uuid_v4()?
    );
    let spec = RecordSpec {
        kind: crate::KIND_KEY_DECLARED.to_owned(),
        id: declaration_id,
        origin_instance: device_key_id.clone(),
        actor_type: "device".to_owned(),
        actor_key: device_key_id.clone(),
        stage: "accepted".to_owned(),
        recorded_at: recorded_at.to_owned(),
        occurred_at: None,
        body: json!({
            "algorithm": "ed25519",
            "key": device_key_id,
            "key_type": "device",
            "public_key": wr::b64_encode(&device.wr_public_key_bytes()),
            "owner": owner_key_id,
        }),
        refs: Vec::new(),
        labels: Some(json!({"sensitivity": "public"})),
        salt: None,
    };
    let mut declaration = record::build(&spec)?;
    let digest = wr::record_digest(&declaration)?;
    let device_signature = device
        .sign_weave_record_digest(&digest)
        .map_err(|error| WeaveError::Kernel(error.to_string()))?;
    record::append_signature(&mut declaration, &device_key_id, &device_signature)?;
    record::sign(&mut declaration, &owner_key)?;
    atomic_write(&declaration_path, &record::file_bytes(&declaration)?)?;
    // The owner declaration is public trust material; keep a copy inside the
    // data directory so the exporter can include it as a resolvable owner.
    atomic_write(
        &data_dir.join(crate::OWNER_DECLARATION_COPY_PATH),
        &record::file_bytes(&owner_declaration)?,
    )?;
    Ok(DeviceCosign {
        owner_key_id,
        device_key_id,
        declaration_path,
    })
}

/// Result of [`cosign_program`].
#[derive(Clone, Debug)]
pub struct ProgramCosign {
    pub owner_key_id: String,
    pub program_key_id: String,
    /// The co-signed declaration file bytes (canonical JSON plus one LF).
    pub bytes: Vec<u8>,
}

/// Add the owner co-signature to a capability issuer's self-signed `program` key declaration
/// (J2b, ADR 0007). Only a `program` declaration owned by this owner key and signed exactly
/// once, by its own key, is accepted; device, human, organization and agent declarations are
/// refused. [`cosign_device`] is unchanged.
pub fn cosign_program(owner_dir: &Path, declaration: &[u8]) -> Result<ProgramCosign, WeaveError> {
    let (owner_key, owner_key_id, _) = load_owner(owner_dir)?;
    let refuse = |why: &str| WeaveError::NotProgramDeclaration(why.to_owned());
    let mut value: serde_json::Value =
        serde_json::from_slice(declaration).map_err(|_| refuse("not JSON"))?;
    if record::file_bytes(&value)? != declaration {
        return Err(refuse("not a canonical record file"));
    }
    let text = |pointer: &str| value.pointer(pointer).and_then(serde_json::Value::as_str);
    if text("/kind") != Some(crate::KIND_KEY_DECLARED) {
        return Err(refuse("kind is not weave.key.declared"));
    }
    if text("/body/key_type") != Some("program") || text("/actor/type") != Some("program") {
        return Err(refuse("key_type and actor type must both be `program`"));
    }
    let program_key_id = text("/body/key").unwrap_or_default().to_owned();
    if text("/actor/key") != Some(program_key_id.as_str()) {
        return Err(refuse("actor key differs from the declared key"));
    }
    if text("/body/owner") != Some(owner_key_id.as_str()) {
        return Err(refuse("declared owner is not this owner key"));
    }
    let public = record::declared_key(&value)
        .ok_or_else(|| refuse("not an Ed25519 public key with its key id"))?;
    let sigs = value
        .get("sigs")
        .and_then(serde_json::Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if sigs != 1 || !record::verify_signature(&value, &public)? {
        return Err(refuse(
            "must carry exactly one signature, by the declared key",
        ));
    }
    record::sign(&mut value, &owner_key)?;
    Ok(ProgramCosign {
        owner_key_id,
        program_key_id,
        bytes: record::file_bytes(&value)?,
    })
}
