// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Owner key creation and device-key co-signature.
//!
//! The owner key is deliberately outside the Koinoweave database and the
//! `secrets` table. Only the public declaration is copied into the receiver's
//! local keyset; the export itself uses only the sealed device key.

use crate::error::WeaveError;
use crate::record::{self, RecordSpec};
use crate::wr;
use ed25519_dalek::SigningKey;
use getrandom::SysRng;
use kw_kernel::Device;
use rand_core::UnwrapErr;
use serde_json::json;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroize;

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
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path)?;
    Ok(())
}

fn owner_spec(key_id: &str, public_key: &[u8; 32], recorded_at: &str) -> RecordSpec {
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
            "public_key": wr::b64_encode(public_key),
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
    let key = SigningKey::generate(&mut UnwrapErr(SysRng));
    let public = key.verifying_key().to_bytes();
    let owner_key_id = wr::key_id(&public);
    let mut seed = key.to_bytes();
    let key_path = out.join("owner.key");
    write_secure(&key_path, &seed)?;
    seed.zeroize();
    let declaration = record::build(&owner_spec(&owner_key_id, &public, recorded_at))?;
    let mut declaration = declaration;
    record::sign(&mut declaration, &owner_key_id, &key)?;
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
pub fn load_owner(owner_dir: &Path) -> Result<(SigningKey, String, serde_json::Value), WeaveError> {
    let key_path = owner_dir.join("owner.key");
    let declaration_path = owner_dir.join("owner.declaration.json");
    let mut seed = fs::read(&key_path)
        .map_err(|error| WeaveError::OwnerKey(format!("{}: {error}", key_path.display())))?;
    if seed.len() != 32 {
        seed.zeroize();
        return Err(WeaveError::OwnerKey(
            "owner.key must be 32 bytes".to_owned(),
        ));
    }
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(&seed);
    seed.zeroize();
    let key = SigningKey::from_bytes(&fixed);
    fixed.zeroize();
    let declaration: serde_json::Value = serde_json::from_slice(&fs::read(&declaration_path)?)?;
    let public = key.verifying_key().to_bytes();
    let key_id = wr::key_id(&public);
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
    let device_public_key = device.local_public_key_bytes();
    let device_key_id = wr::key_id(&device_public_key);
    let declaration_path = data_dir.join(crate::DEVICE_DECLARATION_PATH);
    if declaration_path.exists() && !replace {
        return Err(WeaveError::AlreadyCosigned);
    }
    let suffix = device_key_id
        .strip_prefix("ed25519:")
        .unwrap_or(&device_key_id);
    let declaration_id = format!("koinoweave-device-key-declared-{suffix}-{}", Uuid::new_v4());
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
            "public_key": wr::b64_encode(&device_public_key),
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
    record::sign(&mut declaration, &owner_key_id, &owner_key)?;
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
