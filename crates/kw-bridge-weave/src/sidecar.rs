// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The interop binding sidecar: a file beside a container that says to which Koinoweave
//! identities its Ed25519 keys belong (`docs/protocols/interop-key-binding-0.2.md`, ADR 0011).
//!
//! It is not part of the container. Without it, or if it does not verify, the container is as
//! valid as before and only the binding is not established.

use crate::wr;
use kw_contract::{
    BindingRole, BindingSidecar, IdentityChain, IdentityId, IdentityRecord, InteropKeyBinding,
    KeyState, MAX_LARGE_FILE_BYTES, VerifyContext, no_other_identities,
};
use kw_crypto::weave::{WrPublicKey, parse_digest};
use kw_crypto::{Policy, Usage};
use rusqlite::Connection;
use serde_json::Value;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Appended to the complete name of the container, directory or `.zip`.
pub const SUFFIX: &str = ".koinoweave-interop-binding.json";

/// A key of an export that needs a binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundKey {
    pub role: BindingRole,
    pub wr_key_id: String,
    pub identity_id: String,
}

/// Where the sidecar of a container is.
pub fn path_of(container: &Path) -> PathBuf {
    let mut name = container.file_name().unwrap_or_default().to_owned();
    name.push(SUFFIX);
    container.with_file_name(name)
}

/// What a sidecar says about one Ed25519 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingStatus {
    /// The key belongs to this identity according to a valid statement of both. Whether that is
    /// the right identity is for the reader to decide, unless it is pinned on this device.
    Established {
        identity_id: String,
        role: BindingRole,
        pinned: bool,
    },
    NotEstablished {
        reason: String,
    },
}

impl BindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Established { .. } => "ESTABLISHED",
            Self::NotEstablished { .. } => "NOT_ESTABLISHED",
        }
    }
}

/// Who made a container: the binding of the key named by its `origin.instance`, if that key also
/// signed the manifest. Anyone can write the origin of somebody else and copy the sidecar that
/// belongs to it, and the weave-record rules allow an origin that is not the signer.
///
/// `manifest` and `signatures` are `manifest.json` and `signatures/manifest.sig.json` as they are
/// in the container. The answer never changes what the container is worth, and nothing from the
/// sidecar is stored, pinned or trusted.
pub fn signer_status(
    conn: &Connection,
    container: &Path,
    manifest: &[u8],
    signatures: &[u8],
) -> BindingStatus {
    let check = || {
        let value: Value = serde_json::from_slice(manifest).map_err(text)?;
        let origin = value
            .pointer("/origin/instance")
            .and_then(Value::as_str)
            .ok_or("the manifest names no origin")?;
        let (status, key) = established(conn, container, origin)?;
        if !signed_by(&key, manifest, signatures) {
            return Err(format!(
                "the manifest names {origin} as its origin but is not signed by that key"
            ));
        }
        Ok(status)
    };
    check().unwrap_or_else(|reason| BindingStatus::NotEstablished { reason })
}

fn signed_by(key: &WrPublicKey, manifest: &[u8], signatures: &[u8]) -> bool {
    let canonical = manifest.strip_suffix(b"\n").unwrap_or(manifest);
    let Some(digest) = parse_digest(&wr::manifest_digest(canonical)) else {
        return false;
    };
    let Ok(file) = serde_json::from_slice::<Value>(signatures) else {
        return false;
    };
    let entries = file.get("signatures").and_then(Value::as_array);
    entries.into_iter().flatten().any(|entry| {
        let member = |name: &str| entry.get(name).and_then(Value::as_str);
        let (Some(id), Some(alg), Some(value)) = (member("key"), member("alg"), member("value"))
        else {
            return false;
        };
        id == key.key_id().as_str()
            && wr::b64_decode(value)
                .is_some_and(|value| key.verify_manifest(alg, &digest, &value).is_ok())
    })
}

/// What the sidecar beside `container` says about one key, for example that of an issuer whose
/// declaration is in the container. It does not say who made the container: [`signer_status`].
pub fn key_status(conn: &Connection, container: &Path, wr_key_id: &str) -> BindingStatus {
    match established(conn, container, wr_key_id) {
        Ok((status, _)) => status,
        Err(reason) => BindingStatus::NotEstablished { reason },
    }
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn established(
    conn: &Connection,
    container: &Path,
    wr_key_id: &str,
) -> Result<(BindingStatus, WrPublicKey), String> {
    let path = path_of(container);
    if !path.metadata().map_err(text)?.is_file() {
        return Err("the sidecar is not a regular file".to_owned());
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .map_err(text)?
        .take(MAX_LARGE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(text)?;
    let sidecar = BindingSidecar::parse(&bytes).map_err(text)?;
    let bindings = ordered_bindings(&sidecar.bindings)?;
    check_records_order(&sidecar.records)?;
    let bindings: Vec<_> = bindings
        .iter()
        .filter(|binding| binding.wr_key_id == wr_key_id)
        .collect();
    let id = match bindings.first() {
        Some(binding) => &binding.identity_id,
        None => return Err("the sidecar has no binding of the key".to_owned()),
    };
    if bindings.iter().any(|binding| binding.identity_id != *id) {
        return Err("the sidecar binds the key to two identities".to_owned());
    }
    let owner = kw_storage::wr_key_owner(conn, wr_key_id).map_err(text)?;
    if owner.is_some_and(|owner| owner != id.as_str()) {
        return Err("the key is bound to another identity on this device".to_owned());
    }

    // Once for all bindings: it verifies the whole identity.
    let policy = kw_storage::effective_policy(conn).map_err(text)?;
    let (chain, pinned) = registry(conn, id, &sidecar.records, &policy)?;
    let state = chain.state().ok_or("an identity without records")?;
    state.status.check_accepting().map_err(text)?;
    let mut found = None;
    for binding in bindings {
        let verified = binding
            .verify(&VerifyContext::new(&chain, &policy, Usage::New))
            .map_err(text)?;
        let signer = &binding.signature.signer;
        match state.key(signer.key_epoch, &signer.key_id) {
            Some(key) if key.state != KeyState::Compromised => {}
            // A binding by an older key says nothing against a newer one.
            _ => continue,
        }
        found = Some((binding.role, verified.wr_key));
    }
    let (role, key) = found.ok_or("the sidecar has no current binding of the key")?;
    let status = BindingStatus::Established {
        identity_id: id.to_string(),
        role,
        pinned,
    };
    Ok((status, key))
}

const NOT_IN_ORDER: &str = "the elements of the sidecar are not in the prescribed order";

/// In the prescribed order, each once. So there is at most one for each role and epoch of a key,
/// however large the file is.
fn ordered_bindings(values: &[Value]) -> Result<Vec<InteropKeyBinding>, String> {
    let bindings = values
        .iter()
        .map(|value| {
            let canonical = kw_contract::canonicalize(value).map_err(text)?;
            InteropKeyBinding::parse(canonical.as_bytes()).map_err(text)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let place = |b: &InteropKeyBinding| (b.role, b.wr_key_id.clone(), b.signature.signer.key_epoch);
    if !bindings.is_sorted_by(|a, b| place(a) < place(b)) {
        return Err(NOT_IN_ORDER.to_owned());
    }
    Ok(bindings)
}

fn check_records_order(values: &[Value]) -> Result<(), String> {
    let mut last = None;
    for value in values {
        let record: IdentityRecord = serde_json::from_value(value.clone()).map_err(text)?;
        let digest = record.digest().map_err(text)?;
        let place = Some((record.identity_id, record.seq, digest));
        if place <= last {
            return Err(NOT_IN_ORDER.to_owned());
        }
        last = place;
    }
    Ok(())
}

/// A throw-away registry: what this device knows about the identity, if it does, with the
/// records of the sidecar.
fn registry(
    conn: &Connection,
    id: &IdentityId,
    records: &[Value],
    policy: &Policy,
) -> Result<(IdentityChain, bool), String> {
    let pinned = kw_storage::get_identity(conn, id.as_str())
        .map_err(|error| error.to_string())?
        .is_some();
    let mut chain = if pinned {
        kw_storage::load_identity_chain(conn, id).map_err(|error| error.to_string())?
    } else {
        IdentityChain::new(id.clone())
    };
    let own: Vec<Value> = records
        .iter()
        .filter(|record| record.get("identity_id").and_then(Value::as_str) == Some(id.as_str()))
        .cloned()
        .collect();
    let report = chain
        .import(&own, policy, &no_other_identities)
        .map_err(|error| error.to_string())?;
    match report.issues.first() {
        Some(issue) => Err(format!("an identity record is refused: {}", issue.error)),
        None => Ok((chain, pinned)),
    }
}
