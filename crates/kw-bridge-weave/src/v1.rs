// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The `weave-record/1` exporter. Koinoweave no longer exports this version (ADR 0015). The code
//! is compiled only with the feature `retired-weave-1-writer`, which the tests of the importer
//! turn on to make containers; no command calls it.

use crate::container::{PreparedContainer, canonical_record_file, prepare_container_with_raw};
use crate::error::WeaveError;
use crate::export::{
    CarriedRecord, Companion, Contents, ExportOptions, ExportSummary, Format, ProjectRecord,
    export_as, hook, temp_path,
};
use crate::record::{self, RecordSpec};
use crate::sidecar::{self, BoundKey};
use crate::wr;
use kw_contract::{
    BindingRole, BindingSidecar, ContractError, IdentityId, IdentityRecord, InteropKeyBinding,
};
use kw_crypto::weave::WrPublicKey;
use kw_kernel::Device;
use kw_storage::files;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// Export the current Koinoweave state as `weave-record/1`.
pub fn export_container(
    device: &mut Device,
    out: &Path,
    options: &ExportOptions,
) -> Result<ExportSummary, WeaveError> {
    export_as(device, out, options, |device| {
        Version1::open(device, &options.carry_received)
    })
}

struct Version1<'a> {
    instance: String,
    /// The owner's, the device's and every ingested issuer's, with their file bytes.
    declarations: Vec<(Value, Vec<u8>)>,
    bindings: Vec<u8>,
    carry_received: &'a [CarriedRecord],
}

impl<'a> Version1<'a> {
    fn open(device: &Device, carry_received: &'a [CarriedRecord]) -> Result<Self, WeaveError> {
        let (declaration, instance) = read_device_declaration(device)?;
        let owner = read_owner_declaration(device.data_dir())?;
        verify_declaration_pair(&declaration, &owner, device)?;
        let mut bound = vec![BoundKey {
            role: BindingRole::Device,
            wr_key_id: instance.clone(),
            identity_id: device.identity_id().to_owned(),
        }];
        let issuers = issuer_declarations(device, &owner)?;
        let mut declarations = Vec::new();
        for value in [owner, declaration] {
            let bytes = canonical_record_file(&value)?;
            declarations.push((value, bytes));
        }
        for issuer in issuers {
            declarations.push((issuer.value, issuer.bytes));
            bound.push(issuer.key);
        }
        Ok(Self {
            instance,
            declarations,
            bindings: encode_sidecar(device, &bound)?,
            carry_received,
        })
    }
}

impl Format for Version1<'_> {
    const MAX_RECORDS: usize = crate::container::MAX_RECORDS_PER_MANIFEST;
    const SALT_BYTES: usize = 16;

    fn instance(&self) -> &str {
        &self.instance
    }

    fn record_digest(&self, record: &Value) -> Result<String, WeaveError> {
        wr::record_digest(record)
    }

    fn manifest_digest(&self, canonical: &[u8]) -> String {
        wr::manifest_digest(canonical)
    }

    fn project_record(&self, project: ProjectRecord<'_>) -> Result<Value, WeaveError> {
        let mut spec = RecordSpec::project(
            project.kind,
            project.id,
            &self.instance,
            &self.instance,
            "proposed",
            project.recorded_at,
            project.body,
        );
        spec.occurred_at = project.occurred_at;
        spec.refs = project.refs;
        spec.labels = Some(json!({"sensitivity": "personal"}));
        spec.salt = Some(project.salt);
        record::build(&spec)
    }

    fn companions(&self, exported: &BTreeSet<String>) -> Result<Vec<Companion>, WeaveError> {
        let mut companions = Vec::new();
        for (value, bytes) in &self.declarations {
            companions.push(Companion {
                digest: wr::record_digest(value)?,
                value: value.clone(),
                bytes: bytes.clone(),
            });
        }
        if self.carry_received.is_empty() {
            return Ok(companions);
        }
        let own: Vec<Value> = companions.iter().map(|c| c.value.clone()).collect();
        let mut unique = CarriedUnique::new(&own)?;
        let mut carried_any = false;
        for carried in self.carry_received {
            let value = check_carried(carried)?;
            if !carried
                .capability_digests
                .iter()
                .any(|digest| exported.contains(digest))
            {
                continue;
            }
            carried_any = true;
            if !unique.admit(carried, &value)? {
                // The same bytes once more: carried once.
                continue;
            }
            companions.push(Companion {
                digest: carried.digest.clone(),
                value,
                bytes: carried.bytes.clone(),
            });
        }
        if !carried_any {
            return Err(WeaveError::CarryRefused(
                "--carry-received: no capability derived from a received grant is in this export"
                    .to_owned(),
            ));
        }
        Ok(companions)
    }

    fn prepare(
        &self,
        device: &Device,
        path: &Path,
        contents: Contents<'_>,
    ) -> Result<PreparedContainer, WeaveError> {
        prepare_container_with_raw(
            path,
            &self.instance,
            contents.created_at,
            contents.records,
            contents.raw,
            contents.previous,
            &self.instance,
            &|digest| {
                device
                    .sign_weave_manifest_digest(digest)
                    .map_err(|e| WeaveError::Kernel(e.to_string()))
            },
            false,
        )
    }

    fn check_target(&self, path: &Path) -> Result<(), WeaveError> {
        check_existing(&sidecar::path_of(path), &self.bindings).map(|_| ())
    }

    /// The container must not appear without its bindings.
    fn before_publish(&self, path: &Path) -> Result<(), WeaveError> {
        write_sidecar(&sidecar::path_of(path), &self.bindings, || hook("HP"))
    }
}

struct IssuerDeclaration {
    key: BoundKey,
    value: Value,
    bytes: Vec<u8>,
}

/// Ingested capability issuer declarations (ADR 0007), as stored by `weave issuer ingest`.
/// Each must be a `program` declaration owned by this device's owner key, signed by its own key
/// and co-signed by the owner; anything else refuses the export.
fn issuer_declarations(
    device: &Device,
    owner_declaration: &Value,
) -> Result<Vec<IssuerDeclaration>, WeaveError> {
    let conn = device.storage().connection();
    let mut statement = conn
        .prepare(
            "SELECT wr_key_id, issuer_identity_id, declaration FROM weave_issuer_keys \
             WHERE declaration IS NOT NULL ORDER BY wr_key_id",
        )
        .map_err(|e| WeaveError::Storage(e.to_string()))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(|e| WeaveError::Storage(e.to_string()))?;
    let owner = declared_key(owner_declaration)?;
    let owner_key_id = owner.key_id().to_string();
    let mut out = Vec::new();
    for row in rows {
        let (key_id, identity_id, bytes) = row.map_err(|e| WeaveError::Storage(e.to_string()))?;
        let value: Value = serde_json::from_slice(&bytes)?;
        if record::file_bytes(&value)? != bytes {
            return Err(WeaveError::IssuerDeclaration(format!(
                "{key_id}: stored declaration is not canonical"
            )));
        }
        let body = value.get("body").cloned().unwrap_or(Value::Null);
        if value.get("kind").and_then(Value::as_str) != Some(crate::KIND_KEY_DECLARED)
            || body.get("key_type").and_then(Value::as_str) != Some("program")
            || body.get("key").and_then(Value::as_str) != Some(key_id.as_str())
            || body.get("owner").and_then(Value::as_str) != Some(owner_key_id.as_str())
        {
            return Err(WeaveError::IssuerDeclaration(format!(
                "{key_id}: not a program declaration owned by {owner_key_id}"
            )));
        }
        let own = declared_key(&value)?;
        if !record::verify_signature(&value, &own)? || !record::verify_signature(&value, &owner)? {
            return Err(WeaveError::IssuerDeclaration(format!(
                "{key_id}: signature or owner co-signature does not verify"
            )));
        }
        out.push(IssuerDeclaration {
            key: BoundKey {
                role: BindingRole::Issuer,
                wr_key_id: key_id,
                identity_id,
            },
            value,
            bytes,
        });
    }
    Ok(out)
}

fn declared_key(declaration: &Value) -> Result<WrPublicKey, WeaveError> {
    record::declared_key(declaration).ok_or_else(|| {
        WeaveError::IssuerDeclaration(
            "a declaration without an Ed25519 public key that fits its key id".into(),
        )
    })
}

/// Check one carried record: its bytes must carry the digest the intake index records, and it
/// must be a public `weave.grant` or `weave.key.declared`. Personal records (for example the
/// Axioweave evidence) are refused even when asked for (ADR 0007).
fn check_carried(carried: &CarriedRecord) -> Result<Value, WeaveError> {
    let value: Value =
        serde_json::from_slice(&carried.bytes).map_err(|_| WeaveError::CarryDigestMismatch {
            digest: carried.digest.clone(),
            actual: "not JSON".to_owned(),
        })?;
    let actual = wr::record_digest(&value)?;
    if actual != carried.digest {
        return Err(WeaveError::CarryDigestMismatch {
            digest: carried.digest.clone(),
            actual,
        });
    }
    let kind = value.get("kind").and_then(Value::as_str).unwrap_or("");
    if kind != "weave.grant" && kind != crate::KIND_KEY_DECLARED {
        return Err(WeaveError::CarryRefused(format!(
            "{}: kind `{kind}` is never carried",
            carried.digest
        )));
    }
    match value
        .get("labels")
        .and_then(|labels| labels.get("sensitivity"))
    {
        None => {}
        Some(Value::String(level)) if level == "public" => {}
        Some(other) => {
            return Err(WeaveError::CarryRefused(format!(
                "{}: sensitivity {other} is not public",
                carried.digest
            )));
        }
    }
    Ok(value)
}

/// One key id, one declaration; one (origin, id), one byte string (pitfall 19, ADR 0007). Seeded
/// with the declarations the export writes itself, then fed every carried record in order.
struct CarriedUnique {
    by_digest: BTreeMap<String, Option<Vec<u8>>>,
    by_id: BTreeMap<(String, String, String), String>,
    by_key: BTreeMap<String, String>,
}

impl CarriedUnique {
    fn new(own: &[Value]) -> Result<Self, WeaveError> {
        let mut unique = Self {
            by_digest: Default::default(),
            by_id: Default::default(),
            by_key: Default::default(),
        };
        for value in own {
            let digest = wr::record_digest(value)?;
            unique.note(value, &digest, None)?;
        }
        Ok(unique)
    }

    fn note(
        &mut self,
        value: &Value,
        digest: &str,
        bytes: Option<&[u8]>,
    ) -> Result<(), WeaveError> {
        let text = |pointer: &str| {
            value
                .pointer(pointer)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        let id = (
            text("/origin/project"),
            text("/origin/instance"),
            text("/id"),
        );
        if let Some(other) = self.by_id.insert(id.clone(), digest.to_owned()) {
            return Err(WeaveError::CarryRefused(format!(
                "{}/{} {}: two different records would be exported ({other} and {digest})",
                id.0, id.1, id.2
            )));
        }
        if text("/kind") == crate::KIND_KEY_DECLARED
            && let Some(other) = self.by_key.insert(text("/body/key"), digest.to_owned())
        {
            return Err(WeaveError::CarryRefused(format!(
                "{}: two different declarations would be exported ({other} and {digest}); one key id, one declaration",
                text("/body/key")
            )));
        }
        self.by_digest
            .insert(digest.to_owned(), bytes.map(<[u8]>::to_vec));
        Ok(())
    }

    /// `Ok(true)`: carry it; `Ok(false)`: the same bytes are already in the export.
    fn admit(&mut self, carried: &CarriedRecord, value: &Value) -> Result<bool, WeaveError> {
        if let Some(seen) = self.by_digest.get(&carried.digest) {
            return match seen {
                Some(bytes) if *bytes == carried.bytes => Ok(false),
                _ => Err(WeaveError::CarryRefused(format!(
                    "{}: carried with bytes other than the copy already in this export",
                    carried.digest
                ))),
            };
        }
        self.note(value, &carried.digest, Some(&carried.bytes))?;
        Ok(true)
    }
}

fn read_device_declaration(device: &Device) -> Result<(Value, String), WeaveError> {
    let path = device.data_dir().join(crate::DEVICE_DECLARATION_PATH);
    if !path.exists() {
        return Err(WeaveError::MissingDeviceDeclaration(path));
    }
    let bytes = fs::read(&path)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let expected = device.wr_key_id();
    let declared = value
        .get("body")
        .and_then(|body| body.get("key"))
        .and_then(Value::as_str);
    if declared != Some(expected.as_str())
        || value
            .get("actor")
            .and_then(|actor| actor.get("key"))
            .and_then(Value::as_str)
            != Some(expected.as_str())
    {
        return Err(WeaveError::DeviceDeclarationMismatch);
    }
    Ok((value, expected))
}

fn verify_declaration_pair(
    declaration: &Value,
    owner_declaration: &Value,
    device: &Device,
) -> Result<(), WeaveError> {
    let owner = record::declared_key(owner_declaration);
    let own = record::declared_key(declaration)
        .filter(|key| *key.as_bytes() == device.wr_public_key_bytes());
    let (Some(owner), Some(own)) = (owner, own) else {
        return Err(WeaveError::DeviceDeclarationMismatch);
    };
    let owner_ok = record::verify_signature(owner_declaration, &owner)?;
    let device_ok = record::verify_signature(declaration, &own)?;
    let cosigned = record::verify_signature(declaration, &owner)?;
    if !owner_ok || !device_ok || !cosigned {
        return Err(WeaveError::DeviceDeclarationMismatch);
    }
    Ok(())
}

fn read_owner_declaration(data_dir: &Path) -> Result<Value, WeaveError> {
    let path = data_dir.join(crate::OWNER_DECLARATION_COPY_PATH);
    if !path.exists() {
        return Err(WeaveError::Container(
            "owner declaration copy is missing; rerun `kw weave owner cosign`".to_owned(),
        ));
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

/// The sidecar for these keys: their stored bindings that are current, byte for byte, and the
/// identity records to verify them. The first key is the device's own and must have one.
fn encode_sidecar(device: &Device, keys: &[BoundKey]) -> Result<Vec<u8>, WeaveError> {
    let refused = |error: ContractError| WeaveError::Sidecar(error.to_string());
    let conn = device.storage().connection();
    let mut bindings = Vec::new();
    let mut identities = BTreeSet::new();
    for (index, key) in keys.iter().enumerate() {
        let before = bindings.len();
        for text in device
            .interop_bindings(&key.identity_id)
            .map_err(|error| WeaveError::Kernel(error.to_string()))?
        {
            let binding = InteropKeyBinding::parse(text.as_bytes()).map_err(refused)?;
            if binding.role == key.role && binding.wr_key_id == key.wr_key_id {
                bindings.push(binding);
            }
        }
        if bindings.len() > before {
            identities.insert(&key.identity_id);
        } else if index == 0 {
            return Err(WeaveError::Sidecar(format!(
                "{} has no current binding to {}",
                key.wr_key_id, key.identity_id
            )));
        }
    }
    let mut records: Vec<IdentityRecord> = Vec::new();
    for id in identities {
        let chain =
            kw_storage::load_identity_chain(conn, &IdentityId::parse(id).map_err(refused)?)?;
        let head = chain.state().and_then(|state| state.head);
        for checked in head.iter().flat_map(|head| chain.path_to(head)) {
            records.push(checked.record().clone());
        }
    }
    BindingSidecar::encode(&bindings, &records).map_err(refused)
}

/// Refuse a file at `path` that is not exactly this sidecar (`KWW-1003`).
/// `true` if it is there already.
fn check_existing(path: &Path, bytes: &[u8]) -> Result<bool, WeaveError> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(meta) if meta.is_file() && meta.len() == bytes.len() as u64 => {
            if fs::read(path)? == bytes {
                Ok(true)
            } else {
                Err(WeaveError::OutputExists(path.to_path_buf()))
            }
        }
        Ok(_) => Err(WeaveError::OutputExists(path.to_path_buf())),
    }
}

/// Write the sidecar durably under its name. The export lock keeps other exports away.
fn write_sidecar(
    path: &Path,
    bytes: &[u8],
    before_publish: impl FnOnce(),
) -> Result<(), WeaveError> {
    let parent = path.parent().unwrap_or(Path::new(""));
    if !check_existing(path, bytes)? {
        let temp = temp_path(path);
        // What an interrupted export left.
        let _ = fs::remove_file(&temp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        before_publish();
        fs::rename(&temp, path)?;
    }
    // Also for a file that was there: its name may not be durable yet.
    fs::File::open(path)?.sync_all()?;
    Ok(files::sync_dir(parent)?)
}
