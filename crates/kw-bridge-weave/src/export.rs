// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Build and write L0 `weave-record/1` containers from a live Koinoweave device.

use crate::container::{
    ContainerInfo, ContainerRecord, prepare_container_with_raw, write_prepared,
};
use crate::error::WeaveError;
use crate::record::{self, RecordSpec};
use crate::sidecar::{self, BoundKey};
use crate::wr;
use kw_contract::BindingRole;
use kw_crypto::weave::WrPublicKey;
use kw_kernel::Device;
use kw_storage::files;
use kw_storage::rows::{
    WeaveExportState, list_capabilities, list_events, list_receipts, weave_export_history_count,
    weave_export_history_last_digest, weave_export_state_get, weave_export_state_list,
    weave_salt_get,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Which records are included in a container set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExportScope {
    /// All receipts, all ledger events, and every capability (full-chain audit).
    #[default]
    Ledger,
    /// Receipts and only the capabilities those receipts reference (minimal disclosure).
    Receipts,
}

impl ExportScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ledger => "ledger",
            Self::Receipts => "receipts",
        }
    }
}

/// Receivers refuse containers above 64 MiB; the rest is room for manifests and names.
pub const MAX_RECORD_BYTES_PER_CONTAINER: usize = 48 * 1024 * 1024;

/// Options for a single export.
#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub scope: ExportScope,
    /// Test/limit hook: split into chained containers at this many records.
    pub max_records_per_container: usize,
    /// Test/limit hook: a container is also closed before its record files exceed this size,
    /// at most [`MAX_RECORD_BYTES_PER_CONTAINER`].
    pub max_record_bytes_per_container: usize,
    /// Explicitly start a new chain even when the database has export history.
    pub new_chain: bool,
    /// Test-only hook for the `local-only` refusal path.
    #[cfg(feature = "test-hooks")]
    pub test_local_only: bool,
    /// `--carry-received` (J2b, ADR 0007): received records carried verbatim. Empty = off.
    pub carry_received: Vec<CarriedRecord>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            scope: ExportScope::Ledger,
            max_records_per_container: 5000,
            max_record_bytes_per_container: MAX_RECORD_BYTES_PER_CONTAINER,
            new_chain: false,
            #[cfg(feature = "test-hooks")]
            test_local_only: false,
            carry_received: Vec::new(),
        }
    }
}

/// One received record to carry verbatim (`--carry-received`, ADR 0007). The bytes come from
/// the intake store, which has checked them against its content-addressed original; the
/// exporter checks again that they carry `digest` and refuses anything that is not a public
/// `weave.grant` or `weave.key.declared`.
#[derive(Clone, Debug)]
pub struct CarriedRecord {
    /// `sha256:<hex>` record digest from the intake index.
    pub digest: String,
    /// The exact stored record file bytes.
    pub bytes: Vec<u8>,
    /// Content digests of the derived capabilities this record supports. The record is carried
    /// only when one of them is in the exported set.
    pub capability_digests: Vec<String>,
}

/// The `derived_from` reference of a capability derived from a received grant (ADR 0007), or
/// `None` for every other capability (whose bytes are unchanged from J1a).
fn derived_from_ref(device: &Device, capability_digest: &str) -> Result<Option<Value>, WeaveError> {
    let conn = device.storage().connection();
    let mut statement = conn
        .prepare(
            "SELECT grant_origin_project, grant_origin_instance, grant_id, grant_digest \
             FROM weave_grant_derivations WHERE capability_digest = ?1",
        )
        .map_err(|e| WeaveError::Storage(e.to_string()))?;
    let mut rows = statement
        .query([capability_digest])
        .map_err(|e| WeaveError::Storage(e.to_string()))?;
    let Some(row) = rows
        .next()
        .map_err(|e| WeaveError::Storage(e.to_string()))?
    else {
        return Ok(None);
    };
    let get = |index: usize| -> Result<String, WeaveError> {
        row.get::<_, String>(index)
            .map_err(|e| WeaveError::Storage(e.to_string()))
    };
    Ok(Some(json!({
        "rel": "derived_from",
        "ref": {
            "origin": {"project": get(0)?, "instance": get(1)?},
            "id": get(2)?,
            "kind": "weave.grant",
            "digest": get(3)?,
        }
    })))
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

/// Summary of a successful export.
#[derive(Clone, Debug)]
pub struct ExportSummary {
    pub path: PathBuf,
    pub containers: Vec<PathBuf>,
    pub manifest_digest: String,
    pub previous_manifest_digest: Option<String>,
    pub receipts: usize,
    pub capabilities: usize,
    pub events: usize,
    pub records: usize,
    pub new_chain: bool,
    pub previous_chain_tip: Option<String>,
}

#[derive(Clone, Debug)]
struct Target {
    instance: String,
    id: String,
    digest: String,
    kind: String,
}

impl Target {
    fn reference(&self) -> Value {
        json!({
            "origin": {"project": crate::PROJECT, "instance": self.instance},
            "id": self.id,
            "digest": self.digest,
            "kind": self.kind,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_project(
    kind: &str,
    id: &str,
    instance: &str,
    recorded_at: &str,
    occurred_at: Option<&str>,
    body: Value,
    refs: Vec<Value>,
    salt: &str,
) -> Result<Value, WeaveError> {
    let mut spec = RecordSpec::project(kind, id, instance, instance, "proposed", recorded_at, body);
    spec.occurred_at = occurred_at.map(str::to_owned);
    spec.refs = refs;
    spec.labels = Some(json!({"sensitivity": "personal"}));
    spec.salt = Some(salt.to_owned());
    record::build(&spec)
}

fn salt_for(
    device: &mut Device,
    origin_instance: &str,
    kind: &str,
    id: &str,
) -> Result<String, WeaveError> {
    {
        let conn = device.storage().connection();
        if let Some(salt) = weave_salt_get(conn, origin_instance, kind, id)
            .map_err(|e| WeaveError::Storage(e.to_string()))?
        {
            return Ok(salt);
        }
    }
    let mut raw = [0u8; 16];
    kw_crypto::rng::fill(&mut raw)?;
    let salt = wr::b64_encode(&raw);
    device
        .weave_salt_put(origin_instance, kind, id, &salt)
        .map_err(|e| WeaveError::Kernel(e.to_string()))?;
    Ok(salt)
}

fn opaque_id_for(
    device: &mut Device,
    origin_instance: &str,
    kind: &str,
    id: &str,
) -> Result<String, WeaveError> {
    if let Some(opaque) = device
        .weave_opaque_id(origin_instance, kind, id)
        .map_err(|e| WeaveError::Kernel(e.to_string()))?
    {
        return Ok(opaque);
    }
    let mut raw = [0u8; 16];
    kw_crypto::rng::fill(&mut raw)?;
    let opaque = hex::encode(raw);
    device
        .weave_opaque_id_put(origin_instance, kind, id, &opaque)
        .map_err(|e| WeaveError::Kernel(e.to_string()))?;
    Ok(opaque)
}

/// The record id of every capability and receipt, by content digest. An id must name one record of
/// this origin, but `envelope_id` is chosen by the issuer and `receipt_id` by the executor, so two
/// of them can be equal. The first in the ledger has it; every later one gets an opaque id. The
/// ledger only grows, so an id never changes.
fn record_ids(
    device: &mut Device,
    instance: &str,
    events: &[kw_ledger::EventRecord],
    own_ids: &BTreeMap<&str, (&str, &str)>,
) -> Result<BTreeMap<String, String>, WeaveError> {
    let mut used = BTreeSet::new();
    let mut ids = BTreeMap::new();
    for event in events {
        let member = match event.kind.as_str() {
            "capability_admitted" | "capability_quarantined" => "content_digest",
            "delivery_committed" | "receipt_ingested" => "receipt_digest",
            _ => continue,
        };
        let payload: Value = serde_json::from_str(&event.payload_json)?;
        let digest = payload[member].as_str().unwrap_or_default();
        let (kind, own_id) = own_ids.get(digest).ok_or_else(|| {
            WeaveError::Container(format!("{digest} is in the ledger but not stored"))
        })?;
        let id = if used.insert(own_id.to_string()) {
            own_id.to_string()
        } else {
            opaque_id_for(device, instance, kind, digest)?
        };
        ids.insert(digest.to_owned(), id);
    }
    Ok(ids)
}

fn record_id<'a>(ids: &'a BTreeMap<String, String>, digest: &str) -> Result<&'a str, WeaveError> {
    ids.get(digest)
        .map(String::as_str)
        .ok_or_else(|| WeaveError::Container(format!("{digest} is stored but not in the ledger")))
}

fn body_from_canonical(canonical_json: &str) -> Result<Value, WeaveError> {
    let value: Value = serde_json::from_str(canonical_json)?;
    let canonical = wr::canonical(&value)?;
    if canonical == canonical_json {
        Ok(value)
    } else {
        Err(WeaveError::Canonical(format!(
            "KW-CJ body does not round-trip through WR-CJ: {canonical_json}"
        )))
    }
}

fn event_body(event: &kw_ledger::EventRecord) -> Value {
    json!({
        "seq": event.seq,
        "event_id": event.event_id,
        "prev_hash": event.prev_hash,
        "event_hash": event.hash,
        "ledger_kind": event.kind,
        "payload_json": event.payload_json,
        "created_at_unix": event.created_at_unix,
    })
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

fn manifest_digest_at_path(path: &Path) -> Result<Option<String>, WeaveError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = if path.is_dir() {
        fs::read(path.join("manifest.json"))?
    } else if path.extension().and_then(|v| v.to_str()) == Some("zip") {
        match read_zip_entry(path, "manifest.json")? {
            Some(bytes) => bytes,
            None => return Ok(None),
        }
    } else {
        fs::read(path)?
    };
    let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    Ok(Some(wr::manifest_digest(body)))
}

fn read_zip_entry(path: &Path, wanted: &str) -> Result<Option<Vec<u8>>, WeaveError> {
    let bytes = fs::read(path)?;
    let mut cursor = 0usize;
    while cursor + 30 <= bytes.len() {
        if bytes[cursor..cursor + 4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(WeaveError::Container(format!(
                "zip local header missing in {}",
                path.display()
            )));
        }
        let method = u16::from_le_bytes([bytes[cursor + 8], bytes[cursor + 9]]);
        let compressed = u32::from_le_bytes([
            bytes[cursor + 18],
            bytes[cursor + 19],
            bytes[cursor + 20],
            bytes[cursor + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[cursor + 26], bytes[cursor + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
        let name_start = cursor + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start + compressed > bytes.len() {
            return Err(WeaveError::Container("truncated zip entry".to_owned()));
        }
        let name = std::str::from_utf8(&bytes[name_start..name_start + name_len])
            .map_err(|_| WeaveError::Container("zip entry name is not UTF-8".to_owned()))?;
        if name == wanted {
            if method != 0 {
                return Err(WeaveError::Container(
                    "compressed zip entries are unsupported".to_owned(),
                ));
            }
            return Ok(Some(bytes[data_start..data_start + compressed].to_vec()));
        }
        cursor = data_start + compressed;
    }
    Ok(None)
}

#[cfg(feature = "test-hooks")]
fn hook(point: &str) {
    if std::env::var("KWHOOK").ok().as_deref() == Some(point) {
        use std::io::Write as _;
        eprintln!("HOOK {point}");
        let _ = std::io::stderr().flush();
        std::thread::sleep(std::time::Duration::from_secs(30));
    }
}

#[cfg(not(feature = "test-hooks"))]
fn hook(_point: &str) {}

fn lock_export(data_dir: &Path) -> Result<ExportLock, WeaveError> {
    let dir = data_dir.join("weave");
    fs::create_dir_all(&dir)?;
    let path = dir.join("export.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(WeaveError::ExportBusy);
    }
    Ok(ExportLock { file })
}

struct ExportLock {
    file: fs::File,
}

impl Drop for ExportLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn recover_pending(device: &mut Device, state: &mut WeaveExportState) -> Result<(), WeaveError> {
    let Some(pending_path) = state.pending_path.clone() else {
        return Ok(());
    };
    if let Some(temp) = state.pending_temp_path.clone() {
        let temp_path = Path::new(&temp);
        if temp_path.exists() {
            let _ = fs::remove_file(temp_path);
            let _ = fs::remove_dir_all(temp_path);
            state.pending_manifest_digest = None;
            state.pending_manifest_canonical = None;
            state.pending_path = None;
            state.pending_temp_path = None;
            put_state(device, state)?;
            return Ok(());
        }
    }
    let pending_digest = state.pending_manifest_digest.clone().unwrap_or_default();
    match manifest_digest_at_path(Path::new(&pending_path))? {
        Some(digest) if digest == pending_digest => {
            state.last_manifest_digest = pending_digest;
            state.last_manifest_canonical =
                state.pending_manifest_canonical.clone().unwrap_or_default();
            state.pending_manifest_digest = None;
            state.pending_manifest_canonical = None;
            state.pending_path = None;
            state.pending_temp_path = None;
            state.history_count += 1;
            let state_clone = state.clone();
            device
                .weave_chain_append(
                    &state_clone.origin_instance,
                    &state_clone.scope,
                    state_clone.epoch,
                    state_clone.history_count,
                    &state_clone.last_manifest_digest,
                    &state_clone.last_manifest_canonical,
                    info_created_unix(),
                    &state_clone,
                )
                .map_err(|e| WeaveError::Kernel(e.to_string()))?;
        }
        Some(actual) => {
            return Err(WeaveError::PendingMismatch {
                path: pending_path,
                expected: pending_digest,
                actual,
            });
        }
        None => {
            if let Some(temp) = state.pending_temp_path.clone() {
                let _ = fs::remove_file(&temp);
                let _ = fs::remove_dir_all(&temp);
            }
            state.pending_manifest_digest = None;
            state.pending_manifest_canonical = None;
            state.pending_path = None;
            state.pending_temp_path = None;
            put_state(device, state)?;
        }
    }
    Ok(())
}

fn put_state(device: &mut Device, state: &WeaveExportState) -> Result<(), WeaveError> {
    let state = state.clone();
    device
        .weave_chain_put(&state)
        .map_err(|e| WeaveError::Kernel(e.to_string()))
}

fn final_path(out: &Path, index: usize, total: usize) -> PathBuf {
    if total == 1 {
        return out.to_path_buf();
    }
    let stem = out
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("container");
    let name = if out.extension().and_then(|v| v.to_str()) == Some("zip") {
        format!("{stem}-{index}.zip")
    } else {
        format!("{stem}-{index}")
    };
    out.with_file_name(name)
}

pub(crate) fn temp_path(final_path: &Path) -> PathBuf {
    let name = final_path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("container");
    final_path.with_file_name(format!(".{name}.partial"))
}

fn recover_all_pending(device: &mut Device, origin: &str) -> Result<(), WeaveError> {
    let states = weave_export_state_list(device.storage().connection(), origin)
        .map_err(|e| WeaveError::Storage(e.to_string()))?;
    for mut state in states {
        if let Some(temp) = state.pending_temp_path.clone() {
            let path = Path::new(&temp);
            if path.exists() {
                let _ = fs::remove_file(path);
                let _ = fs::remove_dir_all(path);
                state.pending_manifest_digest = None;
                state.pending_manifest_canonical = None;
                state.pending_path = None;
                state.pending_temp_path = None;
                put_state(device, &state)?;
            }
        }
    }
    Ok(())
}

fn clean_stale_temps(out: &Path) {
    let Some(parent) = out.parent() else { return };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".kw-weave-") && name.ends_with(".partial") {
            let path = entry.path();
            let _ = fs::remove_file(&path);
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_one(
    device: &mut Device,
    state: &mut WeaveExportState,
    out: &Path,
    index: usize,
    total: usize,
    values: Vec<Value>,
    origin: &str,
    scope: &str,
    recorded_at: &str,
    raw: &BTreeMap<String, Vec<u8>>,
    bindings: &[u8],
) -> Result<ContainerInfo, WeaveError> {
    let mut records = Vec::new();
    for value in values {
        let digest = wr::record_digest(&value)?;
        records.push(ContainerRecord { digest, value });
    }
    records.sort_by(|a, b| a.digest.cmp(&b.digest));
    records.dedup_by(|a, b| a.digest == b.digest);
    let final_path = final_path(out, index, total);
    let temp = temp_path(&final_path);
    if temp.exists() {
        let _ = fs::remove_dir_all(&temp);
        let _ = fs::remove_file(&temp);
    }
    let previous = if state.last_manifest_canonical.is_empty() {
        None
    } else {
        Some(state.last_manifest_canonical.as_bytes().to_vec())
    };
    let zip = final_path.extension().and_then(|v| v.to_str()) == Some("zip");
    let prepared = prepare_container_with_raw(
        &temp,
        origin,
        recorded_at,
        records,
        raw,
        previous,
        origin,
        &|digest| {
            device
                .sign_weave_manifest_digest(digest)
                .map_err(|e| WeaveError::Kernel(e.to_string()))
        },
        zip,
    )?;
    let info = prepared.info.clone();
    // L1: record pending (including the temp path) before writing the container.
    let mut pending = state.clone();
    pending.pending_manifest_digest = Some(info.manifest_digest.clone());
    pending.pending_manifest_canonical = Some(
        String::from_utf8(info.manifest_canonical.clone())
            .map_err(|e| WeaveError::Container(format!("manifest not UTF-8: {e}")))?,
    );
    pending.pending_path = Some(final_path.to_string_lossy().into_owned());
    pending.pending_temp_path = Some(temp.to_string_lossy().into_owned());
    put_state(device, &pending)?;
    hook("H0");
    write_prepared(&temp, &prepared, zip)?;
    hook("HT");
    if final_path.exists() {
        return Err(WeaveError::OutputExists(final_path));
    }
    // The container must not appear without its bindings.
    sidecar::write(&sidecar::path_of(&final_path), bindings, || hook("HP"))?;
    hook("HS");
    fs::rename(&temp, &final_path)?;
    files::sync_dir(final_path.parent().unwrap_or(Path::new("")))?;
    hook("HF");
    // Promote the pending state and append history in one transaction.
    state.last_manifest_digest = info.manifest_digest.clone();
    state.last_manifest_canonical = pending
        .pending_manifest_canonical
        .clone()
        .unwrap_or_default();
    state.pending_manifest_digest = None;
    state.pending_manifest_canonical = None;
    state.pending_path = None;
    state.pending_temp_path = None;
    state.history_count += 1;
    let origin = origin.to_owned();
    let digest = info.manifest_digest.clone();
    let canonical = state.last_manifest_canonical.clone();
    let seq = state.history_count;
    let epoch = state.epoch;
    let scope = scope.to_owned();
    let state_clone = state.clone();
    device
        .weave_chain_append(
            &origin,
            &scope,
            epoch,
            seq,
            &digest,
            &canonical,
            info_created_unix(),
            &state_clone,
        )
        .map_err(|e| WeaveError::Kernel(e.to_string()))?;
    hook("HC");
    Ok(info)
}

fn info_created_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn validate_state(device: &Device, state: &WeaveExportState) -> Result<(), WeaveError> {
    if state.last_manifest_digest.is_empty() {
        return Ok(());
    }
    let canonical = state.last_manifest_canonical.as_bytes();
    let digest = wr::manifest_digest(canonical);
    if digest != state.last_manifest_digest {
        return Err(WeaveError::StateMismatch);
    }
    let conn = device.storage().connection();
    let history_count =
        weave_export_history_count(conn, &state.origin_instance, &state.scope, state.epoch)
            .map_err(|e| WeaveError::Storage(e.to_string()))?;
    let last =
        weave_export_history_last_digest(conn, &state.origin_instance, &state.scope, state.epoch)
            .map_err(|e| WeaveError::Storage(e.to_string()))?;
    let max_epoch: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(epoch), 0) FROM weave_export_chain_history
             WHERE origin_instance = ?1 AND scope = ?2",
            [&state.origin_instance, &state.scope],
            |row| row.get(0),
        )
        .unwrap_or(0);
    if max_epoch > state.epoch {
        return Err(WeaveError::MissingExportState);
    }
    if history_count != state.history_count
        || last.as_deref() != Some(state.last_manifest_digest.as_str())
    {
        return Err(WeaveError::StateMismatch);
    }
    Ok(())
}

fn history_any(device: &Device, origin: &str, scope: &str) -> Result<i64, WeaveError> {
    let conn = device.storage().connection();
    Ok(conn
        .query_row(
            "SELECT COUNT(*) FROM weave_export_chain_history
             WHERE origin_instance = ?1 AND scope = ?2",
            [origin, scope],
            |row| row.get(0),
        )
        .unwrap_or(0))
}

fn last_history_digest(device: &Device, origin: &str, scope: &str) -> Option<String> {
    let conn = device.storage().connection();
    conn.query_row(
        "SELECT manifest_digest FROM weave_export_chain_history
         WHERE origin_instance = ?1 AND scope = ?2
         ORDER BY epoch DESC, seq DESC LIMIT 1",
        [origin, scope],
        |row| row.get(0),
    )
    .ok()
}

/// What is left in each container beside the records that every one carries.
struct Room {
    records: usize,
    /// `None` if those records alone are too large.
    bytes: Option<usize>,
}

/// Cut the records, whose files have these sizes, into containers. There is at least one.
fn split(values: Vec<Value>, sizes: &[usize], room: &Room) -> Result<Vec<Vec<Value>>, WeaveError> {
    let too_large = || {
        WeaveError::Limit(
            "the declarations and carried records leave no room in a container".to_owned(),
        )
    };
    let bytes = room.bytes.ok_or_else(too_large)?;
    let mut chunks = vec![Vec::new()];
    let mut used = 0;
    for (value, size) in values.into_iter().zip(sizes) {
        if *size > bytes {
            return Err(too_large());
        }
        let full = chunks
            .last()
            .is_some_and(|chunk| chunk.len() == room.records || used + size > bytes);
        if full {
            chunks.push(Vec::new());
            used = 0;
        }
        used += size;
        if let Some(chunk) = chunks.last_mut() {
            chunk.push(value);
        }
    }
    Ok(chunks)
}

fn largest_field(value: &Value, path: &str) -> (String, usize) {
    match value {
        Value::String(text) => (path.to_owned(), text.len()),
        Value::Array(items) => {
            let mut best = (path.to_owned(), 0usize);
            for (index, item) in items.iter().enumerate() {
                let candidate = largest_field(item, &format!("{path}[{index}]"));
                if candidate.1 > best.1 {
                    best = candidate;
                }
            }
            best
        }
        Value::Object(map) => {
            let mut best = (path.to_owned(), 0usize);
            for (key, item) in map {
                let candidate = largest_field(item, &format!("{path}.{key}"));
                if candidate.1 > best.1 {
                    best = candidate;
                }
            }
            best
        }
        _ => (path.to_owned(), 0),
    }
}

fn local_record_id(value: &Value) -> &str {
    for key in ["event_id", "envelope_id", "receipt_id"] {
        if let Some(id) = value["body"].get(key).and_then(Value::as_str) {
            return id;
        }
    }
    value["id"].as_str().unwrap_or("<unknown>")
}

/// Export the current Koinoweave state.
pub fn export_container(
    device: &mut Device,
    out: &Path,
    options: &ExportOptions,
) -> Result<ExportSummary, WeaveError> {
    if out.exists() {
        return Err(WeaveError::OutputExists(out.to_path_buf()));
    }
    let replay = device
        .verify_replay()
        .map_err(|error| WeaveError::Kernel(error.to_string()))?;
    if !replay.chain_ok || !replay.projections_match {
        return Err(WeaveError::Container(
            "refusing to export: local replay verification failed".to_owned(),
        ));
    }
    let _lock = lock_export(device.data_dir())?;
    hook("HL");
    let (declaration, device_key_id) = read_device_declaration(device)?;
    recover_all_pending(device, &device_key_id)?;
    clean_stale_temps(out);
    let owner_declaration = read_owner_declaration(device.data_dir())?;
    verify_declaration_pair(&declaration, &owner_declaration, device)?;
    let instance = device_key_id.clone();
    let conn = device.storage().connection();
    let receipts = list_receipts(conn).map_err(|e| WeaveError::Storage(e.to_string()))?;
    let capabilities = list_capabilities(conn).map_err(|e| WeaveError::Storage(e.to_string()))?;
    let events = list_events(conn).map_err(|e| WeaveError::Storage(e.to_string()))?;

    let own_ids = capabilities
        .iter()
        .map(|row| {
            (
                &*row.content_digest,
                (crate::KIND_CAPABILITY, &*row.envelope_id),
            )
        })
        .chain(receipts.iter().map(|row| {
            (
                &*row.receipt_digest,
                (crate::KIND_RECEIPT, &*row.receipt_id),
            )
        }))
        .collect();
    let ids = record_ids(device, &instance, &events, &own_ids)?;

    let mut capability_records: Vec<(String, Value)> = Vec::new();
    let mut capability_targets: BTreeMap<String, Target> = BTreeMap::new();
    for row in &capabilities {
        let id = record_id(&ids, &row.content_digest)?;
        let salt = salt_for(device, &instance, crate::KIND_CAPABILITY, id)?;
        let body = body_from_canonical(&row.canonical_json)?;
        let value = build_project(
            crate::KIND_CAPABILITY,
            id,
            &instance,
            &wr::ts_from_unix(row.imported_at_unix)?,
            None,
            body,
            derived_from_ref(device, &row.content_digest)?
                .into_iter()
                .collect(),
            &salt,
        )?;
        let digest = wr::record_digest(&value)?;
        capability_targets.insert(
            row.content_digest.clone(),
            Target {
                instance: instance.clone(),
                id: id.to_owned(),
                digest,
                kind: crate::KIND_CAPABILITY.to_owned(),
            },
        );
        capability_records.push((row.content_digest.clone(), value));
    }

    let mut event_records = Vec::new();
    let mut event_targets: BTreeMap<String, Target> = BTreeMap::new();
    {
        for event in &events {
            let salt = salt_for(device, &instance, crate::KIND_LEDGER_EVENT, &event.event_id)?;
            let opaque =
                opaque_id_for(device, &instance, crate::KIND_LEDGER_EVENT, &event.event_id)?;
            let value = build_project(
                crate::KIND_LEDGER_EVENT,
                &opaque,
                &instance,
                &wr::ts_from_unix(event.created_at_unix)?,
                None,
                event_body(event),
                Vec::new(),
                &salt,
            )?;
            let digest = wr::record_digest(&value)?;
            event_targets.insert(
                event.hash.clone(),
                Target {
                    instance: instance.clone(),
                    id: opaque.clone(),
                    digest,
                    kind: crate::KIND_LEDGER_EVENT.to_owned(),
                },
            );
            event_records.push(value);
        }
    }

    let referenced_capabilities: BTreeSet<String> = receipts
        .iter()
        .filter_map(|row| {
            let value: Value = serde_json::from_str(&row.canonical_json).ok()?;
            value
                .get("source_capability_digest")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();

    let mut receipt_records = Vec::new();
    for row in &receipts {
        let id = record_id(&ids, &row.receipt_digest)?;
        let salt = salt_for(device, &instance, crate::KIND_RECEIPT, id)?;
        let body = body_from_canonical(&row.canonical_json)?;
        let source = body
            .get("source_capability_digest")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut refs = Vec::new();
        if let Some(target) = capability_targets.get(source) {
            refs.push(json!({"rel": "receipt_of", "ref": target.reference()}));
        }
        if let Some(parents) = body
            .get("causality")
            .and_then(|causality| causality.get("parent_event_digests"))
            .and_then(Value::as_array)
        {
            for parent in parents {
                let Some(parent) = parent.as_str() else {
                    continue;
                };
                let Some(target) = event_targets.get(parent) else {
                    continue;
                };
                refs.push(json!({"rel": "derived_from", "ref": target.reference()}));
            }
        }
        refs.sort_by(|a, b| {
            let ka = (a["rel"].as_str(), a["ref"]["digest"].as_str());
            let kb = (b["rel"].as_str(), b["ref"]["digest"].as_str());
            ka.cmp(&kb)
        });
        refs.dedup_by(|a, b| a["rel"] == b["rel"] && a["ref"] == b["ref"]);
        let value = build_project(
            crate::KIND_RECEIPT,
            id,
            &instance,
            &wr::ts_from_unix(row.received_at_unix)?,
            Some(&wr::ts_from_unix(row.executed_at_unix)?),
            body,
            refs,
            &salt,
        )?;
        receipt_records.push(value);
    }

    let mut values = Vec::new();
    capability_records.retain(|(digest, _)| {
        options.scope == ExportScope::Ledger || referenced_capabilities.contains(digest)
    });
    let (exported, capability_values): (BTreeSet<String>, Vec<Value>) =
        capability_records.into_iter().unzip();
    values.extend(capability_values);
    values.extend(receipt_records);
    if options.scope == ExportScope::Ledger {
        values.extend(event_records);
    }
    let mut declarations = vec![owner_declaration.clone(), declaration];
    // J2b (ADR 0007): verbatim bytes for the ingested issuer declaration and carried records.
    let mut raw: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut bound = vec![BoundKey {
        role: BindingRole::Device,
        wr_key_id: instance.clone(),
        identity_id: device.identity_id().to_owned(),
    }];
    for issuer in issuer_declarations(device, &owner_declaration)? {
        raw.insert(wr::record_digest(&issuer.value)?, issuer.bytes);
        declarations.push(issuer.value);
        bound.push(issuer.key);
    }
    let bindings = sidecar::encode(device, &bound)?;
    if !options.carry_received.is_empty() {
        let mut carried_any = false;
        let mut unique = CarriedUnique::new(&declarations)?;
        for carried in &options.carry_received {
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
            raw.insert(carried.digest.clone(), carried.bytes.clone());
            declarations.push(value);
        }
        if !carried_any {
            return Err(WeaveError::CarryRefused(
                "--carry-received: no capability derived from a received grant is in this export"
                    .to_owned(),
            ));
        }
    }

    #[cfg(feature = "test-hooks")]
    if options.test_local_only
        && let Some(first) = values
            .iter_mut()
            .find(|value| value.get("kind").and_then(Value::as_str) == Some(crate::KIND_RECEIPT))
    {
        first["labels"] = json!({"sensitivity": "local-only"});
        first["salt"] = json!(wr::b64_encode(&[7u8; 16]));
    }
    for value in &values {
        if value
            .get("labels")
            .and_then(|labels| labels.get("sensitivity"))
            .and_then(Value::as_str)
            == Some("local-only")
        {
            return Err(WeaveError::LocalOnlyExported);
        }
    }

    // L4: precheck every record before publishing any container.
    let mut sizes = Vec::with_capacity(values.len());
    for value in &values {
        let bytes = crate::container::canonical_record_file(value)?;
        sizes.push(bytes.len());
        if bytes.len() > crate::container::MAX_RECORD_BYTES {
            let (field, field_len) = largest_field(&value["body"], "body");
            return Err(WeaveError::Limit(format!(
                "record kind {} id {} (local id {}): field `{}` is {} bytes (record {} bytes), exceeds {}",
                value["kind"],
                value["id"],
                local_record_id(value),
                field,
                field_len,
                bytes.len(),
                crate::container::MAX_RECORD_BYTES
            )));
        }
    }

    let max = options
        .max_records_per_container
        .clamp(1, crate::container::MAX_RECORDS_PER_MANIFEST);
    let max_bytes = options
        .max_record_bytes_per_container
        .min(MAX_RECORD_BYTES_PER_CONTAINER);
    let declaration_bytes: usize = declarations
        .iter()
        .map(|value| match raw.get(&wr::record_digest(value)?) {
            Some(bytes) => Ok(bytes.len()),
            None => Ok(crate::container::canonical_record_file(value)?.len()),
        })
        .sum::<Result<_, WeaveError>>()?;
    let room = Room {
        records: max.saturating_sub(declarations.len()).max(1),
        bytes: max_bytes.checked_sub(declaration_bytes),
    };
    let mut chunks = split(values, &sizes, &room)?;
    for chunk in &mut chunks {
        chunk.extend(declarations.clone());
    }
    let total = chunks.len();
    // Preflight every final and temp path before writing anything (K6).
    for index in 1..=total {
        let final_path = final_path(out, index, total);
        if final_path.exists() {
            return Err(WeaveError::OutputExists(final_path));
        }
        sidecar::check_existing(&sidecar::path_of(&final_path), &bindings)?;
        let temp = temp_path(&final_path);
        let _ = fs::remove_file(&temp);
        let _ = fs::remove_dir_all(&temp);
    }

    // Each scope has its own chain. --new-chain starts a new epoch and keeps history.
    let scope = options.scope.as_str();
    let mut state = {
        let conn = device.storage().connection();
        weave_export_state_get(conn, &instance, scope)
            .map_err(|e| WeaveError::Storage(e.to_string()))?
    };
    let had_history = history_any(device, &instance, scope)?;
    let existing_tip = state
        .as_ref()
        .map(|state| state.last_manifest_digest.clone())
        .filter(|d| !d.is_empty())
        .or_else(|| last_history_digest(device, &instance, scope));
    if options.new_chain {
        let epoch = device
            .weave_chain_new_epoch(&instance, scope)
            .map_err(|e| WeaveError::Kernel(e.to_string()))?;
        state = Some(WeaveExportState {
            origin_instance: instance.clone(),
            scope: scope.to_owned(),
            epoch,
            last_manifest_digest: String::new(),
            last_manifest_canonical: String::new(),
            pending_manifest_digest: None,
            pending_manifest_canonical: None,
            pending_path: None,
            pending_temp_path: None,
            history_count: 0,
        });
    } else if state.is_none() && had_history > 0 {
        return Err(WeaveError::MissingExportState);
    }
    let mut state = state.unwrap_or_else(|| WeaveExportState {
        origin_instance: instance.clone(),
        scope: scope.to_owned(),
        epoch: 1,
        last_manifest_digest: String::new(),
        last_manifest_canonical: String::new(),
        pending_manifest_digest: None,
        pending_manifest_canonical: None,
        pending_path: None,
        pending_temp_path: None,
        history_count: 0,
    });
    recover_pending(device, &mut state)?;
    validate_state(device, &state)?;

    let recorded_at = wr::ts_from_unix(device.clock().now_unix())?;
    let previous_digest = if state.last_manifest_digest.is_empty() {
        None
    } else {
        Some(state.last_manifest_digest.clone())
    };
    let mut paths = Vec::new();
    let mut first_info = None;
    let record_count = sizes.len() + declarations.len();
    for (index, chunk) in chunks.into_iter().enumerate() {
        let info = write_one(
            device,
            &mut state,
            out,
            index + 1,
            total,
            chunk,
            &instance,
            scope,
            &recorded_at,
            &raw,
            &bindings,
        )?;
        paths.push(final_path(out, index + 1, total));
        if first_info.is_none() {
            first_info = Some(info);
        }
    }
    let info = first_info.ok_or_else(|| WeaveError::Container("no records exported".to_owned()))?;
    let _ = &instance;
    Ok(ExportSummary {
        path: paths.first().cloned().unwrap_or_else(|| out.to_path_buf()),
        containers: paths,
        manifest_digest: info.manifest_digest,
        previous_manifest_digest: previous_digest,
        receipts: receipts.len(),
        capabilities: values_capability_count(options, &referenced_capabilities, &capabilities),
        events: if options.scope == ExportScope::Ledger {
            events.len()
        } else {
            0
        },
        records: record_count,
        new_chain: options.new_chain,
        previous_chain_tip: if options.new_chain {
            existing_tip
        } else {
            None
        },
    })
}

fn values_capability_count(
    options: &ExportOptions,
    referenced: &BTreeSet<String>,
    capabilities: &[kw_storage::rows::CapabilityRow],
) -> usize {
    if options.scope == ExportScope::Ledger {
        capabilities.len()
    } else {
        referenced.len()
    }
}
