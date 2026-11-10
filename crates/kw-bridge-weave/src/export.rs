// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Build and write the L0 `weave-record/1` container from a live Koinoweave device.

use crate::container::{ContainerRecord, write_container};
use crate::error::WeaveError;
use crate::record::{self, RecordSpec};
use crate::wr;
use kw_kernel::Device;
use kw_storage::rows::{list_capabilities, list_events, list_receipts};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

/// Options for a single export.
#[derive(Clone, Debug, Default)]
pub struct ExportOptions {
    /// Test-only hook used by the J1a gate to prove `local-only` export refusal.
    pub test_local_only: bool,
}

/// Summary of a successful export.
#[derive(Clone, Debug)]
pub struct ExportSummary {
    pub path: PathBuf,
    pub manifest_digest: String,
    pub previous_manifest_digest: Option<String>,
    pub receipts: usize,
    pub capabilities: usize,
    pub events: usize,
    pub records: usize,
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

fn build_record(
    kind: &str,
    id: &str,
    instance: &str,
    actor_key: &str,
    recorded_at: &str,
    body: Value,
    refs: Vec<Value>,
) -> Result<Value, WeaveError> {
    let mut spec =
        RecordSpec::project(kind, id, instance, actor_key, "proposed", recorded_at, body);
    spec.refs = refs;
    spec.labels = Some(json!({"sensitivity": "internal"}));
    record::build(&spec)
}

fn body_from_canonical(canonical_json: &str) -> Result<Value, WeaveError> {
    let value: Value = serde_json::from_str(canonical_json)?;
    let canonical = wr::canonical(&value)?;
    if canonical == canonical_json {
        Ok(value)
    } else {
        // Conservative fallback required by J1a step 3: preserve the exact
        // source bytes as a string when the parsed object would re-serialise
        // differently.
        Ok(Value::String(canonical_json.to_owned()))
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

fn read_device_declaration(device: &Device) -> Result<(Value, String, Vec<u8>), WeaveError> {
    let path = device.data_dir().join(crate::DEVICE_DECLARATION_PATH);
    if !path.exists() {
        return Err(WeaveError::MissingDeviceDeclaration(path));
    }
    let bytes = fs::read(&path)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let device_public = device.device_public_key_bytes();
    let expected = wr::key_id(&device_public);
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
    Ok((value, expected, bytes))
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

fn read_previous(data_dir: &Path) -> Result<Option<Vec<u8>>, WeaveError> {
    let path = data_dir.join(crate::EXPORT_STATE_PATH);
    if !path.exists() {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(&fs::read(path)?)?;
    let Some(canonical) = value.get("last_manifest_canonical").and_then(Value::as_str) else {
        return Err(WeaveError::Container(
            "export-state.json has no last_manifest_canonical".to_owned(),
        ));
    };
    Ok(Some(canonical.as_bytes().to_vec()))
}

fn write_previous(data_dir: &Path, manifest_canonical: &[u8]) -> Result<(), WeaveError> {
    let path = data_dir.join(crate::EXPORT_STATE_PATH);
    let parent = path
        .parent()
        .ok_or_else(|| WeaveError::Container("state path has no parent".to_owned()))?;
    fs::create_dir_all(parent)?;
    let digest = wr::manifest_digest(manifest_canonical);
    let state = json!({
        "format": "koinoweave-weave-export/1",
        "last_manifest_digest": digest,
        "last_manifest_canonical": String::from_utf8(manifest_canonical.to_vec())
            .map_err(|error| WeaveError::Container(format!("manifest is not UTF-8: {error}")))?,
    });
    let temp = path.with_extension("tmp");
    fs::write(&temp, serde_json::to_vec(&state)?)?;
    fs::rename(temp, path)?;
    Ok(())
}

/// Export the current Koinoweave state. The function refuses before writing any
/// bytes when the device declaration is absent, the local chain is broken, or a
/// record is marked `local-only`.
pub fn export_container(
    device: &Device,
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
    let (declaration, device_key_id, _declaration_bytes) = read_device_declaration(device)?;
    let owner_declaration = read_owner_declaration(device.data_dir())?;
    let conn = device.storage().connection();
    let receipts = list_receipts(conn).map_err(|error| WeaveError::Storage(error.to_string()))?;
    let capabilities =
        list_capabilities(conn).map_err(|error| WeaveError::Storage(error.to_string()))?;
    let events = list_events(conn).map_err(|error| WeaveError::Storage(error.to_string()))?;

    let instance = device_key_id.clone();
    let mut capability_records: Vec<(String, Value)> = Vec::new();
    let mut capability_targets: std::collections::BTreeMap<String, Target> =
        std::collections::BTreeMap::new();
    for row in &capabilities {
        let body = body_from_canonical(&row.canonical_json)?;
        let value = build_record(
            crate::KIND_CAPABILITY,
            &row.envelope_id,
            &instance,
            &instance,
            &wr::ts_from_unix(row.imported_at_unix)?,
            body,
            Vec::new(),
        )?;
        let digest = wr::record_digest(&value)?;
        capability_targets.insert(
            row.canonical_digest.clone(),
            Target {
                instance: instance.clone(),
                id: row.envelope_id.clone(),
                digest,
                kind: crate::KIND_CAPABILITY.to_owned(),
            },
        );
        capability_records.push((row.canonical_digest.clone(), value));
    }

    let mut event_records: Vec<Value> = Vec::new();
    let mut event_targets: std::collections::BTreeMap<String, Target> =
        std::collections::BTreeMap::new();
    for event in &events {
        let value = build_record(
            crate::KIND_LEDGER_EVENT,
            &event.event_id,
            &instance,
            &instance,
            &wr::ts_from_unix(event.created_at_unix)?,
            event_body(event),
            Vec::new(),
        )?;
        let digest = wr::record_digest(&value)?;
        event_targets.insert(
            event.hash.clone(),
            Target {
                instance: instance.clone(),
                id: event.event_id.clone(),
                digest,
                kind: crate::KIND_LEDGER_EVENT.to_owned(),
            },
        );
        event_records.push(value);
    }

    let referenced_capabilities: std::collections::BTreeSet<String> = receipts
        .iter()
        .filter_map(|row| {
            let value: Value = serde_json::from_str(&row.canonical_json).ok()?;
            value
                .get("source_capability_digest")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();

    let mut receipt_records: Vec<Value> = Vec::new();
    for row in &receipts {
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
        let value = build_record(
            crate::KIND_RECEIPT,
            &row.receipt_id,
            &instance,
            &instance,
            &wr::ts_from_unix(row.executed_at_unix)?,
            body,
            refs,
        )?;
        receipt_records.push(value);
    }

    let mut values = Vec::new();
    values.extend(
        capability_records
            .into_iter()
            .filter(|(digest, _)| referenced_capabilities.contains(digest))
            .map(|(_, value)| value),
    );
    values.extend(receipt_records);
    values.extend(event_records);
    values.push(owner_declaration);
    values.push(declaration);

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

    let mut records = Vec::new();
    for value in values {
        let digest = wr::record_digest(&value)?;
        records.push(ContainerRecord { digest, value });
    }
    records.sort_by(|a, b| a.digest.cmp(&b.digest));
    records.dedup_by(|a, b| a.digest == b.digest);

    let previous = read_previous(device.data_dir())?;
    let previous_digest = previous.as_deref().map(wr::manifest_digest);
    let recorded_at = wr::ts_from_unix(device.clock().now_unix())?;
    let info = write_container(
        out,
        &instance,
        &recorded_at,
        records,
        previous,
        &device_key_id,
        &|message| device.sign_device_message(message),
    )?;
    write_previous(device.data_dir(), &info.manifest_canonical)?;
    Ok(ExportSummary {
        path: info.path,
        manifest_digest: info.manifest_digest,
        previous_manifest_digest: previous_digest,
        receipts: receipts.len(),
        capabilities: referenced_capabilities.len(),
        events: events.len(),
        records: info.record_count,
    })
}
