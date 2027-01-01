// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Container files: writing a directory or a stored zip, and the manifest of the retired
//! `weave-record/1`, which only test builds can make.

use crate::error::WeaveError;
use crate::wr;

use serde_json::Value;
#[cfg(feature = "retired-weave-1-writer")]
use serde_json::json;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

/// Specification limits used by the exporter.
#[cfg(feature = "retired-weave-1-writer")]
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
#[cfg(feature = "retired-weave-1-writer")]
pub const MAX_RECORDS_PER_MANIFEST: usize = 100_000;
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
pub const MAX_CONTAINER_ENTRIES: usize = 200_000;

/// One record to place in a container.
#[derive(Clone, Debug)]
pub struct ContainerRecord {
    pub digest: String,
    pub value: Value,
}

/// Result of writing one container.
#[derive(Clone, Debug)]
pub struct ContainerInfo {
    pub path: PathBuf,
    pub manifest_digest: String,
    pub manifest_canonical: Vec<u8>,
    pub record_count: usize,
}

/// A container built in memory, with its manifest already signed.
pub struct PreparedContainer {
    pub files: Vec<(String, Vec<u8>)>,
    pub info: ContainerInfo,
}

#[cfg(feature = "retired-weave-1-writer")]
/// Write an L0 container. `previous_manifest` is the exact canonical manifest
/// bytes of the previous export (without trailing LF), or `None`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_container(
    out: &Path,
    origin_instance: &str,
    created_at: &str,
    records: Vec<ContainerRecord>,
    previous_manifest: Option<Vec<u8>>,
    signing_key_id: &str,
    sign: &dyn Fn(&str) -> Result<[u8; 64], WeaveError>,
    zip: bool,
) -> Result<PreparedContainer, WeaveError> {
    prepare_container_with_raw(
        out,
        origin_instance,
        created_at,
        records,
        &std::collections::BTreeMap::new(),
        previous_manifest,
        signing_key_id,
        sign,
        zip,
    )
}

#[cfg(feature = "retired-weave-1-writer")]
/// [`prepare_container`] with verbatim record files (J2b, ADR 0007): a record whose digest is a
/// key of `raw` is written with exactly those bytes instead of being re-serialised. The caller
/// has already checked that the bytes carry that digest (`--carry-received`, the ingested issuer
/// declaration).
#[allow(clippy::too_many_arguments)]
pub fn prepare_container_with_raw(
    out: &Path,
    origin_instance: &str,
    created_at: &str,
    mut records: Vec<ContainerRecord>,
    raw: &std::collections::BTreeMap<String, Vec<u8>>,
    previous_manifest: Option<Vec<u8>>,
    signing_key_id: &str,
    sign: &dyn Fn(&str) -> Result<[u8; 64], WeaveError>,
    zip: bool,
) -> Result<PreparedContainer, WeaveError> {
    let _ = zip;
    records.sort_by(|a, b| a.digest.cmp(&b.digest));
    records.dedup_by(|a, b| a.digest == b.digest);
    if records.len() > MAX_RECORDS_PER_MANIFEST {
        return Err(WeaveError::Limit(format!(
            "manifest record count {} exceeds {MAX_RECORDS_PER_MANIFEST}",
            records.len()
        )));
    }

    let mut previous_digest = None;
    if let Some(previous) = &previous_manifest {
        previous_digest = Some(Value::String(wr::manifest_digest(previous)));
    }
    let entries: Vec<Value> = records
        .iter()
        .map(|record| {
            json!({
                "digest": record.digest,
                "id": record.value["id"],
                "kind": record.value["kind"],
            })
        })
        .collect();
    let manifest = json!({
        "format": "weave-record/1",
        "manifest_version": 1,
        "origin": {"project": crate::PROJECT, "instance": origin_instance},
        "created_at": created_at,
        "level": "L0",
        "records": entries,
        "previous_manifest": previous_digest.map(|digest| json!({"digest": digest})),
    });
    let manifest_canonical = wr::canonical(&manifest)?.into_bytes();
    if manifest_canonical.len() > MAX_MANIFEST_BYTES {
        return Err(WeaveError::Limit(format!(
            "manifest is {} bytes, exceeds {MAX_MANIFEST_BYTES}",
            manifest_canonical.len()
        )));
    }
    let manifest_digest = wr::manifest_digest(&manifest_canonical);
    let signature = sign(&manifest_digest)?;
    let attestation = json!({
        "digest": manifest_digest,
        "format": "weave-record/1",
        "signatures": [{
            "alg": "ed25519",
            "key": signing_key_id,
            "value": wr::b64_encode(&signature),
        }],
        "timestamps": [],
    });

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for record in &records {
        let hex = record
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| WeaveError::Container("record digest is not sha256".to_owned()))?;
        let bytes = match raw.get(&record.digest) {
            Some(bytes) => bytes.clone(),
            None => canonical_record_file(&record.value)?,
        };
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(WeaveError::Limit(format!(
                "record {hex} (kind {}, id {}) is {} bytes, exceeds {MAX_RECORD_BYTES}",
                record.value["kind"],
                record.value["id"],
                bytes.len()
            )));
        }
        files.push((format!("records/{hex}.json"), bytes));
    }
    if let Some(previous) = &previous_manifest {
        let mut bytes = previous.clone();
        bytes.push(b'\n');
        files.push(("previous/manifest.json".to_owned(), bytes));
    }
    files.push((
        "manifest.json".to_owned(),
        with_lf(manifest_canonical.clone()),
    ));
    files.push((
        "signatures/manifest.sig.json".to_owned(),
        canonical_record_file(&attestation)?,
    ));

    Ok(PreparedContainer {
        files,
        info: ContainerInfo {
            path: out.to_path_buf(),
            manifest_digest,
            manifest_canonical,
            record_count: records.len(),
        },
    })
}

/// Write a prepared container; callers choose the actual (temporary) path.
pub fn write_prepared(
    out: &Path,
    prepared: &PreparedContainer,
    zip: bool,
) -> Result<(), WeaveError> {
    if out.exists() {
        return Err(WeaveError::OutputExists(out.to_path_buf()));
    }
    if zip {
        write_zip(out, &prepared.files)?;
    } else {
        for (relative, bytes) in &prepared.files {
            let path = out.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            write_file_sync(&path, bytes)?;
        }
        for relative in ["records", "signatures", "previous"] {
            let dir = out.join(relative);
            if dir.exists() {
                fsync_path(&dir)?;
            }
        }
        fsync_path(out)?;
    }
    Ok(())
}

#[cfg(feature = "retired-weave-1-writer")]
pub fn write_container(
    out: &Path,
    origin_instance: &str,
    created_at: &str,
    records: Vec<ContainerRecord>,
    previous_manifest: Option<Vec<u8>>,
    signing_key_id: &str,
    sign: &dyn Fn(&str) -> Result<[u8; 64], WeaveError>,
) -> Result<ContainerInfo, WeaveError> {
    if out.exists() {
        return Err(WeaveError::OutputExists(out.to_path_buf()));
    }
    let zip = out.extension().and_then(|value| value.to_str()) == Some("zip");
    let prepared = prepare_container(
        out,
        origin_instance,
        created_at,
        records,
        previous_manifest,
        signing_key_id,
        sign,
        zip,
    )?;
    write_prepared(out, &prepared, zip)?;
    Ok(prepared.info)
}

fn with_lf(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.push(b'\n');
    bytes
}

pub fn canonical_record_file(value: &Value) -> Result<Vec<u8>, WeaveError> {
    Ok(with_lf(wr::canonical(value)?.into_bytes()))
}

fn write_file_sync(path: &Path, bytes: &[u8]) -> Result<(), WeaveError> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn fsync_path(path: &Path) -> Result<(), WeaveError> {
    let file = fs::File::open(path)?;
    file.sync_all()?;
    Ok(())
}

fn write_zip(path: &Path, files: &[(String, Vec<u8>)]) -> Result<(), WeaveError> {
    if files.len() > MAX_CONTAINER_ENTRIES {
        return Err(WeaveError::Limit(format!(
            "container has {} entries, exceeds {MAX_CONTAINER_ENTRIES}",
            files.len()
        )));
    }
    let mut body = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let name = name.as_bytes();
        let crc = crc32fast::hash(data);
        let offset = u32::try_from(body.len())
            .map_err(|_| WeaveError::Limit("zip offset exceeds u32".to_owned()))?;
        // Local file header.
        body.extend_from_slice(&0x04034b50u32.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // stored
        body.extend_from_slice(&0u16.to_le_bytes()); // time
        body.extend_from_slice(&0u16.to_le_bytes()); // date
        body.extend_from_slice(&crc.to_le_bytes());
        let data_len = u32::try_from(data.len())
            .map_err(|_| WeaveError::Limit("zip entry exceeds u32".to_owned()))?;
        let name_len = u16::try_from(name.len())
            .map_err(|_| WeaveError::Limit("zip name exceeds u16".to_owned()))?;
        body.extend_from_slice(&data_len.to_le_bytes());
        body.extend_from_slice(&data_len.to_le_bytes());
        body.extend_from_slice(&name_len.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(name);
        body.extend_from_slice(data);
        // Central directory entry.
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&data_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = u32::try_from(body.len())
        .map_err(|_| WeaveError::Limit("zip central-directory offset exceeds u32".to_owned()))?;
    body.extend_from_slice(&central);
    let cd_size = u32::try_from(central.len())
        .map_err(|_| WeaveError::Limit("zip central directory exceeds u32".to_owned()))?;
    let entry_count = u16::try_from(files.len()).map_err(|_| {
        WeaveError::Limit("zip entry count exceeds u16; ZIP64 is not enabled".to_owned())
    })?;
    body.extend_from_slice(&0x06054b50u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&entry_count.to_le_bytes());
    body.extend_from_slice(&entry_count.to_le_bytes());
    body.extend_from_slice(&cd_size.to_le_bytes());
    body.extend_from_slice(&cd_offset.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Exports are for their owner only (security/DESIGN.md, section 6).
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&body)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(all(test, feature = "retired-weave-1-writer"))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oversized_record_is_rejected_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let value = json!({
            "kind": "koinoweave.ledger-event",
            "id": "big",
            "body": {"payload_json": "x".repeat(1_100_000)}
        });
        let digest = crate::wr::record_digest(&value).unwrap();
        let error = write_container(
            &out,
            "ed25519:test",
            "2026-11-11T00:00:00.000Z",
            vec![ContainerRecord { digest, value }],
            None,
            "ed25519:test",
            &|_| Ok([0u8; 64]),
        )
        .unwrap_err();
        assert!(matches!(error, WeaveError::Limit(_)));
        assert!(!out.exists());
    }

    #[test]
    fn existing_output_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let error = write_container(
            &out,
            "ed25519:test",
            "2026-11-11T00:00:00.000Z",
            vec![],
            None,
            "ed25519:test",
            &|_| Ok([0u8; 64]),
        )
        .unwrap_err();
        assert!(matches!(error, WeaveError::OutputExists(_)));
    }
}
