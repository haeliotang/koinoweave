// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave2 export`: the device state as `weave-record/2` containers, signed by the manifest key
//! of a weave identity. Receipts, capabilities and ledger events are records without signers: the
//! manifest signature vouches for them (section 8.6).

use crate::container::{ContainerInfo, PreparedContainer, canonical_record_file};
use crate::error::WeaveError;
use crate::export::{
    CarriedRecord, Companion, Contents, ExportOptions, ExportScope, ExportSummary, Format,
    ProjectRecord, export_as, recover_pending,
};
use crate::v2::FORMAT;
use crate::v2::record::{self, Record, Signer};
use crate::wr;
use kw_crypto::weave2::{Weave2Purpose, Weave2SecretKey};
use kw_kernel::Device;
use kw_storage::rows::weave_export_state_get;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Section 11.2.
const MAX_MANIFEST_BYTES: usize = 32 * 1024 * 1024;

/// Judges a complete container by its files before it is written. An error refuses the export.
pub type Judge<'a> = &'a dyn Fn(&BTreeMap<String, Vec<u8>>) -> Result<(), String>;

/// Who signs the containers.
pub struct Publisher<'a> {
    pub identity: &'a str,
    /// The class of the identity, which is the `actor.type` of every record.
    pub class: &'a str,
    /// The record files of its identity log, oldest first.
    pub log: &'a [Vec<u8>],
    /// The head of the log, which lists `manifest_key`.
    pub event: &'a str,
    pub manifest_key: &'a Weave2SecretKey,
    pub judge: Judge<'a>,
}

/// Export the current Koinoweave state as `weave-record/2`.
pub fn export_container(
    device: &mut Device,
    publisher: &Publisher<'_>,
    out: &Path,
    options: &ExportOptions,
) -> Result<ExportSummary, WeaveError> {
    export_as(device, out, options, |_| {
        Ok(Version2 {
            publisher,
            carry_received: &options.carry_received,
        })
    })
}

struct Version2<'a> {
    publisher: &'a Publisher<'a>,
    carry_received: &'a [CarriedRecord],
}

impl Format for Version2<'_> {
    const MAX_RECORDS: usize = 50_000;
    const SALT_BYTES: usize = 32;

    fn instance(&self) -> &str {
        self.publisher.identity
    }

    fn record_digest(&self, record: &Value) -> Result<String, WeaveError> {
        record::record_digest(record)
    }

    fn manifest_digest(&self, canonical: &[u8]) -> String {
        record::manifest_digest(canonical)
    }

    fn project_record(&self, project: ProjectRecord<'_>) -> Result<Value, WeaveError> {
        let publisher = self.publisher;
        let mut value = record::envelope(Record {
            kind: project.kind,
            instance: publisher.identity,
            id: project.id,
            stage: "proposed",
            actor: json!({"type": publisher.class, "identity": publisher.identity}),
            recorded_at: &project.recorded_at,
            body: project.body,
        });
        if let Some(occurred_at) = project.occurred_at {
            value["occurred_at"] = occurred_at.into();
        }
        if !project.refs.is_empty() {
            value["refs"] = project.refs.into();
        }
        value["labels"] = json!({"sensitivity": "personal"});
        value["salt"] = project.salt.into();
        value["signers"] = json!([]);
        value["sigs"] = json!([]);
        Ok(value)
    }

    /// The identity log and, if wanted, what the received grants of this export rest on.
    fn companions(&self, exported: &BTreeSet<String>) -> Result<Vec<Companion>, WeaveError> {
        let mut companions: BTreeMap<String, Companion> = BTreeMap::new();
        let mut add = |bytes: &[u8]| -> Result<String, WeaveError> {
            let value: Value = serde_json::from_slice(bytes)?;
            let digest = record::record_digest(&value)?;
            let companion = Companion {
                digest: digest.clone(),
                value,
                bytes: bytes.to_vec(),
            };
            // Copies of one record differ in their signatures only.
            companions.entry(digest.clone()).or_insert(companion);
            Ok(digest)
        };
        for event in self.publisher.log {
            add(event)?;
        }
        let wanted = |carried: &&CarriedRecord| {
            carried
                .capability_digests
                .iter()
                .any(|digest| exported.contains(digest))
        };
        let mut carried_any = false;
        for carried in self.carry_received.iter().filter(wanted) {
            carried_any = true;
            let actual = add(&carried.bytes)?;
            if actual != carried.digest {
                return Err(WeaveError::CarryDigestMismatch {
                    digest: carried.digest.clone(),
                    actual,
                });
            }
        }
        if !self.carry_received.is_empty() && !carried_any {
            return Err(WeaveError::CarryRefused(
                "--carry-received: no capability derived from a received grant is in this export"
                    .to_owned(),
            ));
        }
        Ok(companions.into_values().collect())
    }

    /// The last `weave-record/1` manifest of this device, if there is one. The new manifest is
    /// then the signed statement that both have the same publisher (section 8.5).
    fn inherited(
        &self,
        device: &mut Device,
        scope: ExportScope,
    ) -> Result<Option<Vec<u8>>, WeaveError> {
        let instance = device.wr_key_id();
        let conn = device.storage().connection();
        let mut old = weave_export_state_get(conn, &instance, scope.as_str())
            .map_err(|e| WeaveError::Storage(e.to_string()))?;
        // Its last export can have been interrupted after the container was published, and no
        // export of that version comes any more to find out.
        if let Some(state) = &mut old {
            recover_pending(device, &wr::manifest_digest, state)?;
        }
        Ok(old
            .map(|state| state.last_manifest_canonical.into_bytes())
            .filter(|canonical| !canonical.is_empty()))
    }

    fn prepare(
        &self,
        _: &Device,
        path: &Path,
        contents: Contents<'_>,
    ) -> Result<PreparedContainer, WeaveError> {
        let mut files = BTreeMap::new();
        let mut entries = Vec::new();
        for record in &contents.records {
            let hex = record
                .digest
                .strip_prefix("sha384:")
                .ok_or_else(|| WeaveError::Container("record digest is not sha384".to_owned()))?;
            let bytes = match contents.raw.get(&record.digest) {
                Some(bytes) => bytes.clone(),
                None => canonical_record_file(&record.value)?,
            };
            entries.push(json!({
                "digest": record.digest,
                "file_digest": record::file_digest(&bytes),
                "id": record.value["id"],
                "kind": record.value["kind"],
            }));
            files.insert(format!("records/{hex}.json"), bytes);
        }
        let previous_manifest = match &contents.previous {
            None => Value::Null,
            Some(previous) => {
                let value: Value = serde_json::from_slice(previous)?;
                let digest = match value["format"].as_str() {
                    Some(FORMAT) => record::manifest_digest(previous),
                    Some("weave-record/1") => wr::manifest_digest(previous),
                    other => {
                        return Err(WeaveError::Container(format!(
                            "the previous manifest has the format {other:?}"
                        )));
                    }
                };
                let mut bytes = previous.clone();
                bytes.push(b'\n');
                files.insert("previous/manifest.json".to_owned(), bytes);
                json!({"digest": digest, "format": value["format"]})
            }
        };
        let publisher = self.publisher;
        let signer = [Signer {
            key: publisher.manifest_key,
            identity: publisher.identity,
            event: Some(publisher.event),
        }];
        let manifest = json!({
            "format": FORMAT,
            "origin": {"project": crate::PROJECT, "instance": publisher.identity},
            "created_at": contents.created_at,
            "records": entries,
            "blobs": [],
            "previous_manifest": previous_manifest,
            "signers": record::signers(&signer),
        });
        let manifest_canonical = wr::canonical(&manifest)?.into_bytes();
        if manifest_canonical.len() >= MAX_MANIFEST_BYTES {
            return Err(WeaveError::Limit(format!(
                "manifest is {} bytes, exceeds {MAX_MANIFEST_BYTES}",
                manifest_canonical.len()
            )));
        }
        let manifest_digest = record::manifest_digest(&manifest_canonical);
        let attestation = json!({
            "format": FORMAT,
            "digest": manifest_digest,
            "signatures": record::signatures(&signer, &manifest_digest, |_| {
                Weave2Purpose::Manifest { event: publisher.event }
            })?,
            "timestamps": [],
        });
        files.insert(
            "manifest.json".to_owned(),
            canonical_record_file(&manifest)?,
        );
        files.insert(
            "signatures/manifest.sig.json".to_owned(),
            canonical_record_file(&attestation)?,
        );
        (publisher.judge)(&files).map_err(|why| {
            WeaveError::Container(format!("the verifier does not accept the container: {why}"))
        })?;
        Ok(PreparedContainer {
            files: files.into_iter().collect(),
            info: ContainerInfo {
                path: path.to_path_buf(),
                manifest_digest,
                manifest_canonical,
                record_count: contents.records.len(),
            },
        })
    }
}
