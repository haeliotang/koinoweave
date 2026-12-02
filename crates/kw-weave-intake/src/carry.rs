// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave export --carry-received`: the stored original bytes of each grant a derived
//! capability came from, plus the human key declaration that grant depends on (WR §11.2,
//! §11.11). Bytes are read from the content-addressed original and checked against the index
//! digest; they are never re-serialized. Nothing else is carried (no evidence, no personal
//! record); the exporter refuses any other kind or a non-public sensitivity again.

use crate::derive;
use crate::error::{IntakeError, Result, codes};
use crate::fsio;
use crate::store::Layout;
use kw_bridge_weave::export::CarriedRecord;
use kw_kernel::Device;
use serde_json::Value;
use std::collections::BTreeMap;

fn mismatch(message: impl Into<String>) -> IntakeError {
    IntakeError::new(codes::EXPORT_CARRY_DIGEST_MISMATCH, message)
}

/// Records to carry for every recorded derivation, keyed by digest; each lists the envelope
/// ids it supports.
pub fn carried(device: &Device) -> Result<Vec<CarriedRecord>> {
    let conn = device.storage().connection();
    let layout = Layout::new(device.data_dir());
    let mut statement = conn.prepare(
        "SELECT grant_digest, envelope_id FROM weave_grant_derivations ORDER BY grant_digest",
    )?;
    let derivations = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut out: BTreeMap<String, CarriedRecord> = BTreeMap::new();
    for (grant_digest, envelope_id) in derivations {
        let Some(import) = derive::accepted_imports_with(conn, &grant_digest)?
            .into_iter()
            .next()
        else {
            return Err(mismatch(format!(
                "{grant_digest}: no accepted original holds the derived grant"
            )));
        };
        let root = layout.store(&import.import_id);
        if !fsio::content_id_of(&root, import.form).is_ok_and(|id| id == import.import_id) {
            return Err(mismatch(format!(
                "stored original {} no longer matches its id",
                import.import_id
            )));
        }
        let read = |digest: &str| -> Result<Vec<u8>> {
            let bytes = fsio::read_record(&root, import.form, digest)
                .ok_or_else(|| mismatch(format!("{digest}: record file unreadable")))?;
            if derive::record_digest_of(&bytes).as_deref() != Some(digest) {
                return Err(mismatch(format!(
                    "{digest}: stored bytes do not have this digest"
                )));
            }
            Ok(bytes)
        };
        let grant_bytes = read(&grant_digest)?;
        let grant: Value =
            serde_json::from_slice(&grant_bytes).map_err(|e| mismatch(e.to_string()))?;
        let actor = grant
            .pointer("/actor/key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut declarations = conn.prepare(
            "SELECT digest FROM weave_import_records WHERE import_id = ?1 AND kind = ?2 ORDER BY position",
        )?;
        let candidates = declarations
            .query_map(
                rusqlite::params![import.import_id, kw_bridge_weave::KIND_KEY_DECLARED],
                |row| row.get::<_, Option<String>>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut declaration = None;
        for digest in candidates.into_iter().flatten() {
            let bytes = read(&digest)?;
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|e| mismatch(e.to_string()))?;
            if value.pointer("/body/key").and_then(Value::as_str) == Some(actor.as_str())
                && value.pointer("/body/key_type").and_then(Value::as_str) == Some("human")
            {
                declaration = Some((digest, bytes));
                break;
            }
        }
        let Some((declaration_digest, declaration_bytes)) = declaration else {
            return Err(IntakeError::new(
                codes::EXPORT_CARRY_REFUSED,
                format!(
                    "{grant_digest}: the human key declaration of {actor} is not in the same original"
                ),
            ));
        };
        for (digest, bytes) in [
            (grant_digest.clone(), grant_bytes),
            (declaration_digest, declaration_bytes),
        ] {
            out.entry(digest.clone())
                .or_insert_with(|| CarriedRecord {
                    digest,
                    bytes,
                    envelope_ids: Vec::new(),
                })
                .envelope_ids
                .push(envelope_id.clone());
        }
    }
    Ok(out.into_values().collect())
}
