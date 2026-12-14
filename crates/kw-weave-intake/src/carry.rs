// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave export --carry-received`: the stored original bytes of each grant a derived
//! capability came from, plus the human key declaration that grant depends on (WR §11.2,
//! §11.11). Bytes are read from the content-addressed original and checked against the index
//! digest; they are never re-serialized. Nothing else is carried (no evidence, no personal
//! record); the exporter refuses any other kind or a non-public sensitivity again.

use crate::derive;
use crate::erasure::{self, Erasures};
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
/// ids it supports. Refused (KWW-1006): two declarations of one key id, two byte strings for
/// one (origin, id) or one digest, a carried grant whose id is stored with other bytes, or an
/// erasure attested in an accepted import for a carried record or the grant's evidence or
/// revocation (ADR 0008).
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
    let erasures = Erasures::load(conn, &layout)?;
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
        // A grant erased in an accepted import, or whose evidence, revocation or carried
        // declaration is, is never carried (check 13, ADR 0008).
        let mut targets = erasure::grant_targets(conn, &grant_digest, &grant)?;
        targets.push(erasure::Target {
            role: "declaration",
            digest: declaration_digest.clone(),
        });
        let attested = erasures.attested(&targets);
        if !attested.is_empty() {
            return Err(IntakeError::new(
                codes::EXPORT_CARRY_REFUSED,
                format!(
                    "{grant_digest}: erasure attested in an accepted import ({}); the grant is not carried",
                    attested.join("; ")
                ),
            ));
        }
        // A grant id stored with other bytes elsewhere is never carried (check 12).
        if let Some(why) = derive::id_bytes_conflict(
            conn,
            &layout,
            grant.pointer("/origin/project").and_then(Value::as_str),
            grant.pointer("/origin/instance").and_then(Value::as_str),
            grant.get("id").and_then(Value::as_str),
        )? {
            return Err(IntakeError::new(codes::EXPORT_CARRY_REFUSED, why));
        }
        for (digest, bytes) in [
            (grant_digest.clone(), grant_bytes),
            (declaration_digest, declaration_bytes),
        ] {
            let entry = out.entry(digest.clone()).or_insert_with(|| CarriedRecord {
                digest: digest.clone(),
                bytes: bytes.clone(),
                envelope_ids: Vec::new(),
            });
            if entry.bytes != bytes {
                return Err(IntakeError::new(
                    codes::EXPORT_CARRY_REFUSED,
                    format!("{digest}: two stored originals hold this record with different bytes"),
                ));
            }
            entry.envelope_ids.push(envelope_id.clone());
        }
    }
    let carried: Vec<CarriedRecord> = out.into_values().collect();
    one_declaration_per_key(&carried)?;
    Ok(carried)
}

/// Pitfall 19: one key id, one declaration; one (origin, id), one byte string. Two carried
/// declarations of the same key (for example the same human key declared again with another
/// `recorded_at` in a later container) refuse the whole export, naming both digests. The
/// exporter checks the same again (`kw_bridge_weave::export`).
fn one_declaration_per_key(carried: &[CarriedRecord]) -> Result<()> {
    let mut by_key: BTreeMap<String, &str> = BTreeMap::new();
    let mut by_id: BTreeMap<(String, String, String), &str> = BTreeMap::new();
    for record in carried {
        let value: Value =
            serde_json::from_slice(&record.bytes).map_err(|e| mismatch(e.to_string()))?;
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
        if let Some(other) = by_id.insert(id.clone(), &record.digest) {
            return Err(IntakeError::new(
                codes::EXPORT_CARRY_REFUSED,
                format!(
                    "{}/{} {}: two different records would be carried ({other} and {})",
                    id.0, id.1, id.2, record.digest
                ),
            ));
        }
        if text("/kind") == kw_bridge_weave::KIND_KEY_DECLARED
            && let Some(other) = by_key.insert(text("/body/key"), &record.digest)
        {
            return Err(IntakeError::new(
                codes::EXPORT_CARRY_REFUSED,
                format!(
                    "{}: two different declarations would be carried ({other} and {}); one key id, one declaration",
                    text("/body/key"),
                    record.digest
                ),
            ));
        }
    }
    Ok(())
}
