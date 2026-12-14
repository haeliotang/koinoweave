// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Erasure attested across accepted imports (ADR 0008, derivation check 13).
//!
//! Derivation reads records from several accepted imports, which is not one H1 verification
//! context, so the H1 rule "placeholder first" (Q34) does not reach across them by itself. Here
//! the rule is fail-closed: when any accepted import holds a `weave.erased` placeholder whose
//! `digest` member is the digest of the grant, of its evidence reference or of a revocation of
//! it, the grant is not derived (`KWW-3018`), the grant view says so, and the grant is not
//! carried (`KWW-1006`). An erased revocation keeps refusing: an erasure is never read as
//! lifting a revocation.
//!
//! The erasure set is read from the stored originals on every call (the `digest` member of each
//! placeholder file); nothing is added to the schema. A placeholder whose file cannot be read,
//! or whose bytes no longer have the digest its index row records, leaves erasures undecided,
//! and every grant is then refused rather than derived.

use crate::error::Result;
use crate::fsio;
use crate::store::{self, Layout};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The kind of an erasure placeholder (WR §4.5).
pub const PLACEHOLDER_KIND: &str = "weave.erased";

/// What a placeholder record in a stored original says it stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placeholder {
    /// The `digest` member: the WR digest of the erased record.
    Erases(String),
    /// The file is missing, does not parse, has no well-formed `digest` member, or its bytes do
    /// not have the digest its index row records.
    Unreadable,
}

/// Read the placeholder with index digest `digest` from the stored original `import_id`.
pub fn read_placeholder(
    conn: &Connection,
    layout: &Layout,
    import_id: &str,
    digest: Option<&str>,
) -> Result<Placeholder> {
    let (Some(row), Some(digest)) = (store::get_import(conn, import_id)?, digest) else {
        return Ok(Placeholder::Unreadable);
    };
    let Some(bytes) = fsio::read_record(&layout.store(import_id), row.form, digest) else {
        return Ok(Placeholder::Unreadable);
    };
    if crate::derive::record_digest_of(&bytes).as_deref() != Some(digest) {
        return Ok(Placeholder::Unreadable);
    }
    let member = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(|value| value.get("kind").and_then(Value::as_str) == Some(PLACEHOLDER_KIND))
        .and_then(|value| {
            value
                .get("digest")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|member| crate::digest_hex(member).is_some());
    Ok(member.map_or(Placeholder::Unreadable, Placeholder::Erases))
}

/// Every erasure attested by a placeholder in an accepted import.
#[derive(Clone, Debug, Default)]
pub struct Erasures {
    /// Erased record digest → the accepted imports holding a placeholder for it.
    by_target: BTreeMap<String, BTreeSet<String>>,
    /// Placeholders whose `digest` member cannot be read (`<placeholder digest> in <import>`).
    unreadable: Vec<String>,
}

impl Erasures {
    /// Read every `weave.erased` record of every accepted import (pending and rejected imports
    /// do not count, as for revocations in check 4).
    pub fn load(conn: &Connection, layout: &Layout) -> Result<Self> {
        let mut statement = conn.prepare(
            "SELECT DISTINCT r.import_id, r.digest FROM weave_import_records r \
             JOIN weave_imports i ON i.import_id = r.import_id \
             WHERE i.state = 'accepted' AND r.kind = ?1 ORDER BY r.import_id, r.digest",
        )?;
        let rows = statement
            .query_map([PLACEHOLDER_KIND], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut erasures = Self::default();
        for (import_id, digest) in rows {
            match read_placeholder(conn, layout, &import_id, digest.as_deref())? {
                Placeholder::Erases(target) => {
                    erasures
                        .by_target
                        .entry(target)
                        .or_default()
                        .insert(import_id);
                }
                Placeholder::Unreadable => erasures.unreadable.push(format!(
                    "{} in {import_id}",
                    digest.as_deref().unwrap_or("(no digest)")
                )),
            }
        }
        Ok(erasures)
    }

    /// The accepted imports attesting the erasure of the record with this digest.
    pub fn of(&self, digest: &str) -> Option<&BTreeSet<String>> {
        self.by_target.get(digest)
    }

    /// One line per attested erasure among `targets`, then one per unreadable placeholder.
    /// Empty when none of the targets is erased and every placeholder was read.
    pub fn attested(&self, targets: &[Target]) -> Vec<String> {
        let mut lines: Vec<String> = targets
            .iter()
            .filter_map(|target| {
                self.of(&target.digest).map(|imports| {
                    format!(
                        "{} {} erased in accepted import {}",
                        target.role,
                        target.digest,
                        imports.iter().cloned().collect::<Vec<_>>().join(", ")
                    )
                })
            })
            .collect();
        lines.extend(
            self.unreadable
                .iter()
                .map(|which| format!("placeholder {which} cannot be read")),
        );
        lines
    }
}

/// A record whose erasure refuses a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// `grant`, `evidence`, `revocation` or (carrying) `declaration`.
    pub role: &'static str,
    pub digest: String,
}

/// The records whose erasure refuses this grant: the grant itself, the record its evidence
/// reference names, and every revocation of it indexed in an accepted import (whatever that
/// revocation's verdict now: an erased revocation still refuses).
pub fn grant_targets(conn: &Connection, grant_digest: &str, grant: &Value) -> Result<Vec<Target>> {
    let text = |pointer: &str| grant.pointer(pointer).and_then(Value::as_str).unwrap_or("");
    let mut targets = vec![Target {
        role: "grant",
        digest: grant_digest.to_owned(),
    }];
    if let Some(evidence) = grant
        .pointer("/body/grant/evidence/digest")
        .and_then(Value::as_str)
    {
        targets.push(Target {
            role: "evidence",
            digest: evidence.to_owned(),
        });
    }
    let mut statement = conn.prepare(
        "SELECT DISTINCT r.digest FROM weave_import_records r \
         JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE i.state = 'accepted' AND r.grant_action = 'revoke' \
           AND r.revokes_origin_project = ?1 AND r.revokes_origin_instance = ?2 \
           AND r.revokes_id = ?3 AND r.revokes_digest = ?4 ORDER BY r.digest",
    )?;
    let revocations = statement
        .query_map(
            [
                text("/origin/project"),
                text("/origin/instance"),
                text("/id"),
                grant_digest,
            ],
            |row| row.get::<_, Option<String>>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    targets.extend(revocations.into_iter().flatten().map(|digest| Target {
        role: "revocation",
        digest,
    }));
    Ok(targets)
}
