// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave grant derive`: turn one received, human-signed Axioweave `weave.grant` into one
//! KW-001 capability signed by the operator's issuer key, then admit it through the same
//! kernel function as `kw capability import` (ADR 0007).
//!
//! Every check re-reads stored originals and re-runs the embedded verifier with the current
//! keyset; no cached verdict is trusted. The checks are numbered as in ADR 0007 (check 13, erasure
//! attested in an accepted import, as in ADR 0008; its placeholders are not re-verified) and each
//! refusal carries its own `KWW-30xx` code.

use crate::erasure::{self, Erasures};
use crate::error::{IntakeError, Result, codes};
use crate::fsio;
use crate::issuer::{self, IssuerRow};
use crate::keyset;
use crate::store::{self, ImportRow, Layout};
use ed25519_dalek::SigningKey;
use hyphaweave_verify::{Report, Verdict};
use kw_contract::{
    CAPABILITY_PROTOCOL, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope,
    CapabilityGrant, CapabilitySignature, CapabilitySource, Digest, SourceSystem, TimePolicy,
    Timestamp,
};
use kw_kernel::{AdmissionOutcome, Device};
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::path::Path;

/// `source.contract_version` of every derived capability.
pub const SOURCE_CONTRACT_VERSION: &str = "weave-record/1";
/// KW-001 `version` written by this path (the generation the contract accepts).
pub const CAPABILITY_VERSION: &str = "0.1.0";
/// Domain-separation label of the deterministic envelope id.
pub const ENVELOPE_ID_LABEL: &[u8] = b"koinoweave weave grant derive/1\n";
/// The Axioweave action every ticket-handoff grant stands for (fixed by the J2a contract;
/// the evidence body is never read to learn it).
pub const AXIOWEAVE_ACTION: &str = "AUTHORIZE_TICKET_HANDOFF";
/// Largest `koinoweave.maximum_quantity` accepted.
pub const MAX_QUANTITY: u64 = 1_000_000_000;
const SCOPE_PREFIX: &str = "koinoweave.";
const SCOPE_KEYS: [&str; 4] = [
    "koinoweave.ticket_ref",
    "koinoweave.resource_class",
    "koinoweave.unit",
    "koinoweave.maximum_quantity",
];

fn refuse(code: &'static str, message: impl Into<String>) -> IntakeError {
    IntakeError::new(code, message)
}

/// A received grant re-verified from its stored original.
#[derive(Clone, Debug)]
pub struct Grant {
    pub digest: String,
    pub origin_project: String,
    pub origin_instance: String,
    pub id: String,
    pub value: Value,
    pub import: ImportRow,
}

/// What the checks established; enough to assemble the KW-001 envelope.
#[derive(Clone, Debug)]
pub struct Checked {
    pub grant: Grant,
    pub issuer: IssuerRow,
    pub ticket_ref: String,
    pub resource_class: kw_contract::ResourceClass,
    pub unit: kw_contract::Unit,
    pub maximum_quantity: u64,
    pub action: kw_contract::Action,
    pub not_before: Timestamp,
    pub expires_at: Timestamp,
}

/// Accepted imports whose stored original lists a record with this digest, latest on the chain
/// first (ties: later import time, then import id).
pub fn accepted_imports_with(conn: &Connection, digest: &str) -> Result<Vec<ImportRow>> {
    let mut statement = conn.prepare(
        "SELECT DISTINCT r.import_id FROM weave_import_records r \
         JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE r.digest = ?1 AND i.state = 'accepted'",
    )?;
    let ids = statement
        .query_map([digest], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut rows = Vec::new();
    for id in ids {
        if let Some(row) = store::get_import(conn, &id)? {
            let depth = store::chain_depth(conn, &row)?;
            rows.push((depth, row));
        }
    }
    rows.sort_by(|(da, a), (db, b)| {
        db.cmp(da)
            .then(b.imported_at_unix.cmp(&a.imported_at_unix))
            .then(b.import_id.cmp(&a.import_id))
    });
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

/// Re-verify a stored original with the **current** keyset and the predecessor stored at
/// import time. The stored bytes must still hash to the import id.
pub fn recheck(
    conn: &Connection,
    layout: &Layout,
    row: &ImportRow,
    code: &'static str,
) -> Result<Report> {
    let root = layout.store(&row.import_id);
    if !fsio::content_id_of(&root, row.form).is_ok_and(|id| id == row.import_id) {
        return Err(refuse(
            code,
            format!("stored original {} no longer matches its id", row.import_id),
        ));
    }
    let previous = match &row.previous_import_id {
        Some(id) => {
            let previous = store::get_import(conn, id)?.ok_or_else(|| {
                refuse(
                    code,
                    format!("predecessor {id} of {} is missing", row.import_id),
                )
            })?;
            Some(fsio::stored_input(
                &layout.store(&previous.import_id),
                previous.form,
            )?)
        }
        None => None,
    };
    let keyset = keyset::current(layout)?;
    let input = fsio::stored_input(&root, row.form)?;
    hyphaweave_verify::verify_container(input, &keyset::options(&keyset, previous))
        .map_err(|error| refuse(code, format!("embedded verifier usage error: {error}")))
}

fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn strings(value: &Value, pointer: &str) -> Vec<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Check 12: the file bytes of every accepted copy of one (origin, id). `Some(reason)` when
/// there is more than one byte string — including copies with the same record digest that
/// differ only in `sigs`, which the digest does not cover (decision 2026-12-03 #2) — or a copy
/// cannot be read. The answer does not depend on the order the copies arrived in.
///
/// A `weave.erased` placeholder shares the (origin, id) of the record it stands for, but it is
/// not a copy of that record: a placeholder whose `digest` member is the digest of an accepted
/// live copy is left to check 13 (ADR 0008), not counted here. A placeholder for a digest no
/// accepted live copy has stands for another record under the same id and counts as one more
/// byte string; an unreadable placeholder counts as an unreadable copy.
pub fn id_bytes_conflict(
    conn: &Connection,
    layout: &Layout,
    origin_project: Option<&str>,
    origin_instance: Option<&str>,
    id: Option<&str>,
) -> Result<Option<String>> {
    let (Some(project), Some(instance), Some(id)) = (origin_project, origin_instance, id) else {
        return Ok(Some("the record has no origin or id".to_owned()));
    };
    let mut statement = conn.prepare(
        "SELECT DISTINCT r.import_id, r.digest, r.kind FROM weave_import_records r \
         JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE i.state = 'accepted' AND r.origin_project = ?1 AND r.origin_instance = ?2 \
           AND r.record_id = ?3 ORDER BY r.import_id, r.digest",
    )?;
    let rows = statement
        .query_map([project, instance, id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let (placeholders, copies): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|(_, _, kind)| kind.as_deref() == Some(erasure::PLACEHOLDER_KIND));
    let live: std::collections::BTreeSet<&str> = copies
        .iter()
        .filter_map(|(_, digest, _)| digest.as_deref())
        .collect();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut counted = copies.len();
    for (import_id, digest, _) in &placeholders {
        match erasure::read_placeholder(conn, layout, import_id, digest.as_deref())? {
            erasure::Placeholder::Erases(target) if live.contains(target.as_str()) => {}
            // Another digest under this id (a SHA-256 one no live copy has, or one of another
            // algorithm that cannot be compared): one more record, fail-closed.
            erasure::Placeholder::Erases(target) | erasure::Placeholder::OtherDigest(target) => {
                seen.insert(format!("erased record {target}"));
                counted += 1;
            }
            erasure::Placeholder::Unreadable => {
                seen.insert(format!("unreadable placeholder in {import_id}"));
                counted += 1;
            }
        }
    }
    for (import_id, digest, _) in &copies {
        let bytes = match (store::get_import(conn, import_id)?, digest) {
            (Some(row), Some(digest)) => {
                fsio::read_record(&layout.store(import_id), row.form, digest)
            }
            _ => None,
        };
        seen.insert(match bytes {
            Some(bytes) => crate::sha256_prefixed(&bytes),
            None => format!("unreadable copy in {import_id}"),
        });
    }
    Ok((seen.len() > 1).then(|| {
        format!(
            "{project}/{instance} {id} is stored as {} different byte strings in {} accepted copies; no grant under this id is derived or carried",
            seen.len(),
            counted
        )
    }))
}

/// Check 1: the latest accepted original holding this grant, re-verified now; both the
/// container and the grant record must be `valid`. Check 12 is decided here too, over every
/// accepted copy, before check 2 looks at the signatures of the copy read.
pub fn load_grant(conn: &Connection, layout: &Layout, digest: &str) -> Result<(Grant, Report)> {
    if crate::digest_hex(digest).is_none() {
        return Err(refuse(
            codes::DERIVE_GRANT_UNKNOWN,
            format!("{digest}: not a sha256:<64 hex> record digest"),
        ));
    }
    let Some(import) = accepted_imports_with(conn, digest)?.into_iter().next() else {
        return Err(refuse(
            codes::DERIVE_GRANT_UNKNOWN,
            format!("{digest}: no accepted import holds this record"),
        ));
    };
    let report = recheck(conn, layout, &import, codes::DERIVE_NOT_VALID_NOW)?;
    let record = report
        .records
        .iter()
        .find(|r| r.digest.as_deref() == Some(digest));
    let record_valid = record.is_some_and(|r| r.verdict == Verdict::Valid);
    if report.verdict != Verdict::Valid || !record_valid {
        return Err(refuse(
            codes::DERIVE_NOT_VALID_NOW,
            format!(
                "{digest}: re-verification with the current keyset gives container {} and record {}",
                report.verdict.as_str(),
                record.map_or("absent", |r| r.verdict.as_str())
            ),
        ));
    }
    let root = layout.store(&import.import_id);
    let bytes = fsio::read_record(&root, import.form, digest).ok_or_else(|| {
        refuse(
            codes::DERIVE_NOT_VALID_NOW,
            format!("{digest}: record file unreadable"),
        )
    })?;
    if record_digest_of(&bytes).as_deref() != Some(digest) {
        return Err(refuse(
            codes::DERIVE_NOT_VALID_NOW,
            format!("{digest}: stored record bytes differ"),
        ));
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| refuse(codes::DERIVE_NOT_VALID_NOW, format!("{digest}: {e}")))?;
    if text(&value, "/kind") != Some("weave.grant") {
        return Err(refuse(
            codes::DERIVE_GRANT_UNKNOWN,
            format!("{digest}: not a weave.grant record"),
        ));
    }
    // Check 12, decided here so that it does not depend on which copy was read above: every
    // accepted copy of this (origin, id) must have the same file bytes (decision 2026-12-03 #2).
    if let Some(why) = id_bytes_conflict(
        conn,
        layout,
        text(&value, "/origin/project"),
        text(&value, "/origin/instance"),
        text(&value, "/id"),
    )? {
        return Err(refuse(codes::DERIVE_ID_BYTES_DIFFER, why));
    }
    let grant = Grant {
        digest: digest.to_owned(),
        origin_project: text(&value, "/origin/project").unwrap_or("").to_owned(),
        origin_instance: text(&value, "/origin/instance").unwrap_or("").to_owned(),
        id: text(&value, "/id").unwrap_or("").to_owned(),
        value,
        import,
    };
    Ok((grant, report))
}

/// WR record digest of record file bytes, computed by the embedded verifier.
pub fn record_digest_of(bytes: &[u8]) -> Option<String> {
    let object = hyphaweave_verify::json::parse_canonical_object(
        bytes.strip_suffix(b"\n").unwrap_or(bytes),
        hyphaweave_verify::limits::MAX_RECORD_BYTES,
    )
    .ok()?;
    Some(hyphaweave_verify::digest::record_digest(&object))
}

/// Check 2: a root grant by exactly one human signature.
pub(crate) fn check_human_root(grant: &Grant, report: &Report) -> Result<()> {
    let value = &grant.value;
    let sigs = value.get("sigs").and_then(Value::as_array);
    let actor_key = text(value, "/actor/key");
    let single = sigs.is_some_and(|sigs| {
        sigs.len() == 1
            && sigs[0].get("key").and_then(Value::as_str) == actor_key
            && actor_key.is_some()
    });
    let notices_human = report
        .records
        .iter()
        .find(|r| r.digest.as_deref() == Some(grant.digest.as_str()))
        .is_some_and(|r| {
            !r.notices
                .contains(&hyphaweave_verify::error_codes::n::NO_HUMAN_SIGNATURE)
        });
    let ok = text(value, "/body/action") == Some("grant")
        && value.pointer("/actor/grant").is_none()
        && text(value, "/actor/type") == Some("human")
        && text(value, "/stage") == Some("accepted")
        && single
        && notices_human;
    if ok {
        Ok(())
    } else {
        Err(refuse(
            codes::DERIVE_NOT_HUMAN_ROOT,
            format!(
                "{}: only an accepted root grant signed by exactly one human key (its actor) can be derived",
                grant.digest
            ),
        ))
    }
}

/// Check 3: the evidence reference names a valid `axioweave.ticket-handoff` record in the same
/// stored original. The evidence body is never read.
fn check_evidence(grant: &Grant, report: &Report) -> Result<()> {
    let evidence = grant.value.pointer("/body/grant/evidence");
    let field = |name: &str| {
        evidence
            .and_then(|e| e.pointer(name))
            .and_then(Value::as_str)
    };
    if field("/kind") != Some(kw_bridge_aw::WEAVE_GRANT_EVIDENCE_KIND) {
        return Err(refuse(
            codes::DERIVE_EVIDENCE,
            format!(
                "evidence kind must be `{}`",
                kw_bridge_aw::WEAVE_GRANT_EVIDENCE_KIND
            ),
        ));
    }
    let found = report.records.iter().any(|r| {
        r.verdict == Verdict::Valid
            && r.digest.as_deref() == field("/digest")
            && r.id.as_deref() == field("/id")
            && r.kind.as_deref() == field("/kind")
            && r.origin.as_ref().is_some_and(|o| {
                Some(o.project.as_str()) == field("/origin/project")
                    && Some(o.instance.as_str()) == field("/origin/instance")
            })
    });
    if found {
        Ok(())
    } else {
        Err(refuse(
            codes::DERIVE_EVIDENCE,
            "the evidence reference does not resolve to a valid record in the same stored original",
        ))
    }
}

/// The human key declarations of the grant's actor in the stored original `import_id`, in
/// record order: every record of kind `weave.key.declared` whose `body.key` is `actor` and whose
/// `body.key_type` is `human`. With `first_only` the scan stops at the first such record.
/// `read` returns the bytes of a record of that original (checked against its digest);
/// `unparsable` turns a record that does not parse into the caller's error.
fn granter_declarations_in(
    conn: &Connection,
    import_id: &str,
    actor: &str,
    read: impl Fn(&str) -> Result<Vec<u8>>,
    unparsable: impl Fn(String) -> IntakeError,
    first_only: bool,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut statement = conn.prepare(
        "SELECT digest FROM weave_import_records WHERE import_id = ?1 AND kind = ?2 ORDER BY position",
    )?;
    let candidates = statement
        .query_map(
            rusqlite::params![import_id, kw_bridge_weave::KIND_KEY_DECLARED],
            |row| row.get::<_, Option<String>>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut found = Vec::new();
    for digest in candidates.into_iter().flatten() {
        let bytes = read(&digest)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|e| unparsable(e.to_string()))?;
        if text(&value, "/body/key") == Some(actor)
            && text(&value, "/body/key_type") == Some("human")
        {
            found.push((digest, bytes));
            if first_only {
                break;
            }
        }
    }
    Ok(found)
}

/// The human key declaration of the grant's actor that carrying passes on with the grant, from
/// the stored original `import_id` (the one check 1 reads): the first record of kind
/// `weave.key.declared`, in record order, whose `body.key` is `actor` and whose `body.key_type`
/// is `human`. Check 13 refuses when the erasure of this one, or of any other human
/// declaration of `actor` in an original holding the grant, is attested
/// ([`granter_declarations`], ADR 0008).
pub fn granter_declaration(
    conn: &Connection,
    import_id: &str,
    actor: &str,
    read: impl Fn(&str) -> Result<Vec<u8>>,
    unparsable: impl Fn(String) -> IntakeError,
) -> Result<Option<(String, Vec<u8>)>> {
    Ok(
        granter_declarations_in(conn, import_id, actor, read, unparsable, true)?
            .into_iter()
            .next(),
    )
}

/// Every human key declaration of `actor` in the stored original `import_id`, in record order.
/// H1 verifies the grant's signature with one of them, and not necessarily the first in record
/// order (it takes the earliest by `(recorded_at, digest)`); check 13 therefore takes them all,
/// so the one H1 used is among its targets whichever that is.
pub fn granter_declarations(
    conn: &Connection,
    import_id: &str,
    actor: &str,
    read: impl Fn(&str) -> Result<Vec<u8>>,
    unparsable: impl Fn(String) -> IntakeError,
) -> Result<Vec<(String, Vec<u8>)>> {
    granter_declarations_in(conn, import_id, actor, read, unparsable, false)
}

/// Check 13 (ADR 0008), evaluated right after the grant is loaded (checks 1 and 12) and before
/// check 2: no accepted import holds a `weave.erased` placeholder of the grant, of the record its
/// evidence reference names, of a revocation of it, or of a human key declaration of the granter
/// in an original holding the grant ([`check_13_targets`]; the one H1 verified the grant with and
/// the one carrying passes on are among them).
/// Fail-closed across imports: whichever import check 1 read, an erasure attested anywhere
/// refuses, and an erased revocation keeps refusing.
pub fn check_not_erased(conn: &Connection, layout: &Layout, grant: &Grant) -> Result<()> {
    check_not_erased_in(conn, layout, &Erasures::load(conn, layout)?, grant)
}

/// The records whose attested erasure refuses this grant (check 13): [`erasure::grant_targets`]
/// plus every human key declaration of the granter ([`granter_declarations`]) in every accepted
/// original holding the grant, each digest once. The one H1 verified the grant with in the
/// original check 1 reads, and the one carrying passes on, are among them; taking every holder
/// keeps the answer independent of arrival and chain order. An original holding no such
/// declaration adds nothing (check 2 and carrying decide such a grant). A declaration file of
/// any holder that cannot be read or parsed refuses with `unreadable_code` (the stored original
/// check 1 reads is checked against its id; the other holders' record files are only checked
/// against their digests here, so a deleted or changed one does reach this). The targets come
/// out in a fixed order ([`erasure::sort_targets`]), not in the order the imports arrived.
pub fn check_13_targets(
    conn: &Connection,
    layout: &Layout,
    grant_digest: &str,
    grant: &Value,
    unreadable_code: &'static str,
) -> Result<Vec<erasure::Target>> {
    let mut targets = erasure::grant_targets(conn, grant_digest, grant)?;
    let Some(actor) = text(grant, "/actor/key") else {
        return Ok(targets);
    };
    for import in accepted_imports_with(conn, grant_digest)? {
        let root = layout.store(&import.import_id);
        let unreadable =
            |why: String| refuse(unreadable_code, format!("{}: {why}", import.import_id));
        let read = |digest: &str| -> Result<Vec<u8>> {
            let bytes = fsio::read_record(&root, import.form, digest)
                .ok_or_else(|| unreadable(format!("{digest}: record file unreadable")))?;
            if record_digest_of(&bytes).as_deref() != Some(digest) {
                return Err(unreadable(format!("{digest}: stored record bytes differ")));
            }
            Ok(bytes)
        };
        for (digest, _) in granter_declarations(conn, &import.import_id, actor, read, unreadable)? {
            if !targets.iter().any(|t| t.digest == digest) {
                targets.push(erasure::Target {
                    role: "declaration",
                    digest,
                });
            }
        }
    }
    erasure::sort_targets(&mut targets);
    Ok(targets)
}

/// [`check_not_erased`] against an erasure set the caller already read.
fn check_not_erased_in(
    conn: &Connection,
    layout: &Layout,
    erasures: &Erasures,
    grant: &Grant,
) -> Result<()> {
    let targets = check_13_targets(
        conn,
        layout,
        &grant.digest,
        &grant.value,
        codes::DERIVE_NOT_VALID_NOW,
    )?;
    let attested = erasures.attested(&targets);
    if attested.is_empty() {
        Ok(())
    } else {
        Err(refuse(
            codes::DERIVE_ERASURE_ATTESTED,
            format!(
                "{}: erasure attested in an accepted import ({}); an erased grant, evidence, revocation or granter declaration is never derived from",
                grant.digest,
                attested.join("; ")
            ),
        ))
    }
}

/// Check 4: an accepted import holds a revocation of this grant that re-verifies as valid.
/// Its `effective_at` does not matter: a valid revocation refuses derivation before and after.
fn check_revoked(conn: &Connection, layout: &Layout, grant: &Grant) -> Result<()> {
    let mut statement = conn.prepare(
        "SELECT DISTINCT r.import_id, r.digest, r.effective_at FROM weave_import_records r \
         JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE i.state = 'accepted' AND r.grant_action = 'revoke' \
           AND r.revokes_origin_project = ?1 AND r.revokes_origin_instance = ?2 \
           AND r.revokes_id = ?3 AND r.revokes_digest = ?4 ORDER BY r.import_id, r.digest",
    )?;
    let rows = statement
        .query_map(
            [
                &grant.origin_project,
                &grant.origin_instance,
                &grant.id,
                &grant.digest,
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (import_id, digest, effective_at) in rows {
        let Some(import) = store::get_import(conn, &import_id)? else {
            continue;
        };
        // A revocation that cannot be re-verified does not take effect (spec), so a recheck
        // failure here is not a refusal.
        let Ok(report) = recheck(conn, layout, &import, codes::DERIVE_REVOKED) else {
            continue;
        };
        if report
            .records
            .iter()
            .any(|r| r.digest.as_deref() == Some(digest.as_str()) && r.verdict == Verdict::Valid)
        {
            return Err(refuse(
                codes::DERIVE_REVOKED,
                format!(
                    "{} is revoked by {digest} (effective_at {})",
                    grant.digest,
                    effective_at.as_deref().unwrap_or("-")
                ),
            ));
        }
    }
    Ok(())
}

fn unix_ts(unix: i64) -> Result<Timestamp> {
    let at = time::OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|e| refuse(codes::DERIVE_WINDOW, format!("timestamp: {e}")))?;
    Ok(Timestamp::from_datetime_utc(at))
}

/// Unix milliseconds as nanoseconds (for comparing with a parsed WR timestamp).
pub fn millis_to_nanos(millis: i64) -> i128 {
    i128::from(millis) * 1_000_000
}

/// Check 5, first half: now inside the grant window `[valid_from, valid_until]`, compared at
/// millisecond precision (the precision of WR timestamps), so neither end is off by up to a
/// second.
fn grant_window(grant: &Grant, now_millis: i64) -> Result<(Timestamp, Timestamp)> {
    let parse = |name: &str| {
        text(&grant.value, &format!("/body/grant/{name}"))
            .map(Timestamp::parse)
            .transpose()
            .map_err(|e| refuse(codes::DERIVE_WINDOW, format!("{name}: {e:?}")))
    };
    let from = parse("valid_from")?
        .ok_or_else(|| refuse(codes::DERIVE_WINDOW, "the grant has no valid_from"))?;
    let until = parse("valid_until")?.ok_or_else(|| {
        refuse(
            codes::DERIVE_WINDOW,
            "the grant has no valid_until; an open-ended grant is not derived",
        )
    })?;
    let now_nanos = millis_to_nanos(now_millis);
    if now_nanos < from.unix_nanos() || now_nanos > until.unix_nanos() {
        return Err(refuse(
            codes::DERIVE_WINDOW,
            format!("now is outside the grant window [{from}, {until}] (expired or not yet valid)"),
        ));
    }
    Ok((from, until))
}

/// Check 5, second half: the issuer registration must be in force now, and the KW-001 window
/// is the grant window cut at the end of the issuer registration (the issuer policy itself sets
/// no window). The registration start is when the key was created, not a limit on what a human
/// authorized earlier, so it does not move `not_before`.
fn issuer_window(
    from: Timestamp,
    until: Timestamp,
    issuer: &IssuerRow,
    now: i64,
) -> Result<(Timestamp, Timestamp)> {
    if now < issuer.valid_from_unix || issuer.valid_until_unix.is_some_and(|end| now > end) {
        return Err(refuse(
            codes::DERIVE_WINDOW,
            "the issuer registration is not in force at the current time",
        ));
    }
    let expires_at = match issuer.valid_until_unix {
        Some(unix) => {
            let issuer_until = unix_ts(unix)?;
            if issuer_until < until {
                issuer_until
            } else {
                until
            }
        }
        None => until,
    };
    if from >= expires_at {
        return Err(refuse(
            codes::DERIVE_WINDOW,
            "the grant window ends before the issuer registration allows any use",
        ));
    }
    Ok((from, expires_at))
}

/// Check 6: the grantee is the issuer key, registered in the KW-001 trust registry (not
/// revoked) and with its declaration ingested.
fn check_grantee(device: &Device, grant: &Grant, issuer_key_id: &str) -> Result<IssuerRow> {
    let grantee = text(&grant.value, "/body/grant/grantee/key").unwrap_or("");
    if grantee != issuer_key_id {
        return Err(refuse(
            codes::DERIVE_GRANTEE,
            format!("the grantee {grantee} is not the issuer key {issuer_key_id}"),
        ));
    }
    let row = issuer::get(device.storage().connection(), issuer_key_id)?.ok_or_else(|| {
        refuse(
            codes::DERIVE_GRANTEE,
            format!("{issuer_key_id}: not a registered issuer key"),
        )
    })?;
    if row.declaration_digest.is_none() {
        return Err(refuse(
            codes::DERIVE_GRANTEE,
            format!(
                "{issuer_key_id}: the issuer declaration is not ingested (`kw weave issuer ingest`)"
            ),
        ));
    }
    let trusted = device
        .list_trusted_issuers()
        .map_err(|e| {
            refuse(
                codes::DERIVE_GRANTEE,
                format!("[{}] {}", e.code(), e.detail()),
            )
        })?
        .into_iter()
        .any(|t| {
            t.key_id == issuer_key_id && t.issuer_id == row.issuer_id && t.revoked_at_unix.is_none()
        });
    if !trusted {
        return Err(refuse(
            codes::DERIVE_GRANTEE,
            format!("{issuer_key_id}: not (or no longer) in the KW-001 issuer trust registry"),
        ));
    }
    Ok(row)
}

/// Check 7.
fn check_kinds_actions(grant: &Grant) -> Result<()> {
    if strings(&grant.value, "/body/grant/kinds")
        .iter()
        .any(|k| k == kw_bridge_weave::KIND_CAPABILITY)
        && strings(&grant.value, "/body/grant/actions")
            .iter()
            .any(|a| a == "propose")
    {
        Ok(())
    } else {
        Err(refuse(
            codes::DERIVE_KINDS_ACTIONS,
            "the grant must list `koinoweave.capability` in kinds and `propose` in actions",
        ))
    }
}

/// The four machine-read scope values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub ticket_ref: String,
    pub resource_class: String,
    pub unit: String,
    pub maximum_quantity: u64,
}

fn ticket_ref_ok(value: &str) -> bool {
    (1..=256).contains(&value.chars().count())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

fn quantity(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || value.starts_with('0')
        || value.len() > 10
    {
        return None;
    }
    let n: u64 = value.parse().ok()?;
    (1..=MAX_QUANTITY).contains(&n).then_some(n)
}

/// Check 8: parse `scope` (J2a design §3.2). Strings are split at the first `=`; the four
/// `koinoweave.` keys appear exactly once; any other `koinoweave.` key is refused; other
/// prefixes are human-only text and ignored.
pub fn parse_scope(scope: &[String]) -> std::result::Result<Scope, String> {
    let mut seen: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for entry in scope {
        let Some((key, value)) = entry.split_once('=') else {
            if entry.starts_with(SCOPE_PREFIX) {
                return Err(format!("scope entry `{entry}` has no `=`"));
            }
            continue;
        };
        if !key.starts_with(SCOPE_PREFIX) {
            continue;
        }
        if !SCOPE_KEYS.contains(&key) {
            return Err(format!("unknown scope key `{key}`"));
        }
        if seen.insert(key, value).is_some() {
            return Err(format!("scope key `{key}` appears more than once"));
        }
    }
    let get = |key: &str| {
        seen.get(key)
            .copied()
            .ok_or_else(|| format!("scope key `{key}` is missing"))
    };
    let ticket_ref = get(SCOPE_KEYS[0])?;
    if !ticket_ref_ok(ticket_ref) {
        return Err(format!(
            "ticket_ref `{ticket_ref}` does not match the KW-001 schema"
        ));
    }
    let resource_class = get(SCOPE_KEYS[1])?;
    kw_kernel::parse_resource_class(resource_class).map_err(|e| e.detail())?;
    let unit = get(SCOPE_KEYS[2])?;
    kw_kernel::parse_unit(unit).map_err(|e| e.detail())?;
    let raw_quantity = get(SCOPE_KEYS[3])?;
    let maximum_quantity = quantity(raw_quantity)
        .ok_or_else(|| format!("maximum_quantity `{raw_quantity}` must be a decimal in 1..=1000000000 without sign or leading zero"))?;
    Ok(Scope {
        ticket_ref: ticket_ref.to_owned(),
        resource_class: resource_class.to_owned(),
        unit: unit.to_owned(),
        maximum_quantity,
    })
}

/// Checks 10 and 11 (database facts; check 12 is in `load_grant`).
fn check_uniqueness(conn: &Connection, grant: &Grant, ticket_ref: &str) -> Result<()> {
    let derived: Option<String> = conn
        .query_row(
            "SELECT envelope_id FROM weave_grant_derivations WHERE grant_digest = ?1",
            [&grant.digest],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(envelope_id) = derived {
        return Err(refuse(
            codes::DERIVE_ALREADY_DERIVED,
            format!(
                "{} was already derived as capability {envelope_id}; a grant is derived once",
                grant.digest
            ),
        ));
    }
    let other_index: i64 = conn.query_row(
        "SELECT COUNT(*) FROM weave_import_records r JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE i.state = 'accepted' AND r.grant_action = 'grant' AND r.origin_project = ?1 \
           AND r.origin_instance = ?2 AND r.ticket_ref = ?3 AND r.record_id <> ?4",
        rusqlite::params![grant.origin_project, grant.origin_instance, ticket_ref, grant.id],
        |row| row.get(0),
    )?;
    let other_derived: i64 = conn.query_row(
        "SELECT COUNT(*) FROM weave_grant_derivations WHERE grant_origin_project = ?1 \
         AND grant_origin_instance = ?2 AND ticket_ref = ?3",
        rusqlite::params![grant.origin_project, grant.origin_instance, ticket_ref],
        |row| row.get(0),
    )?;
    if other_index > 0 || other_derived > 0 {
        return Err(refuse(
            codes::DERIVE_TICKET_REUSED,
            format!(
                "ticket_ref `{ticket_ref}` is named by another grant of the same origin; a ticket is derived once"
            ),
        ));
    }
    // Check 12 (one id, one byte string) is decided in `load_grant`.
    Ok(())
}

/// Run checks 1–13 without signing anything (also used by the grant view); `now` in unix
/// seconds.
pub fn check(
    device: &Device,
    grant_digest: &str,
    issuer_key_id: &str,
    now: i64,
) -> Result<Checked> {
    check_at_millis(
        device,
        grant_digest,
        issuer_key_id,
        now.saturating_mul(1000),
    )
}

/// [`check`] at a millisecond-precise `now` (unix milliseconds).
pub fn check_at_millis(
    device: &Device,
    grant_digest: &str,
    issuer_key_id: &str,
    now_millis: i64,
) -> Result<Checked> {
    check_inner(device, grant_digest, issuer_key_id, now_millis, None)
}

/// [`check_at_millis`] with check 13 decided against `erasures`, an erasure set read once by
/// the caller for many grants (the grant view); one derivation reads its own.
pub fn check_at_millis_with_erasures(
    device: &Device,
    grant_digest: &str,
    issuer_key_id: &str,
    now_millis: i64,
    erasures: &Erasures,
) -> Result<Checked> {
    check_inner(
        device,
        grant_digest,
        issuer_key_id,
        now_millis,
        Some(erasures),
    )
}

fn check_inner(
    device: &Device,
    grant_digest: &str,
    issuer_key_id: &str,
    now_millis: i64,
    erasures: Option<&Erasures>,
) -> Result<Checked> {
    let now = now_millis.div_euclid(1000);
    let conn = device.storage().connection();
    let layout = Layout::new(device.data_dir());
    let (grant, report) = load_grant(conn, &layout, grant_digest)?;
    match erasures {
        Some(erasures) => check_not_erased_in(conn, &layout, erasures, &grant)?,
        None => check_not_erased(conn, &layout, &grant)?,
    }
    check_human_root(&grant, &report)?;
    check_evidence(&grant, &report)?;
    check_revoked(conn, &layout, &grant)?;
    let (from, until) = grant_window(&grant, now_millis)?;
    let issuer = check_grantee(device, &grant, issuer_key_id)?;
    let (not_before, expires_at) = issuer_window(from, until, &issuer, now)?;
    check_kinds_actions(&grant)?;
    let scope = parse_scope(&strings(&grant.value, "/body/grant/scope"))
        .map_err(|why| refuse(codes::DERIVE_SCOPE, why))?;
    let action = kw_bridge_aw::weave_grant_capability_action(AXIOWEAVE_ACTION)
        .map_err(|e| refuse(codes::DERIVE_MAPPING, e.to_string()))
        .and_then(|a| {
            kw_kernel::parse_action(a).map_err(|e| refuse(codes::DERIVE_MAPPING, e.detail()))
        })?;
    check_uniqueness(conn, &grant, &scope.ticket_ref)?;
    Ok(Checked {
        resource_class: kw_kernel::parse_resource_class(&scope.resource_class)
            .map_err(|e| refuse(codes::DERIVE_SCOPE, e.detail()))?,
        unit: kw_kernel::parse_unit(&scope.unit)
            .map_err(|e| refuse(codes::DERIVE_SCOPE, e.detail()))?,
        ticket_ref: scope.ticket_ref,
        maximum_quantity: scope.maximum_quantity,
        action,
        not_before,
        expires_at,
        grant,
        issuer,
    })
}

/// Deterministic UUIDv4-shaped envelope id of (grant digest, issuer key id).
pub fn envelope_id(grant_digest: &str, issuer_key_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ENVELOPE_ID_LABEL);
    hasher.update(grant_digest.as_bytes());
    hasher.update(b"\n");
    hasher.update(issuer_key_id.as_bytes());
    let hash = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).hyphenated().to_string()
}

/// Assemble and sign the KW-001 envelope (deterministic: same grant, same key, same bytes).
pub fn envelope(checked: &Checked, key: &SigningKey) -> Result<Vec<u8>> {
    let digest = |text: &str| {
        Digest::parse_prefixed(text)
            .map_err(|_| refuse(codes::DERIVE_ADMISSION, format!("{text}: not a digest")))
    };
    let mut envelope = CapabilityEnvelope {
        protocol: CAPABILITY_PROTOCOL.to_owned(),
        version: CAPABILITY_VERSION.to_owned(),
        envelope_id: envelope_id(&checked.grant.digest, &checked.issuer.key_id),
        source: CapabilitySource {
            system: SourceSystem::Axioweave,
            contract_version: SOURCE_CONTRACT_VERSION.to_owned(),
            record_digest: digest(&checked.grant.digest)?,
        },
        authority: CapabilityAuthority {
            issuer_id: checked.issuer.issuer_id.clone(),
            key_id: checked.issuer.key_id.clone(),
            policy_digest: digest(&checked.issuer.policy_digest)?,
            authorization_digest: digest(&checked.grant.digest)?,
        },
        capability: CapabilityGrant {
            ticket_ref: checked.ticket_ref.clone(),
            action: checked.action,
            resource_class: checked.resource_class,
            unit: checked.unit,
            maximum_quantity: checked.maximum_quantity,
        },
        constraints: CapabilityConstraints {
            not_before: checked.not_before.clone(),
            expires_at: checked.expires_at.clone(),
            maximum_offline_uses: issuer::POLICY_MAXIMUM_OFFLINE_USES,
            minimum_witnesses: None,
            allow_pending_review: Some(issuer::POLICY_ALLOW_PENDING_REVIEW),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: CapabilitySignature {
            algorithm: String::new(),
            value: String::new(),
        },
    };
    kw_contract::sign_capability(&mut envelope, key).map_err(|e| {
        refuse(
            codes::DERIVE_ADMISSION,
            format!("[{}] {}", e.code_str(), e.detail()),
        )
    })?;
    envelope.validate_structure().map_err(|e| {
        refuse(
            codes::DERIVE_ADMISSION,
            format!("[{}] {}", e.code_str(), e.detail()),
        )
    })?;
    let mut bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|e| refuse(codes::DERIVE_ADMISSION, e.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Result of a derivation.
#[derive(Clone, Debug)]
pub struct Derived {
    pub grant_digest: String,
    pub envelope_id: String,
    pub capability_digest: String,
    pub outcome: AdmissionOutcome,
    pub issuer_key_id: String,
    pub out: std::path::PathBuf,
}

/// `kw weave grant derive`. Admits the signed KW-001 through [`Device::import_capability`], then
/// writes it to `out` (create-new; an existing file with identical bytes is accepted, so a rerun
/// after a crash completes; nothing is written when admission refuses) and records grant →
/// capability with the admission outcome in the audit row.
pub fn derive(
    device: &mut Device,
    grant_digest: &str,
    key: &SigningKey,
    out: &Path,
    now: i64,
) -> Result<Derived> {
    derive_at_millis(device, grant_digest, key, out, now.saturating_mul(1000))
}

/// [`derive`] at a millisecond-precise `now` (unix milliseconds; the grant window is compared
/// at that precision, database times are whole seconds).
pub fn derive_at_millis(
    device: &mut Device,
    grant_digest: &str,
    key: &SigningKey,
    out: &Path,
    now_millis: i64,
) -> Result<Derived> {
    let now = now_millis.div_euclid(1000);
    let layout = Layout::new(device.data_dir());
    layout.ensure()?;
    let _lock = store::lock(&layout)?;
    let issuer_key_id = issuer::key_id(key);
    let checked = check_at_millis(device, grant_digest, &issuer_key_id, now_millis)?;
    let bytes = envelope(&checked, key)?;
    // The output is decided before admission and written only after it: an existing file must
    // hold exactly these bytes (a rerun after a crash), anything else there refuses now.
    let written = match fsio::read_regular(out, (bytes.len() as u64) + 1) {
        Ok(existing) if existing == bytes => true,
        Ok(_) => {
            return Err(refuse(
                codes::DERIVE_ADMISSION,
                format!(
                    "{} exists with different bytes; choose another --out",
                    out.display()
                ),
            ));
        }
        Err(_) if out.symlink_metadata().is_ok() => {
            return Err(refuse(
                codes::DERIVE_ADMISSION,
                format!("{} exists and is not a regular file", out.display()),
            ));
        }
        Err(_) => false,
    };
    crate::fault("D-after-sign");
    // The same function `kw capability import` calls: signature, trust, policy and time are
    // judged by the kernel, not here.
    let report = device.import_capability(&bytes).map_err(|e| {
        refuse(
            codes::DERIVE_ADMISSION,
            format!("[{}] {}", e.code(), e.detail()),
        )
    })?;
    crate::fault("D-after-admission");
    if !written {
        fsio::write_new(out, &bytes).map_err(|error| {
            IntakeError::new(
                error.code,
                format!(
                    "{}; the derivation is already admitted by the kernel: rerun the same \
                     command with another --out that can be written to finish it (a rerun \
                     derives nothing twice)",
                    error.message
                ),
            )
        })?;
    }
    crate::fault("D-after-write");
    let envelope_id = report.capability.envelope_id.clone();
    let capability_digest = report.capability.canonical_digest.clone();
    let conn = device.storage().connection();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO weave_grant_derivations (grant_digest, grant_origin_project, grant_origin_instance, \
         grant_id, ticket_ref, envelope_id, capability_digest, issuer_key_id, derived_at_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            checked.grant.digest,
            checked.grant.origin_project,
            checked.grant.origin_instance,
            checked.grant.id,
            checked.ticket_ref,
            envelope_id,
            capability_digest,
            issuer_key_id,
            now
        ],
    )?;
    store::audit(
        &tx,
        now,
        "derive",
        &checked.grant.digest,
        report.outcome.as_str(),
        None,
        &envelope_id,
        None,
    )?;
    crate::fault("D-before-record");
    tx.commit()?;
    Ok(Derived {
        grant_digest: checked.grant.digest,
        envelope_id,
        capability_digest,
        outcome: report.outcome,
        issuer_key_id,
        out: out.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    const GOOD: [&str; 5] = [
        "koinoweave.ticket_ref=ticket-1",
        "koinoweave.resource_class=FOOD",
        "koinoweave.unit=RATION",
        "koinoweave.maximum_quantity=120",
        "axioweave.audit=free text = with equals",
    ];

    #[test]
    fn scope_parses_the_four_keys_and_ignores_other_prefixes() {
        let parsed = parse_scope(&scope(&GOOD)).unwrap();
        assert_eq!(
            parsed,
            Scope {
                ticket_ref: "ticket-1".into(),
                resource_class: "FOOD".into(),
                unit: "RATION".into(),
                maximum_quantity: 120
            }
        );
    }

    #[test]
    fn scope_refusals() {
        let mut cases: Vec<Vec<&str>> = Vec::new();
        // Missing key.
        cases.push(GOOD[..3].to_vec());
        // Duplicate key.
        let mut dup = GOOD.to_vec();
        dup.push("koinoweave.unit=RATION");
        cases.push(dup);
        // Unknown koinoweave. key.
        let mut unknown = GOOD.to_vec();
        unknown.push("koinoweave.note=x");
        cases.push(unknown);
        for bad in [
            "koinoweave.maximum_quantity=0",
            "koinoweave.maximum_quantity=0120",
            "koinoweave.maximum_quantity=+120",
            "koinoweave.maximum_quantity=1000000001",
            "koinoweave.maximum_quantity=12.5",
            "koinoweave.maximum_quantity=",
        ] {
            let mut case = GOOD.to_vec();
            case[3] = bad;
            cases.push(case);
        }
        for bad in [
            "koinoweave.ticket_ref=",
            "koinoweave.ticket_ref=a b",
            "koinoweave.ticket_ref=ä",
        ] {
            let mut case = GOOD.to_vec();
            case[0] = bad;
            cases.push(case);
        }
        let mut class = GOOD.to_vec();
        class[1] = "koinoweave.resource_class=food";
        cases.push(class);
        let mut unit = GOOD.to_vec();
        unit[2] = "koinoweave.unit=KILOGRAM";
        cases.push(unit);
        for case in cases {
            assert!(
                parse_scope(&scope(&case)).is_err(),
                "{case:?} must be refused"
            );
        }
        let mut max = GOOD.to_vec();
        max[3] = "koinoweave.maximum_quantity=1000000000";
        assert_eq!(
            parse_scope(&scope(&max)).unwrap().maximum_quantity,
            1_000_000_000
        );
        let long = format!("koinoweave.ticket_ref={}", "a".repeat(257));
        let mut case = scope(&GOOD);
        case[0] = long;
        assert!(parse_scope(&case).is_err());
    }

    #[test]
    fn envelope_id_is_deterministic_and_v4_shaped() {
        let a = envelope_id("sha256:00", "ed25519:aa");
        assert_eq!(a, envelope_id("sha256:00", "ed25519:aa"));
        assert_ne!(a, envelope_id("sha256:00", "ed25519:ab"));
        assert!(kw_contract::is_uuid_v4(&a), "{a}");
    }
}
