// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave grant derive`: turn one received, human-signed Axioweave `weave.grant` into one
//! KW-001 capability signed by the operator's issuer identity, then admit it through the same
//! kernel function as `kw capability import` (ADR 0007, ADR 0011).
//!
//! Signatures are hedged, so signing twice would give two different capabilities under one
//! envelope id. A derivation therefore signs at most once: a repetition after a crash finds the
//! capability in the device's store and finishes with it.
//!
//! Every check re-reads stored originals and re-runs the embedded verifier with the current
//! keyset; no cached verdict is trusted. The checks are numbered as in ADR 0007 (check 13, erasure
//! attested in an accepted import, as in ADR 0008; its placeholders are not re-verified; check 14,
//! a revoked granter key, as in ADR 0011) and each refusal carries its own `KWW-30xx` code.

use crate::erasure::{self, Erasures};
use crate::error::{IntakeError, Result, codes};
use crate::fsio::{self, Original};
use crate::issuer::{self, IssuerDir, IssuerRow};
use crate::keyset;
use crate::retired::RetiredV1Accepted;
use crate::store::{self, ImportRow, Layout};
use hyphaweave_verify::{Report, Verdict};
use kw_contract::{
    BindingRole, CAPABILITY_PROTOCOL, CapabilityAuthority, CapabilityConstraints,
    CapabilityEnvelope, CapabilityGrant, CapabilitySource, Digest, InteropKeyBinding, KeyRef,
    PROTOCOL_VERSION, SignatureBlock, SourceAssurance, SourceSystem, TimePolicy, Timestamp,
    WEAVE_CONTRACT_VERSION,
};
use kw_kernel::{AdmissionOutcome, Device, TrustIssuerView};
use kw_storage::AuthorityState;
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

/// `source.contract_version` of every derived capability.
pub const SOURCE_CONTRACT_VERSION: &str = WEAVE_CONTRACT_VERSION;
/// Domain-separation label of the deterministic envelope id.
pub const ENVELOPE_ID_LABEL: &[u8] = b"koinoweave weave grant derive/2\n";
/// The Axioweave action every ticket-handoff grant stands for (fixed by the J2a contract;
/// the evidence body is never read to learn it).
pub const AXIOWEAVE_ACTION: &str = "AUTHORIZE_TICKET_HANDOFF";
/// Largest `koinoweave.maximum_quantity` accepted.
pub const MAX_QUANTITY: u64 = 1_000_000_000;
/// A key revocation record (check 14).
pub const KIND_KEY_REVOKED: &str = "weave.key.revoked";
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
    /// The trust record of the issuer, with its key in force.
    pub trust: TrustIssuerView,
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

#[cfg(test)]
thread_local! {
    /// Calls of [`recheck`].
    pub(crate) static RECHECKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Re-verify a stored original with the **current** keyset and the predecessor stored at
/// import time. The stored bytes must still hash to the import id.
pub fn recheck(
    conn: &Connection,
    layout: &Layout,
    row: &ImportRow,
    code: &'static str,
) -> Result<Report> {
    #[cfg(test)]
    RECHECKED.set(RECHECKED.get() + 1);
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

pub(crate) fn strings(value: &Value, pointer: &str) -> Vec<String> {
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
    let is_copy = |kind: &Option<String>| kind.as_deref() != Some(erasure::PLACEHOLDER_KIND);
    let live: std::collections::BTreeSet<&str> = rows
        .iter()
        .filter(|(_, _, kind)| is_copy(kind))
        .filter_map(|(_, digest, _)| digest.as_deref())
        .collect();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut counted = 0;
    for of_import in rows.chunk_by(|a, b| a.0 == b.0) {
        let original = store::open_original(conn, layout, &of_import[0].0)?;
        let members = original.as_ref().and_then(Original::members);
        for (import_id, digest, kind) in of_import {
            let digest = digest.as_deref();
            let found = if is_copy(kind) {
                match digest.and_then(|digest| members.as_ref()?.record(digest)) {
                    Some(bytes) => crate::sha256_prefixed(&bytes),
                    None => format!("unreadable copy in {import_id}"),
                }
            } else {
                match erasure::read_placeholder(members.as_ref(), digest) {
                    erasure::Placeholder::Erases(target) if live.contains(target.as_str()) => {
                        continue;
                    }
                    // Another digest under this id (a SHA-256 one no live copy has, or one of
                    // another algorithm that cannot be compared): one more record, fail-closed.
                    erasure::Placeholder::Erases(target)
                    | erasure::Placeholder::OtherDigest(target) => {
                        format!("erased record {target}")
                    }
                    erasure::Placeholder::Unreadable => {
                        format!("unreadable placeholder in {import_id}")
                    }
                }
            };
            seen.insert(found);
            counted += 1;
        }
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
        let original = Original::open(&layout.store(&import.import_id), import.form);
        let members = original.members();
        let unreadable =
            |why: String| refuse(unreadable_code, format!("{}: {why}", import.import_id));
        let read = |digest: &str| -> Result<Vec<u8>> {
            let bytes = members
                .as_ref()
                .and_then(|members| members.record(digest))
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

/// Check 4: an accepted import holds a revocation of this grant. Its `effective_at` does not
/// matter: it refuses derivation before and after. It was valid when it was accepted, so one that
/// cannot be verified now (original changed or gone, keyset changed) refuses as well: nobody
/// lifted it (ADR 0011).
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
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // Each of them refuses, so the first one is enough.
    let Some((import_id, digest, effective_at)) = rows.into_iter().next() else {
        return Ok(());
    };
    let digest = digest.as_deref().unwrap_or("(no digest)");
    let message = match valid_now(conn, layout, &import_id, digest) {
        Ok(()) => format!(
            "{} is revoked by {digest} (effective_at {})",
            grant.digest,
            effective_at.as_deref().unwrap_or("-")
        ),
        Err(why) => format!(
            "{}: its revocation {digest} in accepted import {import_id} cannot be verified \
             now ({why}); it still counts",
            grant.digest
        ),
    };
    Err(refuse(codes::DERIVE_REVOKED, message))
}

/// Does H1 judge this record of an accepted import valid now? Otherwise the reason.
fn valid_now(
    conn: &Connection,
    layout: &Layout,
    import_id: &str,
    digest: &str,
) -> std::result::Result<(), String> {
    valid_in(&report_now(conn, layout, import_id)?, digest)
}

fn report_now(
    conn: &Connection,
    layout: &Layout,
    import_id: &str,
) -> std::result::Result<Report, String> {
    let import = store::get_import(conn, import_id)
        .map_err(|e| e.message)?
        .ok_or("the import is missing")?;
    recheck(conn, layout, &import, codes::DERIVE_REVOKED).map_err(|e| e.message)
}

fn valid_in(report: &Report, digest: &str) -> std::result::Result<(), String> {
    let record = report
        .records
        .iter()
        .find(|r| r.digest.as_deref() == Some(digest));
    match record.map(|r| r.verdict) {
        Some(Verdict::Valid) => Ok(()),
        Some(verdict) => Err(format!("the record is {}", verdict.as_str())),
        None => Err("the record is absent".to_owned()),
    }
}

/// Every `weave.key.revoked` record of every accepted import.
#[derive(Default)]
struct KeyRevocations {
    rows: Vec<KeyRevocation>,
    /// What H1 says now about the imports asked for so far: one verification for each, however
    /// many revocations it has.
    reports: RefCell<BTreeMap<String, std::result::Result<Report, String>>>,
}

struct KeyRevocation {
    import_id: String,
    digest: String,
    /// `None`: the record cannot be read, or its bytes do not have their digest any more.
    body: Option<RevocationBody>,
}

struct RevocationBody {
    key: Option<String>,
    reason: Option<String>,
    effective_at: Option<String>,
}

impl KeyRevocations {
    fn load(conn: &Connection, layout: &Layout) -> Result<Self> {
        let mut statement = conn.prepare(
            "SELECT DISTINCT r.import_id, r.digest FROM weave_import_records r \
             JOIN weave_imports i ON i.import_id = r.import_id \
             WHERE i.state = 'accepted' AND r.kind = ?1 ORDER BY r.import_id, r.digest",
        )?;
        let rows = statement
            .query_map([KIND_KEY_REVOKED], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut revocations = Self::default();
        for of_import in rows.chunk_by(|a, b| a.0 == b.0) {
            let original = store::open_original(conn, layout, &of_import[0].0)?;
            let members = original.as_ref().and_then(Original::members);
            for (import_id, digest) in of_import {
                let digest = digest.as_deref().unwrap_or("(no digest)");
                let value: Option<Value> = members
                    .as_ref()
                    .and_then(|members| members.record(digest))
                    .filter(|bytes| record_digest_of(bytes).as_deref() == Some(digest))
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok());
                let body = value.map(|value| {
                    let member = |pointer: &str| text(&value, pointer).map(str::to_owned);
                    RevocationBody {
                        key: member("/body/key"),
                        reason: member("/body/reason"),
                        effective_at: member("/body/effective_at"),
                    }
                });
                revocations.rows.push(KeyRevocation {
                    import_id: import_id.clone(),
                    digest: digest.to_owned(),
                    body,
                });
            }
        }
        Ok(revocations)
    }

    /// Does H1 judge this one valid now? Otherwise the reason.
    fn valid_now(
        &self,
        conn: &Connection,
        layout: &Layout,
        row: &KeyRevocation,
    ) -> std::result::Result<(), String> {
        let mut reports = self.reports.borrow_mut();
        let report = reports
            .entry(row.import_id.clone())
            .or_insert_with(|| report_now(conn, layout, &row.import_id));
        valid_in(report.as_ref().map_err(Clone::clone)?, &row.digest)
    }
}

/// What the checks read from all accepted imports, whatever the grant. The grant view loads it
/// once for all grants; one derivation loads its own.
pub struct Attested {
    pub erasures: Erasures,
    revocations: KeyRevocations,
}

impl Attested {
    pub fn load(conn: &Connection, layout: &Layout) -> Result<Self> {
        Ok(Self {
            erasures: Erasures::load(conn, layout)?,
            revocations: KeyRevocations::load(conn, layout)?,
        })
    }
}

/// Check 14 (ADR 0011), right after check 13: the key that signed the grant is not revoked in any
/// accepted import. H1 knows only the container it verifies, so a revocation that arrived in
/// another one does not reach the grant by itself.
///
/// `key-compromise` always refuses. `retired` and `other` refuse a grant recorded at or after
/// `effective_at` (H1 section 9.4). Without a readable key a revocation could be about any key,
/// so it refuses every grant; a readable one of another key has no effect.
fn check_granter_key(
    conn: &Connection,
    layout: &Layout,
    revocations: &KeyRevocations,
    grant: &Grant,
) -> Result<()> {
    let actor = text(&grant.value, "/actor/key").unwrap_or("");
    for row in &revocations.rows {
        let refused = |why: String| {
            refuse(
                codes::DERIVE_KEY_REVOKED,
                format!(
                    "{}: key revocation {} in accepted import {} {why}",
                    grant.digest, row.digest, row.import_id
                ),
            )
        };
        let Some(body) = &row.body else {
            return Err(refused(
                "cannot be read; it could be about any key".to_owned(),
            ));
        };
        let Some(key) = &body.key else {
            return Err(refused(
                "names no key; it could be about any key".to_owned(),
            ));
        };
        if key != actor {
            continue;
        }
        revocations
            .valid_now(conn, layout, row)
            .map_err(|why| refused(format!("of the granter key cannot be verified now ({why})")))?;
        let time = |text: Option<&str>| text.and_then(|t| Timestamp::parse(t).ok());
        let effective_at = time(body.effective_at.as_deref());
        let recorded_at = time(text(&grant.value, "/recorded_at"));
        let made_before = match (&recorded_at, &effective_at) {
            (Some(recorded), Some(effective)) => recorded.unix_nanos() < effective.unix_nanos(),
            _ => false,
        };
        let reason = body.reason.as_deref();
        if !(matches!(reason, Some("retired" | "other")) && made_before) {
            return Err(refused(format!(
                "ends the granter key {actor} (reason {}, effective_at {})",
                reason.unwrap_or("-"),
                body.effective_at.as_deref().unwrap_or("-")
            )));
        }
    }
    Ok(())
}

pub(crate) fn unix_ts(unix: i64) -> Result<Timestamp> {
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
/// no window). A start that the operator set does not move `not_before`: it is no limit on what
/// a human authorized earlier. Without bounds in the trust record there are none.
pub(crate) fn issuer_window(
    from: Timestamp,
    until: Timestamp,
    issuer: &TrustIssuerView,
    now: i64,
) -> Result<(Timestamp, Timestamp)> {
    if issuer.valid_from_unix.is_some_and(|start| now < start)
        || issuer.valid_until_unix.is_some_and(|end| now > end)
    {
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

/// Check 6: the grantee is the issuer's WR key, with its declaration ingested, currently bound to
/// an ACTIVE identity whose trust record is not revoked.
fn check_grantee(
    device: &Device,
    grant: &Grant,
    issuer_key_id: &str,
) -> Result<(IssuerRow, TrustIssuerView)> {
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
    let id = &row.issuer_identity_id;
    let trust = issuer_trust(device, id)?;
    let bound = device
        .interop_bindings(id)
        .map_err(grantee_error)?
        .iter()
        .filter_map(|text| InteropKeyBinding::parse(text.as_bytes()).ok())
        .any(|b| b.role == BindingRole::Issuer && b.wr_key_id == issuer_key_id);
    if !bound {
        return Err(refuse(
            codes::DERIVE_GRANTEE,
            format!("{issuer_key_id}: no current binding to {id}"),
        ));
    }
    Ok((row, trust))
}

fn grantee_error(e: kw_kernel::KernelError) -> IntakeError {
    refuse(
        codes::DERIVE_GRANTEE,
        format!("[{}] {}", e.code(), e.detail()),
    )
}

/// The trust record of an issuer whose identity is ACTIVE and not revoked.
pub(crate) fn issuer_trust(device: &Device, id: &str) -> Result<TrustIssuerView> {
    let trust = device
        .list_trusted_issuers()
        .map_err(grantee_error)?
        .into_iter()
        .find(|t| t.identity_id == *id && t.revoked_at_unix.is_none())
        .ok_or_else(|| {
            refuse(
                codes::DERIVE_GRANTEE,
                format!("{id}: not (or no longer) in the KW-001 issuer trust registry"),
            )
        })?;
    if trust.state != kw_contract::IdentityStatus::Active.as_str() {
        return Err(refuse(
            codes::DERIVE_GRANTEE,
            format!("{id}: the issuer identity is {}", trust.state),
        ));
    }
    Ok(trust)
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

/// Check 10.
pub(crate) fn check_not_derived(conn: &Connection, grant_digest: &str) -> Result<()> {
    let derived: Option<String> = conn
        .query_row(
            "SELECT envelope_id FROM weave_grant_derivations WHERE grant_digest = ?1",
            [grant_digest],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(envelope_id) = derived {
        return Err(refuse(
            codes::DERIVE_ALREADY_DERIVED,
            format!(
                "{grant_digest} was already derived as capability {envelope_id}; a grant is \
                 derived once"
            ),
        ));
    }
    Ok(())
}

/// Checks 10 and 11 (database facts; check 12 is in `load_grant`).
fn check_uniqueness(conn: &Connection, grant: &Grant, ticket_ref: &str) -> Result<()> {
    check_not_derived(conn, &grant.digest)?;
    let other_index: i64 = conn.query_row(
        "SELECT COUNT(*) FROM weave_import_records r JOIN weave_imports i ON i.import_id = r.import_id \
         WHERE i.state = 'accepted' AND r.grant_action = 'grant' AND r.origin_project = ?1 \
           AND r.origin_instance = ?2 AND r.ticket_ref = ?3 AND r.record_id <> ?4",
        rusqlite::params![grant.origin_project, grant.origin_instance, ticket_ref, grant.id],
        |row| row.get(0),
    )?;
    let other_derived: i64 = conn.query_row(
        // Or of any `weave-record/2` identity of this project: it has another name there.
        "SELECT COUNT(*) FROM weave_grant_derivations WHERE grant_origin_project = ?1 \
         AND (grant_origin_instance = ?2 OR grant_origin_instance LIKE 'weave-id:%') \
         AND ticket_ref = ?3",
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

/// A derivation that was interrupted after admission left its capability in the store. If the
/// authority has been revoked since (a recovery of the issuer), there is nothing to finish: the
/// capability allows nothing any more, and one grant never gives a second one.
pub(crate) fn check_not_ended(
    conn: &Connection,
    grant_digest: &str,
    issuer_identity_id: &str,
) -> Result<()> {
    let envelope_id = envelope_id(grant_digest, issuer_identity_id);
    let state = kw_storage::get_capability_by_envelope_id(conn, issuer_identity_id, &envelope_id)?
        .map(|row| row.authority_state);
    if state == Some(AuthorityState::Revoked) {
        return Err(admission(format!(
            "an interrupted derivation of {grant_digest} admitted capability {envelope_id}, and \
             its authority is REVOKED since; it cannot be used and is not derived again. A new \
             grant is needed"
        )));
    }
    Ok(())
}

const ACTION_START: &str = "derive-start";

/// Write down what is about to be admitted. The row in `weave_grant_derivations` comes last, so
/// until then only this one says which grant and ticket an admitted capability has used up.
fn note_started(conn: &Connection, now: i64, basis: &Basis, issuer_id: &str) -> Result<()> {
    let detail = serde_json::json!({
        "instance": basis.origin_instance,
        "issuer": issuer_id,
        "project": basis.origin_project,
        "ticket_ref": basis.capability.ticket_ref,
    });
    store::audit(
        conn,
        now,
        ACTION_START,
        &basis.grant_digest,
        "started",
        None,
        &detail.to_string(),
        None,
    )
}

/// An interrupted derivation that got as far as an admitted capability has used up its grant, also
/// for another issuer, and its ticket, also for the other version of the format. Two grants of one
/// version with one ticket are refused before.
fn check_not_started(conn: &Connection, basis: &Basis, issuer_id: &str) -> Result<()> {
    let mut statement =
        conn.prepare("SELECT subject, detail FROM weave_intake_audit WHERE action = ?1")?;
    let rows = statement
        .query_map([ACTION_START], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<Vec<(String, String)>, _>>()?;
    let is_v2 = |instance: &str| instance.starts_with("weave-id:");
    for (grant_digest, detail) in rows {
        let damaged =
            || IntakeError::storage(format!("the audit row of {grant_digest} is damaged"));
        let detail: Value = serde_json::from_str(&detail).map_err(|_| damaged())?;
        let member = |name: &str| detail[name].as_str().ok_or_else(damaged);
        let (issuer, instance) = (member("issuer")?, member("instance")?);
        let same_grant = grant_digest == basis.grant_digest && issuer != issuer_id;
        let same_ticket = grant_digest != basis.grant_digest
            && member("project")? == basis.origin_project
            && (instance == basis.origin_instance
                || is_v2(instance) != is_v2(&basis.origin_instance))
            && member("ticket_ref")? == basis.capability.ticket_ref;
        if !same_grant && !same_ticket {
            continue;
        }
        let envelope_id = envelope_id(&grant_digest, issuer);
        if kw_storage::get_capability_by_envelope_id(conn, issuer, &envelope_id)?.is_none() {
            // It stopped before the admission: nothing is used up.
            continue;
        }
        let code = if same_grant {
            codes::DERIVE_ALREADY_DERIVED
        } else {
            codes::DERIVE_TICKET_REUSED
        };
        return Err(refuse(
            code,
            format!(
                "an interrupted derivation of {grant_digest} by {issuer} already admitted \
                 capability {envelope_id}; repeat that command to finish it"
            ),
        ));
    }
    Ok(())
}

/// Run checks 1–14 without signing anything (also used by the grant view); `now` in unix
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

/// [`check_at_millis`] with checks 13 and 14 decided against `attested`, read once by the caller
/// for many grants.
pub fn check_at_millis_with(
    device: &Device,
    grant_digest: &str,
    issuer_key_id: &str,
    now_millis: i64,
    attested: &Attested,
) -> Result<Checked> {
    check_inner(
        device,
        grant_digest,
        issuer_key_id,
        now_millis,
        Some(attested),
    )
}

fn check_inner(
    device: &Device,
    grant_digest: &str,
    issuer_key_id: &str,
    now_millis: i64,
    attested: Option<&Attested>,
) -> Result<Checked> {
    let now = now_millis.div_euclid(1000);
    let conn = device.storage().connection();
    let layout = Layout::new(device.data_dir());
    let (grant, report) = load_grant(conn, &layout, grant_digest)?;
    let loaded;
    let attested = match attested {
        Some(attested) => attested,
        None => {
            loaded = Attested::load(conn, &layout)?;
            &loaded
        }
    };
    check_not_erased_in(conn, &layout, &attested.erasures, &grant)?;
    check_granter_key(conn, &layout, &attested.revocations, &grant)?;
    check_human_root(&grant, &report)?;
    check_evidence(&grant, &report)?;
    check_revoked(conn, &layout, &grant)?;
    let (from, until) = grant_window(&grant, now_millis)?;
    let (issuer, trust) = check_grantee(device, &grant, issuer_key_id)?;
    let (not_before, expires_at) = issuer_window(from, until, &trust, now)?;
    check_kinds_actions(&grant)?;
    let scope = parse_scope(&strings(&grant.value, "/body/grant/scope"))
        .map_err(|why| refuse(codes::DERIVE_SCOPE, why))?;
    let action = kw_bridge_aw::weave_grant_capability_action(AXIOWEAVE_ACTION)
        .map_err(|e| refuse(codes::DERIVE_MAPPING, e.to_string()))
        .and_then(|a| {
            kw_kernel::parse_action(a).map_err(|e| refuse(codes::DERIVE_MAPPING, e.detail()))
        })?;
    check_uniqueness(conn, &grant, &scope.ticket_ref)?;
    check_not_ended(conn, &grant.digest, &issuer.issuer_identity_id)?;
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
        trust,
    })
}

/// Deterministic UUIDv4-shaped envelope id of (grant digest, issuer identity id). It does not
/// depend on the issuer's key, so a derivation repeated after a rotation finds the first one.
pub fn envelope_id(grant_digest: &str, issuer_identity_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ENVELOPE_ID_LABEL);
    hasher.update(grant_digest.as_bytes());
    hasher.update(b"\n");
    hasher.update(issuer_identity_id.as_bytes());
    let hash = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    let parts = [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ];
    parts.join("-")
}

pub(crate) fn admission(error: impl std::fmt::Display) -> IntakeError {
    refuse(codes::DERIVE_ADMISSION, error.to_string())
}

/// What the checks of either version of the format give for the KW-001 capability and the record
/// of its derivation.
pub(crate) struct Basis {
    pub grant_digest: String,
    pub origin_project: String,
    pub origin_instance: String,
    pub grant_id: String,
    /// The name of the grantee in the format.
    pub grantee: String,
    pub source: CapabilitySource,
    pub policy_digest: String,
    pub capability: CapabilityGrant,
    pub not_before: Timestamp,
    pub expires_at: Timestamp,
}

fn digest(text: &str) -> Result<Digest> {
    Digest::parse_prefixed(text).map_err(|_| admission(format!("{text}: not a digest")))
}

impl Checked {
    fn basis(self) -> Result<Basis> {
        Ok(Basis {
            source: CapabilitySource {
                system: SourceSystem::Axioweave,
                contract_version: SOURCE_CONTRACT_VERSION.to_owned(),
                record_digest: digest(&self.grant.digest)?,
                // All that a grant carries is Ed25519.
                assurance: SourceAssurance::ClassicalOnly,
            },
            grant_digest: self.grant.digest,
            origin_project: self.grant.origin_project,
            origin_instance: self.grant.origin_instance,
            grant_id: self.grant.id,
            grantee: self.issuer.wr_key_id,
            policy_digest: self.issuer.policy_digest,
            capability: CapabilityGrant {
                ticket_ref: self.ticket_ref,
                action: self.action,
                resource_class: self.resource_class,
                unit: self.unit,
                maximum_quantity: self.maximum_quantity,
            },
            not_before: self.not_before,
            expires_at: self.expires_at,
        })
    }
}

/// The KW-001 envelope for a checked grant, not signed yet.
fn unsigned_envelope(basis: &Basis, signer: &KeyRef) -> Result<CapabilityEnvelope> {
    Ok(CapabilityEnvelope {
        protocol: CAPABILITY_PROTOCOL.to_owned(),
        version: PROTOCOL_VERSION.to_owned(),
        envelope_id: envelope_id(&basis.grant_digest, signer.identity_id.as_str()),
        source: basis.source.clone(),
        authority: CapabilityAuthority {
            issuer_id: signer.identity_id.clone(),
            policy_digest: digest(&basis.policy_digest)?,
            authorization_digest: basis.source.record_digest,
        },
        capability: basis.capability.clone(),
        constraints: CapabilityConstraints {
            not_before: basis.not_before.clone(),
            expires_at: basis.expires_at.clone(),
            maximum_offline_uses: issuer::POLICY_MAXIMUM_OFFLINE_USES,
            minimum_witnesses: None,
            allow_pending_review: Some(issuer::POLICY_ALLOW_PENDING_REVIEW),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: SignatureBlock::unsigned(signer.clone()),
    })
}

/// The capability as this device stores it, if a derivation got that far, and its content digest.
fn stored(
    conn: &Connection,
    issuer_identity_id: &str,
    envelope_id: &str,
) -> Result<Option<(CapabilityEnvelope, String)>> {
    let Some(row) =
        kw_storage::get_capability_by_envelope_id(conn, issuer_identity_id, envelope_id)?
    else {
        return Ok(None);
    };
    let envelope = CapabilityEnvelope::parse(row.canonical_json.as_bytes()).map_err(admission)?;
    Ok(Some((envelope, row.content_digest)))
}

/// The bytes of `--out`. They depend only on the stored capability.
fn file_bytes(envelope: &CapabilityEnvelope) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(envelope).map_err(admission)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// `true` if the output is there already, with exactly these bytes. Anything else there refuses.
fn already_written(out: &Path, bytes: &[u8]) -> Result<bool> {
    if out.symlink_metadata().is_err() {
        return Ok(false);
    }
    match fsio::read_regular(out, (bytes.len() as u64) + 1) {
        Ok(existing) if existing == bytes => Ok(true),
        Ok(_) => Err(admission(format!(
            "{} exists with different bytes; choose another --out",
            out.display()
        ))),
        Err(_) => Err(admission(format!(
            "{} exists and is not a regular file of the same size",
            out.display()
        ))),
    }
}

/// Result of a derivation.
#[derive(Clone, Debug)]
pub struct Derived {
    pub grant_digest: String,
    pub envelope_id: String,
    pub capability_digest: String,
    /// `ALREADY_INGESTED` when an interrupted derivation was finished.
    pub outcome: AdmissionOutcome,
    /// Authority of the stored capability; only `ACTIVE` can be used in a delivery.
    pub authority_state: AuthorityState,
    pub issuer_identity_id: String,
    /// The name of the grantee in the format: a WR key id or a weave identity.
    pub issuer_wr_key_id: String,
    pub out: std::path::PathBuf,
}

/// `kw weave grant derive`. Signs the KW-001, admits it through [`Device::import_capability`],
/// writes it to `out` (nothing is written when admission refuses) and records grant → capability
/// with the admission outcome in the audit row.
///
/// Repeated after a crash it signs nothing: a capability with this envelope id in the store must
/// be the one for this grant, and `out` is written from it. A file that is at `out` before the
/// first signature refuses, later only if it is not the stored capability.
pub fn derive(
    device: &mut Device,
    grant_digest: &str,
    issuer: &IssuerDir,
    out: &Path,
    now: i64,
    accepted: RetiredV1Accepted,
) -> Result<Derived> {
    let millis = now.saturating_mul(1000);
    derive_at_millis(device, grant_digest, issuer, out, millis, accepted)
}

/// [`derive()`] at a millisecond-precise `now` (unix milliseconds; the grant window is compared
/// at that precision, database times are whole seconds).
pub fn derive_at_millis(
    device: &mut Device,
    grant_digest: &str,
    issuer: &IssuerDir,
    out: &Path,
    now_millis: i64,
    _: RetiredV1Accepted,
) -> Result<Derived> {
    let layout = Layout::new(device.data_dir());
    layout.ensure()?;
    let _lock = store::lock(&layout)?;
    let checked = check_at_millis(device, grant_digest, &issuer.wr_key_id(), now_millis)?;
    sign_and_admit(device, &checked.basis()?, issuer, out, now_millis)
}

/// The part of a derivation that changes something, after all checks and under the intake lock.
pub(crate) fn sign_and_admit(
    device: &mut Device,
    basis: &Basis,
    issuer: &IssuerDir,
    out: &Path,
    now_millis: i64,
) -> Result<Derived> {
    let now = now_millis.div_euclid(1000);
    issuer::check_in_force(device, issuer)
        .map_err(|error| refuse(codes::DERIVE_GRANTEE, error.message))?;
    let mut expected = unsigned_envelope(basis, issuer.signer())?;
    let envelope_id = expected.envelope_id.clone();
    let issuer_id = expected.authority.issuer_id.to_string();

    let mut outcome = AdmissionOutcome::AlreadyIngested;
    let mut found = stored(device.storage().connection(), &issuer_id, &envelope_id)?;
    if found.is_none() {
        check_not_started(device.storage().connection(), basis, &issuer_id)?;
        if out.symlink_metadata().is_ok() {
            return Err(admission(format!(
                "{} exists already; choose another --out",
                out.display()
            )));
        }
        let policy = device
            .crypto_policy()
            .map_err(|e| admission(format!("[{}] {}", e.code(), e.detail())))?;
        kw_contract::sign_capability(&mut expected, issuer.signing_key(), &policy)
            .map_err(|e| admission(format!("[{}] {}", e.code_str(), e.detail())))?;
        crate::fault("D-after-sign");
        note_started(device.storage().connection(), now, basis, &issuer_id)?;
        // The same function `kw capability import` calls: signature, trust, policy and time are
        // judged by the kernel, not here.
        let bytes = serde_json::to_vec(&expected).map_err(admission)?;
        let report = device
            .import_capability(&bytes)
            .map_err(|e| admission(format!("[{}] {}", e.code(), e.detail())))?;
        crate::fault("D-after-admission");
        outcome = report.outcome;
        found = stored(device.storage().connection(), &issuer_id, &envelope_id)?;
    }
    let (capability, capability_digest) =
        found.ok_or_else(|| admission("the admitted capability is not in the store"))?;
    if capability.authority.issuer_id != expected.authority.issuer_id
        || capability.source.record_digest != expected.source.record_digest
        || capability.capability != expected.capability
    {
        return Err(admission(format!(
            "the stored capability {envelope_id} is not the one this grant gives; nothing is \
             signed or written"
        )));
    }

    let bytes = file_bytes(&capability)?;
    if !already_written(out, &bytes)? {
        kw_storage::files::write_new(out, &bytes).map_err(|error| {
            IntakeError::storage(format!(
                "{error}; the derivation is already admitted by the kernel: rerun the same \
                 command with another --out that can be written to finish it (a rerun \
                 derives nothing twice)"
            ))
        })?;
    }
    crate::fault("D-after-write");
    let conn = device.storage().connection();
    let authority_state =
        kw_storage::get_capability_by_envelope_id(conn, &issuer_id, &envelope_id)?
            .ok_or_else(|| admission("the admitted capability is not in the store"))?
            .authority_state;
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO weave_grant_derivations (grant_digest, grant_origin_project, grant_origin_instance, \
         grant_id, ticket_ref, envelope_id, capability_digest, issuer_identity_id, issuer_wr_key_id, \
         derived_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            basis.grant_digest,
            basis.origin_project,
            basis.origin_instance,
            basis.grant_id,
            basis.capability.ticket_ref,
            envelope_id,
            capability_digest,
            issuer_id,
            basis.grantee,
            now
        ],
    )?;
    store::audit(
        &tx,
        now,
        "derive",
        &basis.grant_digest,
        outcome.as_str(),
        None,
        &envelope_id,
        None,
    )?;
    crate::fault("D-before-record");
    tx.commit()?;
    Ok(Derived {
        grant_digest: basis.grant_digest.clone(),
        envelope_id,
        capability_digest,
        outcome,
        authority_state,
        issuer_identity_id: issuer_id,
        issuer_wr_key_id: basis.grantee.clone(),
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
        let a = envelope_id("sha256:00", "kwid2:sha256:aa");
        assert_eq!(a, envelope_id("sha256:00", "kwid2:sha256:aa"));
        assert_ne!(a, envelope_id("sha256:00", "kwid2:sha256:ab"));
        assert!(kw_contract::is_uuid_v4(&a), "{a}");
    }
}
