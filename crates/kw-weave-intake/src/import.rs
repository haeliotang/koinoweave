// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave import`, `kw weave pending`, `kw weave verify` (J1b F1–F9, K1–K4; ADR 0007).

use crate::decide::{self, Decision, SimulatedKey};
use crate::error::{IntakeError, Result, codes};
use crate::fsio::{self, Form, Members, Original, Staged};
use crate::keyset::{self, KeyFile};
use crate::retired::RetiredV1Accepted;
use crate::rooted;
use crate::store::{self, ImportRow, Layout};
use hyphaweave_verify::{ContainerInput, Report, json, limits, report_json};
use kw_bridge_weave::sidecar::{self, BindingStatus};
use rusqlite::Connection;
use std::fs;
use std::path::Path;

/// What happened to one container.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// `accepted`, `pending`, `rejected`, `duplicate`.
    pub decision: &'static str,
    pub import_id: Option<String>,
    pub manifest_digest: Option<String>,
    /// `KWW-` code of a refusal or of a fork.
    pub code: Option<&'static str>,
    pub message: String,
    /// `first`, `extends <digest>`, `new chain head`, `fork of <digest>`.
    pub chain: Option<String>,
    pub simulated: Vec<SimulatedKey>,
    pub exit: i32,
    /// `sha256:<hex>` of the stored H1 report of a refusal (the audit row carries it too).
    pub report_sha256: Option<String>,
}

impl Outcome {
    fn rejected(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            decision: "rejected",
            import_id: None,
            manifest_digest: None,
            code: Some(code),
            message: message.into(),
            chain: None,
            simulated: Vec::new(),
            exit: if code == codes::IMPORT_USAGE {
                crate::exit::USAGE
            } else {
                crate::exit::REJECTED
            },
            report_sha256: None,
        }
    }
}

/// Facts read from a manifest with the embedded verifier's parser (never serde_json).
#[derive(Clone, Debug, Default)]
pub struct ManifestFacts {
    pub origin_project: Option<String>,
    pub origin_instance: Option<String>,
    pub previous_digest: Option<String>,
}

pub fn manifest_facts(root: &Path, form: Form) -> ManifestFacts {
    if crate::injected("I-facts-unreadable") {
        return ManifestFacts::default();
    }
    let Some(bytes) = fsio::read_member(root, form, "manifest.json", limits::MAX_MANIFEST_BYTES)
    else {
        return ManifestFacts::default();
    };
    let Ok(object) = json::parse_object(&bytes) else {
        return ManifestFacts::default();
    };
    let origin = object.get_object("origin");
    ManifestFacts {
        origin_project: origin.and_then(|o| o.get_str("project")).map(str::to_owned),
        origin_instance: origin
            .and_then(|o| o.get_str("instance"))
            .map(str::to_owned),
        previous_digest: object
            .get_object("previous_manifest")
            .and_then(|p| p.get_str("digest"))
            .map(str::to_owned),
    }
}

/// The stored predecessor named by a manifest: `Ok(None)` for a chain head, an error when the
/// predecessor has not been accepted (F6).
pub fn find_previous(
    conn: &Connection,
    layout: &Layout,
    facts: &ManifestFacts,
) -> Result<Option<(ImportRow, ContainerInput)>> {
    let Some(previous) = &facts.previous_digest else {
        return Ok(None);
    };
    let Some(row) = store::accepted_by_manifest(conn, previous)? else {
        return Err(IntakeError::new(
            codes::IMPORT_PREDECESSOR_MISSING,
            format!("predecessor {previous} has not been accepted; import it first"),
        ));
    };
    let input = fsio::stored_input(&layout.store(&row.import_id), row.form)?;
    Ok(Some((row, input)))
}

/// Per-record index rows derived from a report and the stored bytes.
struct IndexRow {
    origin_project: Option<String>,
    origin_instance: Option<String>,
    record_id: Option<String>,
    kind: Option<String>,
    digest: Option<String>,
    verdict: String,
    errors: String,
    notices: String,
    grant_action: Option<String>,
    ticket_ref: Option<String>,
    revokes: Option<(String, String, String, String)>,
    /// Of a grant revocation or a key revocation.
    effective_at: Option<String>,
    revoked_key_id: Option<String>,
    revoked_key_reason: Option<String>,
}

fn index_rows(report: &Report, original: Option<&Members>) -> Vec<IndexRow> {
    report
        .records
        .iter()
        .map(|record| {
            let mut row = IndexRow {
                origin_project: record.origin.as_ref().map(|o| o.project.clone()),
                origin_instance: record.origin.as_ref().map(|o| o.instance.clone()),
                record_id: record.id.clone(),
                kind: record.kind.clone(),
                digest: record.digest.clone(),
                verdict: record.verdict.as_str().to_owned(),
                errors: record.errors.join(","),
                notices: record.notices.join(","),
                grant_action: None,
                ticket_ref: None,
                revokes: None,
                effective_at: None,
                revoked_key_id: None,
                revoked_key_reason: None,
            };
            if record.kind.as_deref() == Some(crate::derive::KIND_KEY_REVOKED)
                && let Some(digest) = &record.digest
                && let Some(bytes) = original.and_then(|original| original.record(digest))
                && let Ok(object) = json::parse_object(&bytes)
                && let Some(body) = object.get_object("body")
            {
                row.revoked_key_id = body.get_str("key").map(str::to_owned);
                row.revoked_key_reason = body.get_str("reason").map(str::to_owned);
                row.effective_at = body.get_str("effective_at").map(str::to_owned);
            }
            if record.kind.as_deref() == Some("weave.grant")
                && let Some(digest) = &record.digest
                && let Some(bytes) = original.and_then(|original| original.record(digest))
                && let Ok(object) = json::parse_object(&bytes)
                && let Some(body) = object.get_object("body")
            {
                row.grant_action = body.get_str("action").map(str::to_owned);
                if let Some(grant) = body.get_object("grant") {
                    row.ticket_ref = grant.get_array("scope").and_then(|scope| {
                        scope.iter().filter_map(|s| s.as_str()).find_map(|s| {
                            s.strip_prefix("koinoweave.ticket_ref=").map(str::to_owned)
                        })
                    });
                }
                if let Some(revoke) = body.get_object("revoke") {
                    row.effective_at = revoke.get_str("effective_at").map(str::to_owned);
                    if let Some(target) = revoke.get_object("revokes") {
                        let origin = target.get_object("origin");
                        row.revokes = Some((
                            origin
                                .and_then(|o| o.get_str("project"))
                                .unwrap_or("")
                                .to_owned(),
                            origin
                                .and_then(|o| o.get_str("instance"))
                                .unwrap_or("")
                                .to_owned(),
                            target.get_str("id").unwrap_or("").to_owned(),
                            target.get_str("digest").unwrap_or("").to_owned(),
                        ));
                    }
                }
            }
            row
        })
        .collect()
}

/// Everything [`admit`] needs to commit one container.
struct Admission<'a> {
    import_id: &'a str,
    form: Form,
    facts: &'a ManifestFacts,
    origin_project: &'a str,
    origin_instance: &'a str,
    manifest_digest: &'a str,
    previous: Option<&'a ImportRow>,
    keyset_digest: &'a str,
    report: &'a Report,
    report_sha: &'a str,
    state: &'a str,
    simulated: &'a [SimulatedKey],
}

/// Chain classification for an accepted container (F6).
fn classify_chain(conn: &Connection, admission: &Admission<'_>) -> Result<(String, bool)> {
    let project = admission.origin_project;
    let instance = admission.origin_instance;
    let mut statement = conn.prepare(
        "SELECT manifest_digest FROM weave_chain_heads WHERE origin_project = ?1 AND origin_instance = ?2",
    )?;
    let heads = statement
        .query_map([project, instance], |row| row.get(0))?
        .collect::<std::result::Result<Vec<String>, _>>()?;
    drop(statement);
    Ok(match admission.previous {
        Some(previous) if heads.contains(&previous.manifest_digest) => {
            (format!("extends {}", previous.manifest_digest), false)
        }
        Some(previous) => (format!("fork of {}", previous.manifest_digest), true),
        None if heads.is_empty() => ("first".to_owned(), false),
        None => ("new chain head".to_owned(), false),
    })
}

/// The one acceptance function shared by import and promote: index, chain heads and the
/// import row in one transaction (the journal row, when given, is deleted in it too).
fn admit(
    conn: &Connection,
    layout: &Layout,
    admission: &Admission<'_>,
    journal: Option<&str>,
    now: i64,
) -> Result<(String, bool)> {
    let root = layout.store(admission.import_id);
    let (chain, fork) = if admission.state == "accepted" {
        classify_chain(conn, admission)?
    } else {
        ("pending".to_owned(), false)
    };
    let project = admission.origin_project;
    let instance = admission.origin_instance;
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM weave_import_records WHERE import_id = ?1",
        [admission.import_id],
    )?;
    tx.execute(
        "DELETE FROM weave_pending_keys WHERE import_id = ?1",
        [admission.import_id],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO weave_imports (import_id, state, form, origin_project, origin_instance, \
         manifest_digest, previous_manifest_digest, previous_import_id, keyset_digest, report_sha256, \
         verdict, chain_note, imported_at_unix, accepted_at_unix) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, \
                 COALESCE((SELECT imported_at_unix FROM weave_imports WHERE import_id = ?1), ?13), ?14)",
        rusqlite::params![
            admission.import_id,
            admission.state,
            admission.form.as_str(),
            project,
            instance,
            admission.manifest_digest,
            admission.facts.previous_digest,
            admission.previous.map(|p| p.import_id.clone()),
            admission.keyset_digest,
            admission.report_sha,
            admission.report.verdict.as_str(),
            chain,
            now,
            (admission.state == "accepted").then_some(now),
        ],
    )?;
    let original = Original::open(&root, admission.form);
    for (position, row) in index_rows(admission.report, original.members().as_ref())
        .iter()
        .enumerate()
    {
        let (rp, ri, rid, rd) = match &row.revokes {
            Some((p, i, id, d)) => (Some(p), Some(i), Some(id), Some(d)),
            None => (None, None, None, None),
        };
        tx.execute(
            "INSERT INTO weave_import_records (import_id, position, origin_project, origin_instance, \
             record_id, kind, digest, verdict, errors, notices, grant_action, ticket_ref, \
             revokes_origin_project, revokes_origin_instance, revokes_id, revokes_digest, effective_at, \
             revoked_key_id, revoked_key_reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            rusqlite::params![
                admission.import_id,
                position as i64,
                row.origin_project,
                row.origin_instance,
                row.record_id,
                row.kind,
                row.digest,
                row.verdict,
                row.errors,
                row.notices,
                row.grant_action,
                row.ticket_ref,
                rp,
                ri,
                rid,
                rd,
                row.effective_at,
                row.revoked_key_id,
                row.revoked_key_reason,
            ],
        )?;
    }
    for key in admission.simulated {
        tx.execute(
            "INSERT OR REPLACE INTO weave_pending_keys (import_id, record_digest, key_id, key_type) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![admission.import_id, key.record_digest, key.key_id, key.key_type],
        )?;
    }
    let mut superseded = Vec::new();
    if admission.state == "accepted" {
        if let Some(previous) = admission.previous
            && !fork
        {
            tx.execute(
                "DELETE FROM weave_chain_heads WHERE origin_project = ?1 AND origin_instance = ?2 AND manifest_digest = ?3",
                rusqlite::params![project, instance, previous.manifest_digest],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO weave_chain_heads (origin_project, origin_instance, manifest_digest, import_id) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![project, instance, admission.manifest_digest, admission.import_id],
        )?;
        // K1 ②: a valid arrival supersedes a pending entry with the same manifest digest.
        let mut statement = tx.prepare(
            "SELECT import_id FROM weave_imports WHERE manifest_digest = ?1 AND state = 'pending' AND import_id <> ?2",
        )?;
        superseded = statement
            .query_map([admission.manifest_digest, admission.import_id], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(statement);
        for id in &superseded {
            tx.execute("DELETE FROM weave_imports WHERE import_id = ?1", [id])?;
            tx.execute(
                "DELETE FROM weave_import_records WHERE import_id = ?1",
                [id],
            )?;
            tx.execute("DELETE FROM weave_pending_keys WHERE import_id = ?1", [id])?;
        }
    }
    store::audit(
        &tx,
        now,
        "admit",
        admission.import_id,
        admission.state,
        fork.then_some(codes::IMPORT_FORK),
        &format!(
            "manifest {} ({chain}); superseded pending: {}",
            admission.manifest_digest,
            superseded.len()
        ),
        Some(admission.report_sha),
    )?;
    if let Some(op) = journal {
        store::journal_end(&tx, op)?;
    }
    crate::fault("I-before-commit");
    tx.commit()?;
    crate::fault("I-after-commit");
    for id in superseded {
        let _ = fs::remove_dir_all(layout.store(&id));
    }
    Ok((chain, fork))
}

fn outcome_for(
    decision: &'static str,
    import_id: &str,
    manifest: &str,
    chain: Option<(String, bool)>,
    simulated: Vec<SimulatedKey>,
) -> Outcome {
    let fork = chain.as_ref().is_some_and(|(_, fork)| *fork);
    Outcome {
        decision,
        import_id: Some(import_id.to_owned()),
        manifest_digest: Some(manifest.to_owned()),
        code: fork.then_some(codes::IMPORT_FORK),
        message: match decision {
            "pending" => "held in the pending-trust area; not accepted".to_owned(),
            _ if fork => "accepted, but it forks an existing chain of this origin".to_owned(),
            _ => "accepted".to_owned(),
        },
        chain: chain.map(|(note, _)| note),
        simulated,
        exit: match decision {
            "pending" => crate::exit::PENDING,
            _ if fork => crate::exit::FORK,
            _ => crate::exit::ACCEPTED,
        },
        report_sha256: None,
    }
}

/// `kw weave import <dir|zip>`.
pub fn import(
    conn: &Connection,
    data_dir: &Path,
    input: &Path,
    now: i64,
    _: RetiredV1Accepted,
) -> Result<Outcome> {
    let layout = Layout::new(data_dir);
    let _lock = store::lock(&layout)?;
    store::recover(conn, &layout)?;
    let op = store::op_id()?;
    let staging = store::staging_path(&layout, &op);
    store::journal_begin(conn, &op, "import", &staging, now)?;
    crate::fault("I-journal");
    let result = import_locked(conn, &layout, input, &op, &staging, now);
    // Whatever happened, no temporary survives and the journal row is gone.
    let _ = fs::remove_dir_all(&staging);
    store::journal_end(conn, &op)?;
    let outcome = result?;
    if outcome.decision == "rejected" {
        store::audit(
            conn,
            now,
            "import",
            &input.to_string_lossy(),
            "rejected",
            outcome.code,
            &outcome.message,
            outcome.report_sha256.as_deref(),
        )?;
    }
    Ok(outcome)
}

fn import_locked(
    conn: &Connection,
    layout: &Layout,
    input: &Path,
    op: &str,
    staging: &Path,
    now: i64,
) -> Result<Outcome> {
    let staged = match fsio::stage_input(input, staging, crate::DEVICE_MAX_CONTAINER_BYTES) {
        Ok(staged) => staged,
        Err(error)
            if error.code == codes::IMPORT_INPUT_REFUSED
                || error.code == codes::IMPORT_TOO_LARGE =>
        {
            return Ok(Outcome::rejected(error.code, error.message));
        }
        Err(error) => return Err(error),
    };
    crate::fault("I-staged");
    let import_id = staged.content_id();
    if let Some(existing) = store::get_import(conn, &import_id)?
        && existing.state == "accepted"
    {
        return Ok(Outcome {
            decision: "duplicate",
            import_id: Some(import_id),
            manifest_digest: Some(existing.manifest_digest),
            code: None,
            message: "already imported (identical bytes)".to_owned(),
            chain: None,
            simulated: Vec::new(),
            exit: crate::exit::ACCEPTED,
            report_sha256: None,
        });
    }
    let facts = manifest_facts(&staged.root, staged.form);
    let previous = match find_previous(conn, layout, &facts) {
        Ok(previous) => previous,
        Err(error) if error.code == codes::IMPORT_PREDECESSOR_MISSING => {
            return Ok(Outcome::rejected(error.code, error.message));
        }
        Err(error) => return Err(error),
    };
    let keyset = keyset::current(layout)?;
    judge_and_store(
        conn,
        layout,
        &staged,
        &import_id,
        &facts,
        previous,
        &keyset,
        Some(op),
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn judge_and_store(
    conn: &Connection,
    layout: &Layout,
    staged: &Staged,
    import_id: &str,
    facts: &ManifestFacts,
    previous: Option<(ImportRow, ContainerInput)>,
    keyset: &[KeyFile],
    op: Option<&str>,
    now: i64,
) -> Result<Outcome> {
    let input = staged.input();
    let previous_input = previous.as_ref().map(|(_, input)| input.clone());
    let report = match hyphaweave_verify::verify_container(
        input.clone(),
        &keyset::options(keyset, previous_input.clone()),
    ) {
        Ok(report) => report,
        Err(error) => {
            return Ok(Outcome::rejected(
                codes::IMPORT_USAGE,
                format!("H1 usage error: {error}"),
            ));
        }
    };
    let report_bytes = report_json::to_bytes(&report);
    let manifest = report
        .container
        .as_ref()
        .and_then(|c| c.manifest_digest.clone())
        .unwrap_or_default();
    let decision = {
        let original = Original::open(&staged.root, staged.form);
        let members = original.members();
        let read = |digest: &str| members.as_ref()?.record(digest);
        match decide::decide(&report, &input, keyset, previous_input.as_ref(), &read) {
            rejected @ Decision::Reject { .. } => rejected,
            // ADR 0013: H1 `valid` alone does not say that a declared key signed.
            other => {
                let sigs = members.as_ref().and_then(|m| {
                    m.member("signatures/manifest.sig.json", limits::MAX_SIGFILE_BYTES)
                });
                match rooted::check(&report, keyset, sigs.as_deref(), &read) {
                    Ok(()) => other,
                    Err(reason) => Decision::Reject {
                        code: codes::IMPORT_SIGNER_UNROOTED,
                        reason,
                    },
                }
            }
        }
    };
    let (state, simulated) = match decision {
        Decision::Accept => ("accepted", Vec::new()),
        Decision::Pending(keys) => ("pending", keys),
        Decision::Reject { code, reason } => {
            let sha = store::save_report(layout, &report_bytes)?;
            let mut outcome = Outcome::rejected(code, format!("{reason}; report {sha}"));
            outcome.manifest_digest = (!manifest.is_empty()).then_some(manifest);
            outcome.report_sha256 = Some(sha);
            return Ok(outcome);
        }
    };
    // K4 ④ (ADR 0007): a judged container whose manifest origin cannot be read back is refused
    // whole, never stored or indexed under an empty origin.
    let (Some(origin_project), Some(origin_instance)) = (
        facts.origin_project.as_deref(),
        facts.origin_instance.as_deref(),
    ) else {
        let sha = store::save_report(layout, &report_bytes)?;
        let mut outcome = Outcome::rejected(
            codes::IMPORT_FACTS_UNREADABLE,
            format!(
                "the verifier judged it {} but its manifest origin cannot be read back; refused; report {sha}",
                report.verdict.as_str()
            ),
        );
        outcome.manifest_digest = (!manifest.is_empty()).then_some(manifest);
        outcome.report_sha256 = Some(sha);
        return Ok(outcome);
    };
    if state == "accepted"
        && let Some(other) = store::accepted_by_manifest(conn, &manifest)?
        && other.import_id != import_id
    {
        return Ok(Outcome {
            decision: "duplicate",
            import_id: Some(other.import_id),
            manifest_digest: Some(manifest),
            code: None,
            message: "this manifest was already accepted (other container bytes); nothing stored"
                .to_owned(),
            chain: None,
            simulated: Vec::new(),
            exit: crate::exit::ACCEPTED,
            report_sha256: None,
        });
    }
    let report_sha = store::save_report(layout, &report_bytes)?;
    let keyset_digest = keyset::snapshot(layout, keyset)?;
    let target = layout.store(import_id);
    if let Some(op) = op {
        store::journal_set_import(conn, op, import_id)?;
        if target.exists() {
            // Same bytes already stored (a pending entry being re-imported).
            fs::remove_dir_all(&staged.root)?;
        } else {
            crate::fault("I-before-rename");
            fs::rename(&staged.root, &target)?;
            fsio::fsync_dir(&layout.root.join("store"));
            crate::fault("I-after-rename");
        }
    }
    if op.is_none() {
        // Promote: re-judged, not yet written.
        crate::fault("P-after-judge");
    }
    let admission = Admission {
        import_id,
        form: staged.form,
        facts,
        origin_project,
        origin_instance,
        manifest_digest: &manifest,
        previous: previous.as_ref().map(|(row, _)| row),
        keyset_digest: &keyset_digest,
        report: &report,
        report_sha: &report_sha,
        state,
        simulated: &simulated,
    };
    let chain = admit(conn, layout, &admission, op, now)?;
    Ok(outcome_for(
        if state == "accepted" {
            "accepted"
        } else {
            "pending"
        },
        import_id,
        &manifest,
        (state == "accepted").then_some(chain),
        simulated,
    ))
}

/// Whether the key that made a stored container belongs to a Koinoweave identity, by the sidecar
/// beside `input`, the container as it was received. Only information: no decision about the
/// container depends on it. `None` without such an import.
pub fn binding(
    conn: &Connection,
    data_dir: &Path,
    input: &Path,
    import_id: &str,
) -> Result<Option<BindingStatus>> {
    let layout = Layout::new(data_dir);
    let Some(original) = store::open_original(conn, &layout, import_id)? else {
        return Ok(None);
    };
    let members = original.members();
    let member = |name: &str, cap| members.as_ref()?.member(name, cap);
    let manifest = member("manifest.json", limits::MAX_MANIFEST_BYTES);
    let signatures = member("signatures/manifest.sig.json", limits::MAX_SIGFILE_BYTES);
    Ok(Some(match (manifest, signatures) {
        (Some(manifest), Some(signatures)) => {
            sidecar::signer_status(conn, input, &manifest, &signatures)
        }
        _ => BindingStatus::NotEstablished {
            reason: "the stored container cannot be read".to_owned(),
        },
    }))
}

/// One pending entry and the declarations its pending-trust test added.
#[derive(Clone, Debug)]
pub struct PendingEntry {
    pub import: ImportRow,
    pub keys: Vec<SimulatedKey>,
}

/// `kw weave pending list`.
pub fn pending_list(conn: &Connection) -> Result<Vec<PendingEntry>> {
    let mut out = Vec::new();
    for import in store::list_imports(conn, Some("pending"))? {
        let mut statement = conn.prepare(
            "SELECT record_digest, key_id, key_type FROM weave_pending_keys WHERE import_id = ?1 ORDER BY key_id",
        )?;
        let keys = statement
            .query_map([&import.import_id], |row| {
                Ok(SimulatedKey {
                    record_digest: row.get(0)?,
                    key_id: row.get(1)?,
                    key_type: row.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        out.push(PendingEntry { import, keys });
    }
    Ok(out)
}

fn stored_staged(layout: &Layout, row: &ImportRow) -> Result<Staged> {
    let root = layout.store(&row.import_id);
    let zip = match row.form {
        Form::Zip => Some(fsio::read_regular(
            &root.join(fsio::ZIP_NAME),
            crate::DEVICE_MAX_CONTAINER_BYTES,
        )?),
        Form::Directory => None,
    };
    Ok(Staged {
        form: row.form,
        root,
        files: Default::default(),
        dirs: Vec::new(),
        zip,
    })
}

/// `kw weave pending promote <id>`: the same judgment as import, on the stored bytes, with the
/// current keyset and the current chain; only `valid` is accepted, through the same function.
pub fn promote(
    conn: &Connection,
    data_dir: &Path,
    import_id: &str,
    now: i64,
    _: RetiredV1Accepted,
) -> Result<Outcome> {
    let layout = Layout::new(data_dir);
    let _lock = store::lock(&layout)?;
    store::recover(conn, &layout)?;
    let Some(row) = store::get_import(conn, import_id)?.filter(|row| row.state == "pending") else {
        return Err(IntakeError::new(
            codes::PENDING_UNKNOWN,
            format!("{import_id}: no pending import with this id"),
        ));
    };
    let staged = stored_staged(&layout, &row)?;
    if fsio::content_id_of(&staged.root, row.form)? != row.import_id {
        return Err(IntakeError::new(
            codes::PENDING_NOT_VALID,
            "stored pending original no longer matches its content address",
        ));
    }
    let facts = manifest_facts(&staged.root, staged.form);
    let previous = find_previous(conn, &layout, &facts)?;
    let keyset = keyset::current(&layout)?;
    crate::fault("P-before-judge");
    let outcome = judge_and_store(
        conn, &layout, &staged, import_id, &facts, previous, &keyset, None, now,
    )?;
    match outcome.decision {
        "accepted" | "duplicate" => Ok(outcome),
        "pending" => Err(IntakeError::new(
            codes::PENDING_NOT_VALID,
            "still not valid under the current keyset; trust its root declaration first (kw weave keyset add)",
        )),
        _ => Err(IntakeError::new(
            codes::PENDING_NOT_VALID,
            format!("re-verification refused it: {}", outcome.message),
        )),
    }
}

/// `kw weave pending drop <id>`.
pub fn pending_drop(conn: &Connection, data_dir: &Path, import_id: &str, now: i64) -> Result<()> {
    let layout = Layout::new(data_dir);
    let _lock = store::lock(&layout)?;
    store::recover(conn, &layout)?;
    if store::get_import(conn, import_id)?
        .filter(|row| row.state == "pending")
        .is_none()
    {
        return Err(IntakeError::new(
            codes::PENDING_UNKNOWN,
            format!("{import_id}: no pending import with this id"),
        ));
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM weave_imports WHERE import_id = ?1",
        [import_id],
    )?;
    tx.execute(
        "DELETE FROM weave_import_records WHERE import_id = ?1",
        [import_id],
    )?;
    tx.execute(
        "DELETE FROM weave_pending_keys WHERE import_id = ?1",
        [import_id],
    )?;
    store::audit(
        &tx,
        now,
        "pending-drop",
        import_id,
        "dropped",
        None,
        "dropped by the operator",
        None,
    )?;
    tx.commit()?;
    let _ = fs::remove_dir_all(layout.store(import_id));
    Ok(())
}

/// Result of `kw weave verify` (K4 ②).
#[derive(Clone, Debug)]
pub struct Reproduction {
    pub import: ImportRow,
    pub content_matches: bool,
    pub report_matches: bool,
    pub report_bytes: Vec<u8>,
}

impl Reproduction {
    pub fn reproduced(&self) -> bool {
        self.content_matches && self.report_matches
    }
}

/// Re-verify a stored original with the keyset and predecessor of its import and compare the
/// report byte for byte with the stored one.
pub fn verify(conn: &Connection, data_dir: &Path, import_id: &str) -> Result<Reproduction> {
    let layout = Layout::new(data_dir);
    let Some(row) = store::get_import(conn, import_id)? else {
        return Err(IntakeError::new(
            codes::VERIFY_UNKNOWN,
            format!("{import_id}: no stored import with this id"),
        ));
    };
    let root = layout.store(&row.import_id);
    let content_matches = fsio::content_id_of(&root, row.form).is_ok_and(|id| id == row.import_id);
    let keyset = keyset::read_snapshot(&layout, &row.keyset_digest)?;
    let previous = match &row.previous_import_id {
        Some(id) => {
            let previous = store::get_import(conn, id)?.ok_or_else(|| {
                IntakeError::new(codes::VERIFY_NOT_REPRODUCED, "predecessor row missing")
            })?;
            Some(fsio::stored_input(
                &layout.store(&previous.import_id),
                previous.form,
            )?)
        }
        None => None,
    };
    let input = fsio::stored_input(&root, row.form)?;
    let report = hyphaweave_verify::verify_container(input, &keyset::options(&keyset, previous))
        .map_err(|error| {
            IntakeError::new(
                codes::VERIFY_NOT_REPRODUCED,
                format!("H1 usage error: {error}"),
            )
        })?;
    let report_bytes = report_json::to_bytes(&report);
    let stored = store::read_report(&layout, &row.report_sha256)?;
    Ok(Reproduction {
        import: row,
        content_matches,
        report_matches: stored == report_bytes
            && crate::sha256_prefixed(&stored) == crate::sha256_prefixed(&report_bytes),
        report_bytes,
    })
}
