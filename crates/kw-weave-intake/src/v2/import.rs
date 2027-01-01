// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave2 import` and `kw weave2 verify`.
//!
//! ```text
//! data_dir/weave/intake-2/
//!   staging/             copies being judged
//!   store/<id>/          received originals, unchanged and content-addressed
//!   reports/<sha>.json   reports of the verifier on refusals and acceptances
//! ```
//!
//! An original is accepted if the intake audit has a row that says so. The row is written last;
//! an original without one is what a crash left, and the next import removes it. The identity
//! logs, grants, revocations and erasures of everything accepted so far are the context of every
//! verdict, so an old copy of a log does not hide a recovery that came with another container.
//!
//! A refused container gives nothing to anybody, but it can have news that takes something away.
//! The audit keeps its signed identity events, revocations and erasures; see [`Originals::kept`].

use crate::error::{IntakeError, Result, codes};
use crate::fsio::{self, Form, Staged};
use crate::store::{self, Layout};
use crate::v2::judge::{Policy, Verdict, record_digest};
use crate::v2::text;
use hyphaweave_verify_2::ContainerInput;
use hyphaweave_verify_2::v2::layout::{self, Stored};
use kw_bridge_weave::v2::FORMAT;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const ACTION: &str = "weave2-import";
const ACCEPTED: &str = "accepted";
/// Audit rows with a record out of a refused container: the digest and the file.
const ACTION_KEPT: &str = "weave2-kept";
/// Why the verifier can refuse an object that its owner did sign. Anything else is a stranger's
/// or damaged, and would only fill the store.
const SIGNED_ALL_THE_SAME: [&str; 4] = [
    "E_IDENTITY_FORK",
    "E_IDENTITY_PIN",
    "E_IDENTITY_POLICY",
    "E_KEY_CUTOFF",
];
/// Kinds of the format itself. All of them are context for later verdicts.
const REGISTERED: &str = "weave.";

pub(crate) fn layout_2(data_dir: &Path) -> Layout {
    Layout {
        root: data_dir.join("weave").join("intake-2"),
    }
}

/// The lock that every intake command takes, whatever the version.
pub(crate) fn lock(data_dir: &Path) -> Result<store::IntakeLock> {
    store::lock(&Layout::new(data_dir))
}

/// What happened to one container.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// `accepted`, `duplicate` or `rejected`.
    pub decision: &'static str,
    pub import_id: Option<String>,
    pub manifest_digest: Option<String>,
    /// `KWW-` code of a refusal or of a fork.
    pub code: Option<&'static str>,
    pub message: String,
    /// `first`, `extends <digest>`, `new chain head` or `fork of <digest>`.
    pub chain: Option<String>,
    pub exit: i32,
}

/// One accepted original.
#[derive(Clone, Debug)]
pub struct Accepted {
    pub import_id: String,
    pub form: Form,
    pub manifest_digest: String,
    pub origin_project: String,
    pub origin_instance: String,
    /// Digest of the previous manifest, of either version.
    pub previous: Option<String>,
    pub at_unix: i64,
}

/// A record of a container as it is stored.
#[derive(Clone, Debug)]
pub struct StoredRecord {
    pub digest: String,
    pub value: Value,
    pub bytes: Vec<u8>,
}

/// An accepted original with what later decisions need from it.
pub struct Original {
    pub row: Accepted,
    pub root: PathBuf,
    /// Its records of registered kinds.
    pub registered: Vec<StoredRecord>,
}

impl Original {
    pub fn input(&self) -> Result<ContainerInput> {
        input(&self.root, self.row.form)
    }
}

fn input(root: &Path, form: Form) -> Result<ContainerInput> {
    Ok(match form {
        Form::Directory => ContainerInput::Directory(root.to_path_buf()),
        Form::Zip => ContainerInput::Zip(fsio::read_regular(
            &root.join(fsio::ZIP_NAME),
            crate::DEVICE_MAX_CONTAINER_BYTES,
        )?),
    })
}

/// The rows of accepted containers, oldest first.
pub fn accepted(conn: &Connection) -> Result<Vec<Accepted>> {
    let mut statement = conn.prepare(
        "SELECT subject, detail, at_unix FROM weave_intake_audit \
         WHERE action = ?1 AND decision = ?2 ORDER BY seq",
    )?;
    let rows = statement
        .query_map([ACTION, ACCEPTED], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<std::result::Result<Vec<(String, String, i64)>, _>>()?;
    rows.into_iter()
        .map(|(import_id, detail, at_unix)| {
            let damaged =
                || IntakeError::storage(format!("the audit row of {import_id} is damaged"));
            let detail: Value = serde_json::from_str(&detail).map_err(|_| damaged())?;
            let member = |pointer| {
                text(&detail, pointer)
                    .map(str::to_owned)
                    .ok_or_else(damaged)
            };
            Ok(Accepted {
                form: Form::parse(&member("/form")?).ok_or_else(damaged)?,
                manifest_digest: member("/manifest_digest")?,
                origin_project: member("/origin/project")?,
                origin_instance: member("/origin/instance")?,
                previous: text(&detail, "/previous").map(str::to_owned),
                import_id: import_id.clone(),
                at_unix,
            })
        })
        .collect()
}

/// Everything that was accepted, read again. Fails as a whole if one original is missing or
/// changed: what it had to say, for example a revocation, would be missed without a word.
pub struct Originals {
    pub all: Vec<Original>,
    /// Identity events, revocations and erasures out of refused containers, by parties that the
    /// policy of that import trusted. They can only take away: whatever is derived has to hold
    /// without them and with them.
    pub kept: Vec<StoredRecord>,
}

impl Originals {
    pub fn load(conn: &Connection, data_dir: &Path) -> Result<Self> {
        let layout = layout_2(data_dir);
        let all = accepted(conn)?
            .into_iter()
            .map(|row| {
                let root = layout.store(&row.import_id);
                let id = fsio::content_id_of(&root, row.form);
                if !id.is_ok_and(|id| id == row.import_id) {
                    return Err(IntakeError::new(
                        codes::VERIFY_NOT_REPRODUCED,
                        format!(
                            "the stored original {} is missing or changed; restore it from a \
                             backup, nothing is decided without it",
                            row.import_id
                        ),
                    ));
                }
                let registered = registered(&read_files(&input(&root, row.form)?)?)?;
                Ok(Original {
                    row,
                    root,
                    registered,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            all,
            kept: kept(conn)?,
        })
    }

    /// The accepted record files, which every verdict takes into account.
    pub fn context(&self) -> Vec<Vec<u8>> {
        files_of(self.records())
    }

    /// The accepted record files and the kept ones.
    pub fn full_context(&self) -> Vec<Vec<u8>> {
        files_of(self.known())
    }

    pub fn records(&self) -> impl Iterator<Item = &StoredRecord> {
        self.all.iter().flat_map(|original| &original.registered)
    }

    /// The accepted records and the kept ones.
    pub fn known(&self) -> impl Iterator<Item = &StoredRecord> {
        self.records().chain(&self.kept)
    }
}

fn files_of<'a>(records: impl Iterator<Item = &'a StoredRecord>) -> Vec<Vec<u8>> {
    let mut files: Vec<Vec<u8>> = records.map(|record| record.bytes.clone()).collect();
    files.sort();
    files.dedup();
    files
}

fn kept(conn: &Connection) -> Result<Vec<StoredRecord>> {
    let mut statement = conn
        .prepare("SELECT subject, detail FROM weave_intake_audit WHERE action = ?1 ORDER BY seq")?;
    let rows = statement
        .query_map([ACTION_KEPT], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<Vec<(String, String)>, _>>()?;
    rows.into_iter()
        .map(|(digest, file)| {
            let damaged = || IntakeError::storage(format!("the audit row of {digest} is damaged"));
            if record_digest(file.as_bytes()).as_ref() != Some(&digest) {
                return Err(damaged());
            }
            Ok(StoredRecord {
                value: serde_json::from_str(&file).map_err(|_| damaged())?,
                bytes: file.into_bytes(),
                digest,
            })
        })
        .collect()
}

/// Keep what a refused container has against its own side. Returns the number of new records.
fn keep(
    conn: &Connection,
    now: i64,
    originals: &Originals,
    container: &ContainerInput,
    verdict: &Verdict,
) -> Result<usize> {
    // A container that cannot be read, or has a malformed record, says nothing.
    let Ok(records) = read_files(container).and_then(|files| registered(&files)) else {
        return Ok(0);
    };
    let mut seen: BTreeSet<&str> = originals.known().map(|r| r.digest.as_str()).collect();
    let mut count = 0;
    for record in &records {
        let takes_away = match text(&record.value, "/kind") {
            Some("weave.identity" | "weave.erasure") => true,
            Some("weave.grant") => text(&record.value, "/body/action") == Some("revoke"),
            _ => false,
        };
        let signed = verdict.record(&record.digest).is_some_and(|entry| {
            entry["verdict"] == "valid"
                || text(entry, "/error").is_some_and(|code| SIGNED_ALL_THE_SAME.contains(&code))
        });
        if !takes_away || !signed || !seen.insert(&record.digest) {
            continue;
        }
        let file = std::str::from_utf8(&record.bytes).map_err(IntakeError::storage)?;
        store::audit(
            conn,
            now,
            ACTION_KEPT,
            &record.digest,
            "kept",
            None,
            file,
            None,
        )?;
        count += 1;
    }
    Ok(count)
}

/// The JSON files of a container.
fn read_files(input: &ContainerInput) -> Result<BTreeMap<String, Vec<u8>>> {
    let unreadable = |why: String| IntakeError::new(codes::IMPORT_FACTS_UNREADABLE, why);
    let files = layout::read(input)
        .map_err(|e| unreadable(e.to_string()))?
        .map_err(|code| unreadable(format!("the container cannot be read ({code})")))?;
    Ok(files
        .into_iter()
        .filter_map(|(name, stored)| match stored {
            Stored::Bytes(bytes) => Some((name, bytes)),
            _ => None,
        })
        .collect())
}

fn registered(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<StoredRecord>> {
    let mut records = Vec::new();
    for (_, bytes) in files
        .iter()
        .filter(|(name, _)| name.starts_with("records/"))
    {
        let value: Value = serde_json::from_slice(bytes).map_err(|e| {
            IntakeError::new(codes::IMPORT_FACTS_UNREADABLE, format!("record: {e}"))
        })?;
        if !text(&value, "/kind").is_some_and(|kind| kind.starts_with(REGISTERED)) {
            continue;
        }
        let digest = record_digest(bytes).ok_or_else(|| {
            IntakeError::new(codes::IMPORT_FACTS_UNREADABLE, "a record has no digest")
        })?;
        records.push(StoredRecord {
            digest,
            value,
            bytes: bytes.clone(),
        });
    }
    Ok(records)
}

/// A file here is not ours, but a file manager leaves some.
fn remove(path: &Path) -> Result<()> {
    if path.symlink_metadata()?.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Remove what an interrupted import left. Under the lock.
fn clean(conn: &Connection, layout: &Layout) -> Result<()> {
    for dir in ["staging", "store", "reports"] {
        fsio::private_dir(&layout.root.join(dir))?;
    }
    for entry in fs::read_dir(layout.staging())? {
        remove(&entry?.path())?;
    }
    let known = accepted(conn)?;
    for entry in fs::read_dir(layout.root.join("store"))? {
        let entry = entry?;
        let name = entry.file_name();
        if !known.iter().any(|row| *row.import_id == *name) {
            remove(&entry.path())?;
        }
    }
    Ok(())
}

/// `kw weave2 import <dir|zip> --policy P`.
pub fn import(
    conn: &Connection,
    data_dir: &Path,
    input: &Path,
    policy: &Policy,
    now_millis: i64,
) -> Result<Outcome> {
    let _lock = lock(data_dir)?;
    let layout = layout_2(data_dir);
    clean(conn, &layout)?;
    let now = now_millis.div_euclid(1000);
    let staging = store::staging_path(&layout, &store::op_id()?);
    let mut report = None;
    let result = judge_and_store(
        conn,
        data_dir,
        input,
        &staging,
        policy,
        now_millis,
        &mut report,
    );
    if staging.symlink_metadata().is_ok() {
        fs::remove_dir_all(&staging)?;
    }
    match result {
        Err(error) if REFUSALS.contains(&error.code) => {
            store::audit(
                conn,
                now,
                ACTION,
                &input.to_string_lossy(),
                "rejected",
                Some(error.code),
                &error.message,
                report.as_deref(),
            )?;
            Ok(Outcome {
                decision: "rejected",
                import_id: None,
                manifest_digest: None,
                code: Some(error.code),
                message: error.message,
                chain: None,
                exit: crate::exit::REJECTED,
            })
        }
        other => other,
    }
}

/// These say something about the container. Any other error is about this device.
const REFUSALS: [&str; 7] = [
    codes::IMPORT_INVALID,
    codes::IMPORT_UNVERIFIABLE,
    codes::IMPORT_USAGE,
    codes::IMPORT_PREDECESSOR_MISSING,
    codes::IMPORT_INPUT_REFUSED,
    codes::IMPORT_TOO_LARGE,
    codes::IMPORT_FACTS_UNREADABLE,
];

fn judge_and_store(
    conn: &Connection,
    data_dir: &Path,
    input: &Path,
    staging: &Path,
    policy: &Policy,
    now_millis: i64,
    saved_report: &mut Option<String>,
) -> Result<Outcome> {
    let layout = layout_2(data_dir);
    let staged = fsio::stage_input(input, staging, crate::DEVICE_MAX_CONTAINER_BYTES)?;
    // Staging leaves out the content of `readable/`, which this version does not have. Without
    // this test the stored original would be less than what was received.
    if staged.dirs.iter().any(|dir| dir == "readable") {
        return Err(IntakeError::new(
            codes::IMPORT_INVALID,
            "`readable/` is not part of a weave-record/2 container",
        ));
    }
    crate::fault("I-staged");
    let originals = Originals::load(conn, data_dir)?;
    let staged_input = input_of(&staged);
    let verdict = policy
        .at(now_millis, &originals.context())?
        .container(&staged_input)?;
    let report = store::save_report(&layout, &verdict.bytes)?;
    *saved_report = Some(report.clone());
    let now = now_millis.div_euclid(1000);
    let result = accept(conn, &layout, &staged, &originals, &verdict, &report, now);
    match result {
        Err(mut error) if REFUSALS.contains(&error.code) => {
            let count = keep(conn, now, &originals, &staged_input, &verdict)?;
            if count > 0 {
                error.message += &format!(
                    "; {count} signed identity events, revocations or erasures in it are kept \
                     and count against the grants received so far"
                );
            }
            Err(error)
        }
        other => other,
    }
}

/// Store a judged container, or say why not.
fn accept(
    conn: &Connection,
    layout: &Layout,
    staged: &Staged,
    originals: &Originals,
    verdict: &Verdict,
    report: &str,
    now: i64,
) -> Result<Outcome> {
    check(verdict)?;
    let container = &verdict.report["container"];
    let unreadable = || {
        IntakeError::new(
            codes::IMPORT_FACTS_UNREADABLE,
            "the report does not name the manifest",
        )
    };
    let member = |pointer| {
        text(container, pointer)
            .map(str::to_owned)
            .ok_or_else(unreadable)
    };
    let row = Accepted {
        import_id: staged.content_id(),
        form: staged.form,
        manifest_digest: member("/manifest_digest")?,
        origin_project: member("/origin/project")?,
        origin_instance: member("/origin/instance")?,
        previous: text(container, "/previous_manifest/digest").map(str::to_owned),
        at_unix: now,
    };
    // Signatures are not part of a manifest digest: one manifest, one import.
    let known = |digest: &str| {
        let mut rows = originals.all.iter().map(|original| &original.row);
        rows.find(|known| known.manifest_digest == digest).cloned()
    };
    if let Some(known) = known(&row.manifest_digest) {
        return Ok(Outcome {
            decision: "duplicate",
            import_id: Some(known.import_id),
            manifest_digest: Some(known.manifest_digest),
            code: None,
            message: "already imported; nothing stored".to_owned(),
            chain: None,
            exit: crate::exit::ACCEPTED,
        });
    }
    let same_origin = |other: &Accepted| {
        (&other.origin_project, &other.origin_instance)
            == (&row.origin_project, &row.origin_instance)
    };
    let mut others = originals.all.iter().map(|original| &original.row);
    let previous = row
        .previous
        .as_deref()
        .filter(|_| text(container, "/previous_manifest/format") == Some(FORMAT));
    let (chain, fork) = match previous {
        Some(previous) => {
            if !known(previous).is_some_and(|known| same_origin(&known)) {
                return Err(IntakeError::new(
                    codes::IMPORT_PREDECESSOR_MISSING,
                    format!("predecessor {previous} has not been accepted; import it first"),
                ));
            }
            if others.any(|other| same_origin(other) && other.previous.as_deref() == Some(previous))
            {
                (format!("fork of {previous}"), true)
            } else {
                (format!("extends {previous}"), false)
            }
        }
        // Also one that continues a chain of the retired version: that one is not looked at.
        None if others.any(same_origin) => ("new chain head".to_owned(), false),
        None => ("first".to_owned(), false),
    };

    let target = layout.store(&row.import_id);
    crate::fault("I-before-rename");
    fs::rename(&staged.root, &target)?;
    kw_storage::files::sync_dir(&layout.root.join("store"))?;
    crate::fault("I-after-rename");
    let detail = json!({
        "chain": chain,
        "form": row.form.as_str(),
        "manifest_digest": row.manifest_digest,
        "origin": {"instance": row.origin_instance, "project": row.origin_project},
        "previous": row.previous,
    });
    let code = fork.then_some(codes::IMPORT_FORK);
    store::audit(
        conn,
        row.at_unix,
        ACTION,
        &row.import_id,
        ACCEPTED,
        code,
        &detail.to_string(),
        Some(report),
    )?;
    crate::fault("I-after-commit");
    Ok(Outcome {
        decision: ACCEPTED,
        import_id: Some(row.import_id),
        manifest_digest: Some(row.manifest_digest),
        code,
        message: if fork {
            "accepted, but it forks an existing chain of this origin".to_owned()
        } else {
            "accepted".to_owned()
        },
        chain: Some(chain),
        exit: if fork {
            crate::exit::FORK
        } else {
            crate::exit::ACCEPTED
        },
    })
}

fn input_of(staged: &Staged) -> ContainerInput {
    match &staged.zip {
        Some(bytes) => ContainerInput::Zip(bytes.clone()),
        None => ContainerInput::Directory(staged.root.clone()),
    }
}

/// Valid as a whole, and its publisher is who signed it.
fn check(verdict: &Verdict) -> Result<()> {
    let authenticated = verdict.report["container"]["authenticated"] == true;
    if verdict.accepted && authenticated {
        return Ok(());
    }
    let code = if verdict.name == "invalid" {
        codes::IMPORT_INVALID
    } else {
        codes::IMPORT_UNVERIFIABLE
    };
    Err(IntakeError::new(
        code,
        format!("the verifier says {}", verdict.summary()),
    ))
}

/// Judge a stored original again, now and under `policy`.
pub(crate) fn judge_again(
    original: &Original,
    context: &[Vec<u8>],
    policy: &Policy,
    now_millis: i64,
) -> Result<Verdict> {
    policy
        .at(now_millis, context)?
        .container(&original.input()?)
}

/// `kw weave2 verify <id> --policy P`.
pub fn verify(
    conn: &Connection,
    data_dir: &Path,
    import_id: &str,
    policy: &Policy,
    now_millis: i64,
) -> Result<Verdict> {
    let _lock = lock(data_dir)?;
    let originals = Originals::load(conn, data_dir)?;
    let original = originals
        .all
        .iter()
        .find(|original| original.row.import_id == import_id)
        .ok_or_else(|| {
            IntakeError::new(
                codes::VERIFY_UNKNOWN,
                format!("{import_id}: no accepted import with this id"),
            )
        })?;
    judge_again(original, &originals.full_context(), policy, now_millis)
}
