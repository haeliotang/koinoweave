// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! On-disk layout, the intake lock, the journal and crash recovery.
//!
//! ```text
//! data_dir/weave/intake/
//!   lock                 flock(2) target; every intake write holds it
//!   keyset/              weave keyset: declaration files handed to H1 (0700)
//!   staging/             .<op>.partial copies being verified (0700)
//!   store/<id>/          received originals, content-addressed (directory tree or container.zip)
//!   reports/<sha>.json   H1 report bytes, by sha256
//!   keysets/<sha>/       keyset snapshots used by an import (for `weave verify`)
//! ```
//!
//! Order for every write (J1a discipline): journal row first, then the `.partial` temporary,
//! fsync, rename, then one database transaction that also deletes the journal row. A crash at
//! any point leaves a journal row; the next intake command removes the temporary and any store
//! directory that no committed row refers to.

use crate::error::{IntakeError, Result};
use crate::fsio;
use rusqlite::{Connection, OptionalExtension as _};
use std::fs;
use std::path::{Path, PathBuf};

/// Paths of the intake area inside a Koinoweave data directory.
#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
}

impl Layout {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("weave").join("intake"),
        }
    }

    pub fn keyset(&self) -> PathBuf {
        self.root.join("keyset")
    }
    pub fn staging(&self) -> PathBuf {
        self.root.join("staging")
    }
    pub fn store(&self, import_id: &str) -> PathBuf {
        self.root.join("store").join(import_id)
    }
    pub fn report(&self, sha_hex: &str) -> PathBuf {
        self.root.join("reports").join(format!("{sha_hex}.json"))
    }
    pub fn keyset_snapshot(&self, sha_hex: &str) -> PathBuf {
        self.root.join("keysets").join(sha_hex)
    }

    pub fn ensure(&self) -> Result<()> {
        for dir in ["keyset", "staging", "store", "reports", "keysets"] {
            fsio::private_dir(&self.root.join(dir))?;
        }
        Ok(())
    }
}

/// Exclusive intake lock; released on drop.
pub struct IntakeLock {
    file: fs::File,
}

#[allow(unsafe_code)]
pub fn lock(layout: &Layout) -> Result<IntakeLock> {
    use std::os::fd::AsRawFd as _;
    layout.ensure()?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(layout.root.join("lock"))?;
    // SAFETY: the descriptor is owned by `file`, which outlives the lock.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(IntakeError::storage(std::io::Error::last_os_error()));
    }
    Ok(IntakeLock { file })
}

impl Drop for IntakeLock {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: as in `lock`.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// A fresh random operation id (also the staging directory name).
pub fn op_id() -> Result<String> {
    let mut raw = [0u8; 16];
    kw_crypto::rng::fill(&mut raw).map_err(IntakeError::storage)?;
    Ok(hex::encode(raw))
}

/// The stored original of an import; `None` if there is no such import.
pub fn open_original(
    conn: &Connection,
    layout: &Layout,
    import_id: &str,
) -> Result<Option<fsio::Original>> {
    Ok(get_import(conn, import_id)?
        .map(|row| fsio::Original::open(&layout.store(import_id), row.form)))
}

pub fn staging_path(layout: &Layout, op: &str) -> PathBuf {
    layout.staging().join(format!(".{op}.partial"))
}

pub fn journal_begin(conn: &Connection, op: &str, kind: &str, temp: &Path, now: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO weave_intake_journal (op_id, op, import_id, temp_path, started_at_unix) \
         VALUES (?1, ?2, NULL, ?3, ?4)",
        rusqlite::params![op, kind, temp.to_string_lossy(), now],
    )?;
    Ok(())
}

pub fn journal_set_import(conn: &Connection, op: &str, import_id: &str) -> Result<()> {
    conn.execute(
        "UPDATE weave_intake_journal SET import_id = ?2 WHERE op_id = ?1",
        rusqlite::params![op, import_id],
    )?;
    Ok(())
}

pub fn journal_end(conn: &Connection, op: &str) -> Result<()> {
    conn.execute("DELETE FROM weave_intake_journal WHERE op_id = ?1", [op])?;
    Ok(())
}

fn remove_path(path: &Path) {
    let _ = fs::remove_dir_all(path);
    let _ = fs::remove_file(path);
}

/// Undo every interrupted operation. Must be called with the intake lock held.
pub fn recover(conn: &Connection, layout: &Layout) -> Result<usize> {
    let mut statement =
        conn.prepare("SELECT op_id, import_id, temp_path FROM weave_intake_journal")?;
    let rows: Vec<(String, Option<String>, Option<String>)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(statement);
    let count = rows.len();
    for (op, import_id, temp) in rows {
        if let Some(temp) = temp {
            remove_path(Path::new(&temp));
        }
        if let Some(import_id) = import_id {
            let committed: Option<String> = conn
                .query_row(
                    "SELECT import_id FROM weave_imports WHERE import_id = ?1",
                    [&import_id],
                    |row| row.get(0),
                )
                .optional()?;
            if committed.is_none() {
                remove_path(&layout.store(&import_id));
            }
        }
        journal_end(conn, &op)?;
    }
    // Any other leftover temporary (for example from a crash before the journal row).
    if let Ok(entries) = fs::read_dir(layout.staging()) {
        for entry in entries.flatten() {
            remove_path(&entry.path());
        }
    }
    if let Ok(entries) = fs::read_dir(layout.root.join("store")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                remove_path(&entry.path());
            }
        }
    }
    fsio::fsync_dir(&layout.staging());
    Ok(count)
}

/// Append one audit row (decisions, refusals and usage errors are all recorded).
#[allow(clippy::too_many_arguments)]
pub fn audit(
    conn: &Connection,
    now: i64,
    action: &str,
    subject: &str,
    decision: &str,
    code: Option<&str>,
    detail: &str,
    report_sha256: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO weave_intake_audit (at_unix, action, subject, decision, code, detail, report_sha256) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![now, action, subject, decision, code, detail, report_sha256],
    )?;
    Ok(())
}

/// Save H1 report bytes under their sha256 (idempotent). Returns `sha256:<hex>`.
pub fn save_report(layout: &Layout, bytes: &[u8]) -> Result<String> {
    let digest = crate::sha256_prefixed(bytes);
    let hex = crate::digest_hex(&digest)
        .expect("sha256 digest")
        .to_owned();
    let path = layout.report(&hex);
    if !path.exists() {
        let temp = layout.root.join("reports").join(format!(".{hex}.partial"));
        remove_path(&temp);
        fsio::write_new(&temp, bytes)?;
        fs::rename(&temp, &path)?;
        fsio::fsync_dir(&layout.root.join("reports"));
    }
    Ok(digest)
}

pub fn read_report(layout: &Layout, sha: &str) -> Result<Vec<u8>> {
    let hex = crate::digest_hex(sha).ok_or_else(|| IntakeError::storage("bad report digest"))?;
    fsio::read_regular(&layout.report(hex), 64 * 1024 * 1024)
}

/// One stored import row.
#[derive(Clone, Debug)]
pub struct ImportRow {
    pub import_id: String,
    pub state: String,
    pub form: fsio::Form,
    pub origin_project: String,
    pub origin_instance: String,
    pub manifest_digest: String,
    pub previous_manifest_digest: Option<String>,
    pub previous_import_id: Option<String>,
    pub keyset_digest: String,
    pub report_sha256: String,
    pub verdict: String,
    pub chain_note: String,
    pub imported_at_unix: i64,
}

const IMPORT_COLUMNS: &str = "import_id, state, form, origin_project, origin_instance, manifest_digest, \
     previous_manifest_digest, previous_import_id, keyset_digest, report_sha256, verdict, \
     chain_note, imported_at_unix";

fn import_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ImportRow> {
    let form: String = row.get(2)?;
    Ok(ImportRow {
        import_id: row.get(0)?,
        state: row.get(1)?,
        form: fsio::Form::parse(&form).unwrap_or(fsio::Form::Directory),
        origin_project: row.get(3)?,
        origin_instance: row.get(4)?,
        manifest_digest: row.get(5)?,
        previous_manifest_digest: row.get(6)?,
        previous_import_id: row.get(7)?,
        keyset_digest: row.get(8)?,
        report_sha256: row.get(9)?,
        verdict: row.get(10)?,
        chain_note: row.get(11)?,
        imported_at_unix: row.get(12)?,
    })
}

pub fn get_import(conn: &Connection, import_id: &str) -> Result<Option<ImportRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {IMPORT_COLUMNS} FROM weave_imports WHERE import_id = ?1"),
            [import_id],
            import_row,
        )
        .optional()?)
}

pub fn list_imports(conn: &Connection, state: Option<&str>) -> Result<Vec<ImportRow>> {
    let mut statement = conn.prepare(&format!(
        "SELECT {IMPORT_COLUMNS} FROM weave_imports \
         WHERE (?1 IS NULL OR state = ?1) ORDER BY imported_at_unix, import_id"
    ))?;
    let rows = statement
        .query_map([state], import_row)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// The accepted import whose manifest has this digest, if any.
pub fn accepted_by_manifest(conn: &Connection, manifest_digest: &str) -> Result<Option<ImportRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {IMPORT_COLUMNS} FROM weave_imports \
                 WHERE manifest_digest = ?1 AND state = 'accepted' ORDER BY import_id LIMIT 1"
            ),
            [manifest_digest],
            import_row,
        )
        .optional()?)
}

/// Number of accepted predecessors of an import (its position on the chain).
pub fn chain_depth(conn: &Connection, import: &ImportRow) -> Result<usize> {
    let mut depth = 0;
    let mut current = import.previous_import_id.clone();
    while let Some(id) = current {
        depth += 1;
        if depth > 100_000 {
            break;
        }
        current = get_import(conn, &id)?.and_then(|row| row.previous_import_id);
    }
    Ok(depth)
}
