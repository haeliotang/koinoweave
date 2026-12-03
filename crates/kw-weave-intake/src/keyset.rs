// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device-local weave keyset (J1b F4): `weave.key.declared` files of human and
//! organization keys, handed to H1 unchanged as its keyset (§14.1). It is not the KW-001
//! issuer trust registry of `kw trust add`.

use crate::error::{IntakeError, Result, codes};
use crate::fsio;
use crate::store::Layout;
use hyphaweave_verify::{VerifyOptions, json, limits, value::Object};
use std::fs;
use std::path::Path;

/// One keyset file: its name (sorting key, as the H1 command line sorts) and its bytes.
pub type KeyFile = (String, Vec<u8>);

/// Read every top-level `*.json` file of a keyset directory, sorted by file name, exactly as
/// the H1 command line reads `--keys`.
pub fn read_dir(dir: &Path) -> Result<Vec<KeyFile>> {
    let mut files = Vec::new();
    if !dir.exists() {
        return Ok(files);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        let bytes = fsio::read_regular(&entry.path(), limits::MAX_RECORD_BYTES as u64)
            .map_err(|error| IntakeError::new(codes::IMPORT_USAGE, error.message))?;
        files.push((name, bytes));
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(files)
}

/// The current keyset of this device.
pub fn current(layout: &Layout) -> Result<Vec<KeyFile>> {
    read_dir(&layout.keyset())
}

/// H1 options for a keyset. The keyset directory always exists, so it is always "supplied",
/// even when empty (the command line equivalent always passes `--keys <dir>`).
pub fn options(
    keyset: &[KeyFile],
    previous: Option<hyphaweave_verify::ContainerInput>,
) -> VerifyOptions {
    VerifyOptions {
        keyset: keyset.iter().map(|(_, bytes)| bytes.clone()).collect(),
        keyset_supplied: true,
        tsa_trust: Vec::new(),
        previous,
    }
}

/// Content address of a keyset (names and bytes).
pub fn digest(keyset: &[KeyFile]) -> String {
    let mut listing = Vec::new();
    for (name, bytes) in keyset {
        listing.extend_from_slice(name.as_bytes());
        listing.push(0);
        listing.extend_from_slice(crate::sha256_prefixed(bytes).as_bytes());
        listing.push(b'\n');
    }
    crate::sha256_prefixed(&listing)
}

/// Keep a copy of the keyset an import was judged with, for `weave verify` (K4 ②).
pub fn snapshot(layout: &Layout, keyset: &[KeyFile]) -> Result<String> {
    let digest = digest(keyset);
    let hex = crate::digest_hex(&digest).expect("sha256").to_owned();
    let dir = layout.keyset_snapshot(&hex);
    if dir.exists() {
        return Ok(digest);
    }
    let temp = layout.root.join("keysets").join(format!(".{hex}.partial"));
    let _ = fs::remove_dir_all(&temp);
    fsio::private_dir(&temp)?;
    for (name, bytes) in keyset {
        fsio::write_new(&temp.join(name), bytes)?;
    }
    fsio::fsync_dir(&temp);
    fs::rename(&temp, &dir)?;
    fsio::fsync_dir(&layout.root.join("keysets"));
    Ok(digest)
}

pub fn read_snapshot(layout: &Layout, digest: &str) -> Result<Vec<KeyFile>> {
    let hex = crate::digest_hex(digest).ok_or_else(|| IntakeError::storage("bad keyset digest"))?;
    let keyset = read_dir(&layout.keyset_snapshot(hex))?;
    if self::digest(&keyset) != digest {
        return Err(IntakeError::new(
            codes::VERIFY_NOT_REPRODUCED,
            "stored keyset snapshot no longer matches its digest",
        ));
    }
    Ok(keyset)
}

/// Structural facts of a key declaration, read with the embedded verifier's JSON parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declared {
    pub key_id: String,
    pub key_type: String,
}

pub fn declared(bytes: &[u8]) -> Option<Declared> {
    let object: Object = json::parse_canonical_object(bytes, limits::MAX_RECORD_BYTES).ok()?;
    if object.get_str("kind")? != "weave.key.declared" {
        return None;
    }
    let body = object.get_object("body")?;
    Some(Declared {
        key_id: body.get_str("key")?.to_owned(),
        key_type: body.get_str("key_type")?.to_owned(),
    })
}

fn file_name_for(key_id: &str) -> String {
    let safe: String = key_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("key-{safe}.json")
}

/// Result of `keyset add`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Added {
    Added {
        key_id: String,
        key_type: String,
        file: String,
    },
    AlreadyPresent {
        key_id: String,
    },
}

/// Add a human or organization declaration. Refused: anything that is not a canonical
/// `weave.key.declared` of class human / organization (KWW-2008); a second, different
/// declaration for a key id already in the keyset, or one that makes the keyset a §14.1 usage
/// error, e.g. a class or window conflict (KWW-2009).
pub fn add(layout: &Layout, bytes: &[u8]) -> Result<Added> {
    let _lock = crate::store::lock(layout)?;
    let Some(declared) = declared(bytes) else {
        return Err(IntakeError::new(
            codes::KEYSET_REFUSED,
            "not a canonical weave.key.declared record",
        ));
    };
    if declared.key_type != "human" && declared.key_type != "organization" {
        return Err(IntakeError::new(
            codes::KEYSET_REFUSED,
            format!(
                "{}: key_type `{}` is refused; the weave keyset holds only human and organization roots",
                declared.key_id, declared.key_type
            ),
        ));
    }
    if !hyphaweave_verify::digest::is_valid_key_id(&declared.key_id) {
        return Err(IntakeError::new(codes::KEYSET_REFUSED, "malformed key id"));
    }
    let existing = current(layout)?;
    for (name, other) in &existing {
        let Some(other_declared) = self::declared(other) else {
            continue;
        };
        if other_declared.key_id == declared.key_id {
            if other.as_slice() == bytes {
                return Ok(Added::AlreadyPresent {
                    key_id: declared.key_id,
                });
            }
            return Err(IntakeError::new(
                codes::KEYSET_CONFLICT,
                format!(
                    "{}: the keyset already holds a different declaration ({name}); one key id, one declaration",
                    declared.key_id
                ),
            ));
        }
    }
    let file = file_name_for(&declared.key_id);
    let mut candidate = existing.clone();
    candidate.push((file.clone(), bytes.to_vec()));
    candidate.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    // §14.1: let H1 judge the candidate keyset exactly as it would at import time.
    let report =
        hyphaweave_verify::verify_record(bytes, &options(&candidate, None)).map_err(|error| {
            IntakeError::new(
                codes::KEYSET_CONFLICT,
                format!("keyset usage error: {error}"),
            )
        })?;
    if report.verdict == hyphaweave_verify::Verdict::Invalid {
        let errors: Vec<&str> = report
            .records
            .iter()
            .flat_map(|r| r.errors.iter().copied())
            .collect();
        return Err(IntakeError::new(
            codes::KEYSET_REFUSED,
            format!("declaration is invalid: {}", errors.join(",")),
        ));
    }
    let path = layout.keyset().join(&file);
    let temp = layout.keyset().join(format!(".{file}.partial"));
    let _ = fs::remove_file(&temp);
    fsio::write_new(&temp, bytes)?;
    fs::rename(&temp, &path)?;
    fsio::fsync_dir(&layout.keyset());
    Ok(Added::Added {
        key_id: declared.key_id,
        key_type: declared.key_type,
        file,
    })
}

/// List the keyset: (file, key id, class).
pub fn list(layout: &Layout) -> Result<Vec<(String, String, String)>> {
    Ok(current(layout)?
        .into_iter()
        .map(|(name, bytes)| match declared(&bytes) {
            Some(d) => (name, d.key_id, d.key_type),
            None => (name, "?".to_owned(), "?".to_owned()),
        })
        .collect())
}

/// Remove the declaration of a key id.
pub fn remove(layout: &Layout, key_id: &str) -> Result<String> {
    let _lock = crate::store::lock(layout)?;
    for (name, bytes) in current(layout)? {
        if declared(&bytes).is_some_and(|d| d.key_id == key_id) {
            fs::remove_file(layout.keyset().join(&name))?;
            fsio::fsync_dir(&layout.keyset());
            return Ok(name);
        }
    }
    Err(IntakeError::new(
        codes::KEYSET_UNKNOWN_KEY,
        format!("{key_id}: not in the weave keyset"),
    ))
}

/// `sha256:<hex>` of a declaration file: the fingerprint printed and audited for keyset changes.
pub fn fingerprint(bytes: &[u8]) -> String {
    crate::sha256_prefixed(bytes)
}

/// [`add`] plus one audit row (`keyset-add`) for whatever happened: added, already present,
/// or refused (with the code). The detail carries the fingerprint of the offered bytes.
pub fn add_audited(
    conn: &rusqlite::Connection,
    layout: &Layout,
    bytes: &[u8],
    now: i64,
) -> Result<Added> {
    let print = fingerprint(bytes);
    let result = add(layout, bytes);
    let (subject, decision, code, detail) = match &result {
        Ok(Added::Added {
            key_id,
            key_type,
            file,
        }) => (
            key_id.clone(),
            "added",
            None,
            format!("{print} {key_type} {file}"),
        ),
        Ok(Added::AlreadyPresent { key_id }) => {
            (key_id.clone(), "already-present", None, print.clone())
        }
        Err(error) => (
            declared(bytes).map_or_else(|| print.clone(), |d| d.key_id),
            "refused",
            Some(error.code),
            format!("{print}: {}", error.message),
        ),
    };
    crate::store::audit(
        conn,
        now,
        "keyset-add",
        &subject,
        decision,
        code,
        &detail,
        None,
    )?;
    result
}

/// [`remove`] plus one audit row (`keyset-remove`): removed (with the fingerprint of the
/// removed file) or refused. Returns the file name and its fingerprint.
pub fn remove_audited(
    conn: &rusqlite::Connection,
    layout: &Layout,
    key_id: &str,
    now: i64,
) -> Result<(String, String)> {
    let print = current(layout)?
        .into_iter()
        .find(|(_, bytes)| declared(bytes).is_some_and(|d| d.key_id == key_id))
        .map(|(_, bytes)| fingerprint(&bytes));
    let result = remove(layout, key_id);
    let (decision, code, detail) = match (&result, &print) {
        (Ok(file), Some(print)) => ("removed", None, format!("{print} {file}")),
        (Ok(file), None) => ("removed", None, file.clone()),
        (Err(error), _) => ("refused", Some(error.code), error.message.clone()),
    };
    crate::store::audit(
        conn,
        now,
        "keyset-remove",
        key_id,
        decision,
        code,
        &detail,
        None,
    )?;
    Ok((result?, print.unwrap_or_default()))
}
