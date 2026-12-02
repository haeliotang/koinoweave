// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reading received input without following links or blocking on FIFOs (K3), copying it into
//! private staging (K2, F8), and reading stored originals back.
//!
//! Every received file is opened with `O_NONBLOCK | O_NOFOLLOW`; `fstat` must show a regular
//! file whose device and inode equal the `lstat` of the path, then `O_NONBLOCK` is cleared and
//! the bytes are copied. The staged copy is what H1 verifies and what is stored.

use crate::error::{IntakeError, Result, codes};
use hyphaweave_verify::ContainerInput;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// Name of the stored zip inside a store directory.
pub const ZIP_NAME: &str = "container.zip";

/// The two received forms (§11.11: a directory is stored file by file, a zip as the zip).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Directory,
    Zip,
}

impl Form {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Zip => "zip",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "directory" => Some(Self::Directory),
            "zip" => Some(Self::Zip),
            _ => None,
        }
    }
}

fn refused(message: impl Into<String>) -> IntakeError {
    IntakeError::new(codes::IMPORT_INPUT_REFUSED, message)
}

/// Open a regular file without following a symbolic link and without blocking on a FIFO.
pub fn open_regular(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            refused(format!(
                "{}: cannot open as a plain file: {error}",
                path.display()
            ))
        })?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(refused(format!("{}: not a regular file", path.display())));
    }
    // The name may already be gone again (swapped away): that is a refusal, not a storage error.
    let linked = fs::symlink_metadata(path).map_err(|error| {
        refused(format!(
            "{}: replaced while being opened: {error}",
            path.display()
        ))
    })?;
    if !linked.file_type().is_file() || linked.dev() != opened.dev() || linked.ino() != opened.ino()
    {
        return Err(refused(format!(
            "{}: replaced while being opened",
            path.display()
        )));
    }
    clear_nonblocking(&file)?;
    Ok(file)
}

#[allow(unsafe_code)]
fn clear_nonblocking(file: &fs::File) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is an open descriptor owned by `file` for the duration of both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: as above; only the O_NONBLOCK bit is changed.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Read a whole regular file opened by [`open_regular`], refusing more than `cap` bytes.
pub fn read_regular(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let file = open_regular(path)?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(IntakeError::new(
            codes::IMPORT_TOO_LARGE,
            format!("{}: exceeds {cap} bytes", path.display()),
        ));
    }
    Ok(bytes)
}

/// Write a new file (never replacing one), owner-only, and fsync it.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// fsync a directory (best effort on platforms that refuse it).
pub fn fsync_dir(path: &Path) {
    if let Ok(dir) = fs::File::open(path) {
        let _ = dir.sync_all();
    }
}

/// Create a private directory (0700), parents included.
pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

/// A received container copied into private staging.
#[derive(Clone, Debug)]
pub struct Staged {
    pub form: Form,
    /// The staging (later: store) directory.
    pub root: PathBuf,
    /// Relative path → sha256 of every copied file (directory form), or of the zip.
    pub files: BTreeMap<String, [u8; 32]>,
    /// Relative paths of copied directories (directory form), including `readable`.
    pub dirs: Vec<String>,
    /// The zip bytes (zip form).
    pub zip: Option<Vec<u8>>,
}

impl Staged {
    /// The content address of the stored original: sha256 over a listing of every stored
    /// directory and file with its sha256. Recomputed from disk by [`content_id_of`].
    pub fn content_id(&self) -> String {
        listing_id(self.form, &self.dirs, &self.files)
    }

    /// The H1 input for this original.
    pub fn input(&self) -> ContainerInput {
        match (&self.form, &self.zip) {
            (Form::Zip, Some(bytes)) => ContainerInput::Zip(bytes.clone()),
            _ => ContainerInput::Directory(self.root.clone()),
        }
    }
}

fn listing_id(form: Form, dirs: &[String], files: &BTreeMap<String, [u8; 32]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"koinoweave weave intake original/1\n");
    hasher.update(form.as_str().as_bytes());
    hasher.update(b"\n");
    let mut dirs = dirs.to_vec();
    dirs.sort();
    for dir in &dirs {
        hasher.update(b"d ");
        hasher.update(dir.as_bytes());
        hasher.update(b"\n");
    }
    for (path, digest) in files {
        hasher.update(b"f ");
        hasher.update(path.as_bytes());
        hasher.update(b" ");
        hasher.update(hex::encode(digest).as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Copy a received directory or zip into `staging` (which must not exist yet).
pub fn stage_input(input: &Path, staging: &Path, cap: u64) -> Result<Staged> {
    let meta = fs::symlink_metadata(input)
        .map_err(|error| refused(format!("{}: {error}", input.display())))?;
    private_dir(staging)?;
    let mut staged = Staged {
        form: Form::Directory,
        root: staging.to_path_buf(),
        files: BTreeMap::new(),
        dirs: Vec::new(),
        zip: None,
    };
    if meta.file_type().is_file() {
        let bytes = read_regular(input, cap)?;
        write_new(&staging.join(ZIP_NAME), &bytes)?;
        staged.form = Form::Zip;
        staged
            .files
            .insert(ZIP_NAME.to_owned(), Sha256::digest(&bytes).into());
        staged.zip = Some(bytes);
        fsync_dir(staging);
        return Ok(staged);
    }
    if !meta.file_type().is_dir() {
        return Err(refused(format!(
            "{}: neither a container directory nor a zip file",
            input.display()
        )));
    }
    let mut budget = cap;
    let mut entries: usize = 0;
    copy_tree(input, staging, "", &mut staged, &mut budget, &mut entries)?;
    fsync_dir(staging);
    Ok(staged)
}

fn copy_tree(
    source: &Path,
    target: &Path,
    prefix: &str,
    staged: &mut Staged,
    budget: &mut u64,
    entries: &mut usize,
) -> Result<()> {
    let mut names = Vec::new();
    for entry in fs::read_dir(source)? {
        names.push(entry?.file_name());
    }
    names.sort();
    for name in names {
        *entries += 1;
        if *entries > hyphaweave_verify::limits::MAX_CONTAINER_ENTRIES {
            return Err(IntakeError::new(
                codes::IMPORT_TOO_LARGE,
                "too many entries",
            ));
        }
        let Some(name) = name.to_str().map(str::to_owned) else {
            return Err(refused("entry name is not UTF-8"));
        };
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let from = source.join(&name);
        let to = target.join(&name);
        // An entry that vanished since it was listed was swapped away: a refusal.
        let meta = fs::symlink_metadata(&from)
            .map_err(|error| refused(format!("{relative}: changed while being read: {error}")))?;
        let kind = meta.file_type();
        if relative == "readable" {
            // K2 / F8: `readable/` is never read or stored. A directory becomes an empty
            // `readable/`; a regular file becomes an empty file, so H1 still sees the defect
            // (E_CONTAINER_ENTRY); anything else is refused before verification.
            if kind.is_dir() {
                private_dir(&to)?;
                staged.dirs.push(relative);
            } else if kind.is_file() {
                write_new(&to, b"")?;
                staged.files.insert(relative, Sha256::digest(b"").into());
            } else {
                return Err(refused(
                    "`readable` is neither a directory nor a regular file",
                ));
            }
            continue;
        }
        if kind.is_dir() {
            private_dir(&to)?;
            staged.dirs.push(relative.clone());
            copy_tree(&from, &to, &relative, staged, budget, entries)?;
            fsync_dir(&to);
        } else if kind.is_file() {
            let bytes = read_regular(&from, *budget).map_err(|error| {
                if error.code == codes::IMPORT_TOO_LARGE {
                    IntakeError::new(
                        codes::IMPORT_TOO_LARGE,
                        format!(
                            "container exceeds {} bytes",
                            crate::DEVICE_MAX_CONTAINER_BYTES
                        ),
                    )
                } else {
                    error
                }
            })?;
            *budget -= bytes.len() as u64;
            write_new(&to, &bytes)?;
            staged.files.insert(relative, Sha256::digest(&bytes).into());
        } else {
            return Err(refused(format!(
                "{relative}: symbolic links, FIFOs and devices are refused"
            )));
        }
    }
    Ok(())
}

/// Recompute the content address of a stored original from disk.
pub fn content_id_of(root: &Path, form: Form) -> Result<String> {
    let mut files = BTreeMap::new();
    let mut dirs = Vec::new();
    walk_stored(root, root, &mut files, &mut dirs)?;
    if form == Form::Zip && (files.len() != 1 || !files.contains_key(ZIP_NAME)) {
        return Err(IntakeError::storage("stored zip original has extra files"));
    }
    Ok(listing_id(form, &dirs, &files))
}

fn walk_stored(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, [u8; 32]>,
    dirs: &mut Vec<String>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map_err(IntakeError::storage)?
            .to_str()
            .ok_or_else(|| IntakeError::storage("stored name is not UTF-8"))?
            .to_owned();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            dirs.push(relative);
            if path.file_name().and_then(|n| n.to_str()) != Some("readable")
                || path.parent() != Some(root)
            {
                walk_stored(root, &path, files, dirs)?;
            }
        } else if meta.file_type().is_file() {
            let bytes = read_regular(&path, crate::DEVICE_MAX_CONTAINER_BYTES)?;
            files.insert(relative, Sha256::digest(&bytes).into());
        } else {
            return Err(IntakeError::storage(format!(
                "stored original contains a non-regular entry {relative}"
            )));
        }
    }
    Ok(())
}

/// The H1 input for a stored original.
pub fn stored_input(root: &Path, form: Form) -> Result<ContainerInput> {
    Ok(match form {
        Form::Directory => ContainerInput::Directory(root.to_path_buf()),
        Form::Zip => ContainerInput::Zip(read_regular(
            &root.join(ZIP_NAME),
            crate::DEVICE_MAX_CONTAINER_BYTES,
        )?),
    })
}

/// Read one member (`manifest.json`, `records/<hex>.json`) of a staged or stored original.
/// Returns `None` when it is absent or unreadable.
pub fn read_member(root: &Path, form: Form, name: &str, cap: usize) -> Option<Vec<u8>> {
    match form {
        Form::Directory => read_regular(&root.join(name), cap as u64).ok(),
        Form::Zip => {
            let bytes =
                read_regular(&root.join(ZIP_NAME), crate::DEVICE_MAX_CONTAINER_BYTES).ok()?;
            let archive = hyphaweave_verify::zip::open(&bytes).ok()?;
            let entry = archive.entries.iter().find(|entry| entry.name == name)?;
            archive.read(entry, cap as u64).ok()
        }
    }
}

/// Read the stored file of a record by its `sha256:<hex>` digest.
pub fn read_record(root: &Path, form: Form, digest: &str) -> Option<Vec<u8>> {
    let hex = crate::digest_hex(digest)?;
    read_member(
        root,
        form,
        &format!("records/{hex}.json"),
        hyphaweave_verify::limits::MAX_RECORD_BYTES,
    )
}
