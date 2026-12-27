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
use hyphaweave_verify::zip::{self, ZipArchive};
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
    copy_tree_from(input, staging, &mut staged, &mut budget, &mut entries)?;
    fsync_dir(staging);
    Ok(staged)
}

/// Descriptor-relative reading of a received directory (K3 for directories too): every
/// directory is opened with `openat(parent, name, O_DIRECTORY | O_NOFOLLOW)` and listed through
/// its own descriptor, every file with `openat(parent, name, O_NOFOLLOW | O_NONBLOCK)`. No path
/// is resolved twice, so a directory swapped for a symbolic link while the tree is read is never
/// followed, and any entry that vanishes or changes type is a refusal of the input (KWW-2005),
/// not a storage error.
#[allow(unsafe_code)]
mod at {
    use std::ffi::{CStr, CString, OsString};
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::path::Path;

    fn c_name(name: &std::ffi::OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    fn open(parent: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: `name` is a valid NUL-terminated string; `parent` is AT_FDCWD or an open
        // descriptor borrowed for the duration of the call.
        let fd = unsafe { libc::openat(parent, name.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by openat and is owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Open the input directory itself (its last component is not followed).
    pub fn open_root(path: &Path) -> io::Result<OwnedFd> {
        let name = c_name(path.as_os_str())?;
        open(
            libc::AT_FDCWD,
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    }

    /// Open a subdirectory of `parent` by name, never through a link.
    pub fn open_dir(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> io::Result<OwnedFd> {
        let name = c_name(name)?;
        open(
            parent.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    }

    /// Open a file of `parent` by name, never through a link, never blocking on a FIFO.
    pub fn open_file(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> io::Result<fs::File> {
        let name = c_name(name)?;
        let fd = open(
            parent.as_raw_fd(),
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )?;
        Ok(fs::File::from(fd))
    }

    /// The kind of an entry, without following it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        Dir,
        File,
        Other,
    }

    pub fn kind(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> io::Result<Kind> {
        let name = c_name(name)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `stat` is a valid out pointer; `name` is NUL-terminated; `parent` is open.
        let rc = unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat succeeded and filled the buffer.
        let mode = unsafe { stat.assume_init() }.st_mode & libc::S_IFMT;
        Ok(if mode == libc::S_IFDIR {
            Kind::Dir
        } else if mode == libc::S_IFREG {
            Kind::File
        } else {
            Kind::Other
        })
    }

    fn clear_errno() {
        // SAFETY: errno is thread-local; the location is valid for this thread.
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: as above.
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        // SAFETY: as above.
        #[cfg(target_os = "android")]
        unsafe {
            *libc::__errno() = 0;
        }
    }

    /// The names in an open directory (without `.` and `..`), read through its descriptor.
    pub fn list(dir: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
        // fdopendir takes ownership of the descriptor it is given, so it gets a duplicate.
        // SAFETY: `dir` is an open descriptor.
        let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is an open directory descriptor now owned by the stream.
        let stream = unsafe { libc::fdopendir(dup) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: fdopendir failed, so `dup` is still ours to close.
            unsafe { libc::close(dup) };
            return Err(error);
        }
        let mut names = Vec::new();
        let result = loop {
            // readdir reports an error only through errno, so clear it first.
            clear_errno();
            // SAFETY: `stream` is a valid open directory stream.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                let errno = io::Error::last_os_error();
                break if errno.raw_os_error() == Some(0) {
                    Ok(())
                } else {
                    Err(errno)
                };
            }
            // SAFETY: readdir returned a valid entry whose d_name is NUL-terminated.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = name.to_bytes();
            if bytes != b"." && bytes != b".." {
                names.push(OsString::from_vec(bytes.to_vec()));
            }
        };
        // SAFETY: `stream` is valid and closed exactly once (this also closes `dup`).
        unsafe { libc::closedir(stream) };
        result.map(|()| names)
    }
}

/// Copy a received directory tree into staging through descriptors only ([`at`]).
fn copy_tree_from(
    input: &Path,
    staging: &Path,
    staged: &mut Staged,
    budget: &mut u64,
    entries: &mut usize,
) -> Result<()> {
    let root = at::open_root(input).map_err(|error| {
        refused(format!(
            "{}: changed while being read: {error}",
            input.display()
        ))
    })?;
    copy_tree(&root, staging, "", staged, budget, entries)
}

fn copy_tree(
    source: &std::os::fd::OwnedFd,
    target: &Path,
    prefix: &str,
    staged: &mut Staged,
    budget: &mut u64,
    entries: &mut usize,
) -> Result<()> {
    use std::os::fd::AsFd as _;
    let changed = |relative: &str, error: std::io::Error| {
        refused(format!("{relative}: changed while being read: {error}"))
    };
    let shown = if prefix.is_empty() { "." } else { prefix };
    let mut names = at::list(source.as_fd()).map_err(|error| changed(shown, error))?;
    names.sort();
    for name in names {
        *entries += 1;
        if *entries > hyphaweave_verify::limits::MAX_CONTAINER_ENTRIES {
            return Err(IntakeError::new(
                codes::IMPORT_TOO_LARGE,
                "too many entries",
            ));
        }
        let Some(text) = name.to_str().map(str::to_owned) else {
            return Err(refused("entry name is not UTF-8"));
        };
        let relative = if prefix.is_empty() {
            text.clone()
        } else {
            format!("{prefix}/{text}")
        };
        let to = target.join(&text);
        // An entry that vanished since it was listed was swapped away: a refusal.
        let kind = at::kind(source.as_fd(), &name).map_err(|error| changed(&relative, error))?;
        if relative == "readable" {
            // K2 / F8: `readable/` is never read or stored. A directory becomes an empty
            // `readable/`; a regular file becomes an empty file, so H1 still sees the defect
            // (E_CONTAINER_ENTRY); anything else is refused before verification.
            match kind {
                at::Kind::Dir => {
                    private_dir(&to)?;
                    staged.dirs.push(relative);
                }
                at::Kind::File => {
                    write_new(&to, b"")?;
                    staged.files.insert(relative, Sha256::digest(b"").into());
                }
                at::Kind::Other => {
                    return Err(refused(
                        "`readable` is neither a directory nor a regular file",
                    ));
                }
            }
            continue;
        }
        match kind {
            at::Kind::Dir => {
                // O_NOFOLLOW | O_DIRECTORY: a directory swapped for a link (or anything else)
                // since `fstatat` fails here instead of being followed.
                let dir = at::open_dir(source.as_fd(), &name)
                    .map_err(|error| changed(&relative, error))?;
                private_dir(&to)?;
                staged.dirs.push(relative.clone());
                copy_tree(&dir, &to, &relative, staged, budget, entries)?;
                fsync_dir(&to);
            }
            at::Kind::File => {
                let file = at::open_file(source.as_fd(), &name)
                    .map_err(|error| changed(&relative, error))?;
                if !file
                    .metadata()
                    .map_err(|error| changed(&relative, error))?
                    .file_type()
                    .is_file()
                {
                    return Err(refused(format!("{relative}: replaced while being opened")));
                }
                clear_nonblocking(&file)?;
                let mut bytes = Vec::new();
                file.take(budget.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|error| changed(&relative, error))?;
                if bytes.len() as u64 > *budget {
                    return Err(IntakeError::new(
                        codes::IMPORT_TOO_LARGE,
                        format!(
                            "container exceeds {} bytes",
                            crate::DEVICE_MAX_CONTAINER_BYTES
                        ),
                    ));
                }
                *budget -= bytes.len() as u64;
                write_new(&to, &bytes)?;
                staged.files.insert(relative, Sha256::digest(&bytes).into());
            }
            at::Kind::Other => {
                return Err(refused(format!(
                    "{relative}: symbolic links, FIFOs and devices are refused"
                )));
            }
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

#[cfg(test)]
thread_local! {
    /// Calls of [`Original::open`].
    pub(crate) static OPENED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A staged or stored original. A zip is read into memory here and parsed by
/// [`Original::members`].
pub struct Original {
    root: PathBuf,
    /// `None` for a directory.
    zip: Option<Vec<u8>>,
}

/// The members of an [`Original`]. A sender decides how many records a zip holds, so whoever
/// reads several of them makes this once: parsing goes through the whole central directory.
pub struct Members<'a> {
    root: &'a Path,
    zip: Option<Zip<'a>>,
}

struct Zip<'a> {
    archive: ZipArchive<'a>,
    /// Position in `archive.entries` by name.
    positions: BTreeMap<String, usize>,
}

impl Original {
    /// A zip that cannot be read has no members.
    pub fn open(root: &Path, form: Form) -> Self {
        #[cfg(test)]
        OPENED.set(OPENED.get() + 1);
        let zip = (form == Form::Zip).then(|| {
            read_regular(&root.join(ZIP_NAME), crate::DEVICE_MAX_CONTAINER_BYTES)
                .unwrap_or_default()
        });
        Self {
            root: root.to_path_buf(),
            zip,
        }
    }

    pub fn members(&self) -> Option<Members<'_>> {
        let zip = match &self.zip {
            None => None,
            Some(bytes) => {
                let archive = zip::open(bytes).ok()?;
                let mut positions = BTreeMap::new();
                for (position, entry) in archive.entries.iter().enumerate() {
                    positions.entry(entry.name.clone()).or_insert(position);
                }
                Some(Zip { archive, positions })
            }
        };
        Some(Members {
            root: &self.root,
            zip,
        })
    }
}

impl Members<'_> {
    /// Read one member (`manifest.json`, `records/<hex>.json`). `None` when it is absent or
    /// unreadable.
    pub fn member(&self, name: &str, cap: usize) -> Option<Vec<u8>> {
        match &self.zip {
            None => read_regular(&self.root.join(name), cap as u64).ok(),
            Some(zip) => {
                let entry = &zip.archive.entries[*zip.positions.get(name)?];
                zip.archive.read(entry, cap as u64).ok()
            }
        }
    }

    /// Read the file of a record by its `sha256:<hex>` digest.
    pub fn record(&self, digest: &str) -> Option<Vec<u8>> {
        let hex = crate::digest_hex(digest)?;
        self.member(
            &format!("records/{hex}.json"),
            hyphaweave_verify::limits::MAX_RECORD_BYTES,
        )
    }
}

/// [`Members::member`] for a single read.
pub fn read_member(root: &Path, form: Form, name: &str, cap: usize) -> Option<Vec<u8>> {
    Original::open(root, form).members()?.member(name, cap)
}

/// [`Members::record`] for a single read.
pub fn read_record(root: &Path, form: Form, digest: &str) -> Option<Vec<u8>> {
    Original::open(root, form).members()?.record(digest)
}
