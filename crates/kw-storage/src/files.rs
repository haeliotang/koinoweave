// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Private files: only the owner can read them, and they are never half written.

use crate::StorageError;
use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const LOCK_FILE: &str = "device.lock";
/// Any access for group or others.
const LOOSE: u32 = 0o077;

#[allow(unsafe_code)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid has no arguments, no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn c_path(path: &Path) -> std::io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| ErrorKind::InvalidInput.into())
}

/// Can this process create files in `dir`? `false` also for a read-only volume.
#[allow(unsafe_code)]
pub(crate) fn is_writable(dir: &Path) -> bool {
    let Ok(dir) = c_path(dir) else { return false };
    // SAFETY: `dir` is a valid C string for the whole call, which only reads it.
    unsafe { libc::access(dir.as_ptr(), libc::W_OK) == 0 }
}

/// Rename in one step, but fail if `to` exists.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn rename_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both are valid C strings for the whole call, which only reads them.
    match unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Rename in one step, but fail if `to` exists.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn rename_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    let here = libc::AT_FDCWD;
    // SAFETY: both are valid C strings for the whole call, which only reads them.
    let result = unsafe {
        libc::renameat2(
            here,
            from.as_ptr(),
            here,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn rename_exclusive(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

/// Give the complete file `temp` the name `path`, unless that is taken.
fn publish(temp: &Path, path: &Path) -> std::io::Result<()> {
    match rename_exclusive(temp, path) {
        Err(e)
            if e.kind() == ErrorKind::Unsupported
                || [libc::ENOTSUP, libc::EINVAL, libc::ENOSYS]
                    .map(Some)
                    .contains(&e.raw_os_error()) =>
        {
            // Not every file system has that rename. A hard link also fails if the name is taken,
            // but a crash here leaves both names.
            fs::hard_link(temp, path)?;
            fs::remove_file(temp)
        }
        result => result,
    }
}

fn unsafe_file(path: &Path, reason: &str) -> StorageError {
    StorageError::UnsafeFile(format!("{} {reason}", path.display()))
}

fn at(path: &Path, action: &str, error: &std::io::Error) -> StorageError {
    StorageError::Io(format!("cannot {action} {}: {error}", path.display()))
}

fn check_owner(path: &Path, owner: u32, uid: u32) -> Result<(), StorageError> {
    if owner == uid {
        Ok(())
    } else {
        Err(unsafe_file(path, "belongs to another user"))
    }
}

/// Refuse a file that is not regular, not ours, or open to others.
fn check_private(path: &Path, meta: &Metadata, uid: u32) -> Result<(), StorageError> {
    if !meta.is_file() {
        return Err(unsafe_file(path, "is not a regular file"));
    }
    check_owner(path, meta.uid(), uid)?;
    check_mode(path, meta)
}

pub(crate) fn check_mode(path: &Path, meta: &Metadata) -> Result<(), StorageError> {
    let mode = meta.permissions().mode() & 0o7777;
    if mode & LOOSE != 0 {
        return Err(unsafe_file(
            path,
            &format!("is open to other users (mode {mode:o})"),
        ));
    }
    Ok(())
}

/// Take access away from group and others, if they have any.
pub(crate) fn tighten(path: &Path, meta: &Metadata) -> Result<(), StorageError> {
    check_owner(path, meta.uid(), effective_uid())?;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & LOOSE != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(mode & !LOOSE))
            .map_err(|e| at(path, "restrict", &e))?;
    }
    Ok(())
}

/// Create `dir` with mode 0700, or take access away from others if it exists.
pub fn private_dir(dir: &Path) -> Result<(), StorageError> {
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| at(parent, "create", &e))?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(parent)?;
            }
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(at(dir, "create", &e)),
    }
    let meta = fs::metadata(dir).map_err(|e| at(dir, "stat", &e))?;
    if !meta.is_dir() {
        return Err(unsafe_file(dir, "is not a directory"));
    }
    tighten(dir, &meta)
}

/// Make created, renamed and removed names in `dir` durable.
pub fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|e| at(dir, "sync", &e))
}

/// Options that refuse a symlink and do not block on a FIFO.
fn no_follow() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600);
    options
}

/// Read a file of at most `limit` bytes that must be regular, ours and closed to others.
/// Checks and content use one handle, so the file cannot be exchanged in between.
pub fn read_private(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let file = no_follow().read(true).open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            unsafe_file(path, "is a symbolic link")
        } else {
            at(path, "open", &e)
        }
    })?;
    let meta = file.metadata().map_err(|e| at(path, "stat", &e))?;
    check_private(path, &meta, effective_uid())?;
    // Full capacity at once: growing would leave copies of a secret behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| at(path, "read", &e))?;
    if bytes.len() > limit {
        return Err(unsafe_file(path, "is too large"));
    }
    Ok(bytes)
}

/// Create `path` with mode 0600 and this content, durably and never replacing anything. A crash
/// leaves either no `path` or the complete file.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    write_new_with(path, bytes, || ())
}

/// [`write_new`], calling `before_publish` once the content is durable under a temporary name.
pub(crate) fn write_new_with(
    path: &Path,
    bytes: &[u8],
    before_publish: impl FnOnce(),
) -> Result<(), StorageError> {
    let temp = temp_path(path)?;
    let mut file = no_follow()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|e| at(&temp, "create", &e))?;
    let published = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| at(&temp, "write", &e))
        .and_then(|()| {
            before_publish();
            publish(&temp, path).map_err(|e| at(path, "create", &e))
        });
    if let Err(error) = published {
        fs::remove_file(&temp).map_err(|e| at(&temp, "remove", &e))?;
        return Err(error);
    }
    sync_dir(path.parent().unwrap_or(Path::new("")))
}

/// Find out whether [`write_new`] and [`read_private`] will work for `path`, by writing, reading
/// and removing another file beside it. A FAT or exFAT volume, for example, knows neither owners
/// nor modes, nor a way to publish a file without replacing one.
pub fn check_private_target(path: &Path) -> Result<(), StorageError> {
    let probe = temp_path(path)?;
    write_new(&probe, b"probe")?;
    let read = read_private(&probe, 16).map(drop);
    fs::remove_file(&probe).map_err(|e| at(&probe, "remove", &e))?;
    read
}

/// Copies of `path` that an interrupted [`write_new`] left beside it. They can be complete.
pub fn unfinished_copies(path: &Path) -> Result<Vec<PathBuf>, StorageError> {
    let Some(name) = path.file_name() else {
        return Ok(Vec::new());
    };
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| at(dir, "read", &e))? {
        let entry = entry.map_err(|e| at(dir, "read", &e))?;
        if temp_base(&entry.file_name().to_string_lossy()) == Some(&*name.to_string_lossy()) {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// The name for which [`temp_path`] made `name`.
pub(crate) fn temp_base(name: &str) -> Option<&str> {
    let (base, random) = name
        .strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')?;
    let is_random = random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit());
    is_random.then_some(base)
}

/// `.<name>.<random>.tmp` beside `path`.
fn temp_path(path: &Path) -> Result<PathBuf, StorageError> {
    let name = path
        .file_name()
        .ok_or_else(|| unsafe_file(path, "is not a file name"))?;
    let random = hex::encode(kw_crypto::rng::array::<8>()?.as_slice());
    Ok(path.with_file_name(format!(".{}.{random}.tmp", name.to_string_lossy())))
}

/// The exclusive lock of a data directory: held while a device is created, opened for writing
/// (not while it stays open) or its KEK is replaced. Released on drop. Taking it twice in one
/// process blocks for ever.
#[derive(Debug)]
pub(crate) struct DeviceLock(#[allow(dead_code)] File);

impl DeviceLock {
    pub(crate) fn acquire(dir: &Path) -> Result<Self, StorageError> {
        let path = dir.join(LOCK_FILE);
        let file = no_follow()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| at(&path, "open", &e))?;
        file.lock().map_err(|e| at(&path, "lock", &e))?;
        Ok(Self(file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_new_file_is_private_complete_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        write_new(&path, b"one").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(read_private(&path, 3).unwrap().as_slice(), b"one");
        assert!(write_new(&path, b"two").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"one");
        // No temporary is left, neither after success nor after refusal.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// R4-5: publishing leaves one name at every moment, and what a crash before it leaves is
    /// found.
    #[test]
    fn a_file_never_has_two_names_and_leftovers_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recovery.json");
        let names = || fs::read_dir(dir.path()).unwrap().count();
        let temp = temp_path(&path).unwrap();
        fs::write(&temp, b"complete").unwrap();
        assert_eq!(
            unfinished_copies(&path).unwrap(),
            std::slice::from_ref(&temp)
        );
        assert!(
            unfinished_copies(&dir.path().join("other"))
                .unwrap()
                .is_empty()
        );
        rename_exclusive(&temp, &path).unwrap();
        assert_eq!(names(), 1);
        assert_eq!(fs::read(&path).unwrap(), b"complete");
        // The name is taken now.
        fs::write(&temp, b"second").unwrap();
        assert!(publish(&temp, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"complete");
        assert_eq!(unfinished_copies(&path).unwrap(), [temp]);
    }

    /// R4-7: found out before anything is written there for good.
    #[test]
    fn an_unusable_target_is_found_and_the_probe_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recovery.json");
        check_private_target(&path).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        assert!(check_private_target(&path).is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn reading_refuses_loose_linked_special_and_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        write_new(&path, b"four").unwrap();
        assert_eq!(read_private(&path, 3).unwrap_err().code(), "KW-4003");
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(read_private(&link, 9).unwrap_err().code(), "KW-4003");
        assert_eq!(read_private(dir.path(), 9).unwrap_err().code(), "KW-4003");
        for loose in [0o640, 0o604, 0o620] {
            fs::set_permissions(&path, fs::Permissions::from_mode(loose)).unwrap();
            assert_eq!(read_private(&path, 9).unwrap_err().code(), "KW-4003");
            assert_eq!(mode(&path), loose, "reading changes nothing");
        }
    }

    /// Another owner cannot be set up without root, so the rule itself is tested.
    #[test]
    fn a_file_of_another_user_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        write_new(&path, b"x").unwrap();
        let meta = fs::metadata(&path).unwrap();
        check_private(&path, &meta, meta.uid()).unwrap();
        let error = check_private(&path, &meta, meta.uid() + 1).unwrap_err();
        assert_eq!(error.code(), "KW-4003");
    }

    #[test]
    fn directories_are_created_private_and_tightened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b");
        private_dir(&path).unwrap();
        assert_eq!(mode(&path), 0o700);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&path).unwrap();
        assert_eq!(mode(&path), 0o700);
    }

    #[test]
    fn the_device_lock_excludes_a_second_holder() {
        let dir = tempfile::tempdir().unwrap();
        let lock = DeviceLock::acquire(dir.path()).unwrap();
        let other = File::open(dir.path().join(LOCK_FILE)).unwrap();
        assert!(other.try_lock().is_err());
        drop(lock);
        other.try_lock().unwrap();
    }
}
