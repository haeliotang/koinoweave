// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A private directory of keys that are replaced together.
//!
//! ```text
//! D/            0700
//!   current     symbolic link to the generation in use
//!   gen-<n>/    0700, its files 0600
//! ```
//!
//! `current` is replaced by a rename, so a reader sees the files of one generation and a crash
//! leaves the old one or the new one. An older generation is removed last; one that is left
//! tells that a change of keys did not reach its end.

use crate::error::{IntakeError, Result, codes};
use kw_storage::files;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

const CURRENT: &str = "current";
/// The new `current` before it gets its name.
const NEXT: &str = ".current.partial";

fn bad(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::ISSUER_KEY_FILE, message.to_string())
}

fn refused(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::ISSUER_REFUSED, message.to_string())
}

fn name_of(number: u32) -> String {
    format!("gen-{number}")
}

fn number_of(name: &str) -> Option<u32> {
    let number = name.strip_prefix("gen-")?.parse().ok()?;
    (name_of(number) == name).then_some(number)
}

/// A directory and the number of its generation in use.
pub(crate) struct GenDir {
    path: PathBuf,
    number: u32,
}

impl GenDir {
    pub fn open(path: &Path) -> Result<Self> {
        check_dir(path)?;
        let number = fs::read_link(path.join(CURRENT))
            .ok()
            .and_then(|target| number_of(target.to_str()?))
            .ok_or_else(|| bad(format!("{}: not a directory of keys", path.display())))?;
        let dir = Self {
            path: path.to_path_buf(),
            number,
        };
        check_dir(&dir.files())?;
        Ok(dir)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory of the generation in use.
    pub fn files(&self) -> PathBuf {
        self.path.join(name_of(self.number))
    }

    /// Numbers of the other generations.
    fn others(&self) -> Result<Vec<u32>> {
        let mut numbers = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let number = entry?.file_name().to_str().and_then(number_of);
            numbers.extend(number.filter(|number| *number != self.number));
        }
        Ok(numbers)
    }

    /// Is a replaced generation still there?
    pub fn has_replaced(&self) -> Result<bool> {
        Ok(self.others()?.iter().any(|number| *number < self.number))
    }

    /// Remove generations that were never in use.
    pub fn discard_unfinished(&self) -> Result<()> {
        for number in self.others()? {
            if number > self.number {
                fs::remove_dir_all(self.path.join(name_of(number)))?;
            }
        }
        remove_if_there(&self.path.join(NEXT))?;
        Ok(files::sync_dir(&self.path)?)
    }

    /// Remove the keys that are replaced. The last step of every change.
    pub fn remove_replaced(&self) -> Result<()> {
        for number in self.others()? {
            if number < self.number {
                fs::remove_dir_all(self.path.join(name_of(number)))?;
            }
        }
        Ok(files::sync_dir(&self.path)?)
    }

    /// Have `write` make the directory of the next generation, and switch to it. Returns the
    /// directory with that one in use; the one before it is gone with `self`.
    pub fn switch(self, write: impl FnOnce(&Path) -> Result<()>) -> Result<Self> {
        let number = self
            .number
            .checked_add(1)
            .ok_or_else(|| refused("no generation number left"))?;
        let name = name_of(number);
        write(&self.path.join(&name))?;
        crate::fault("G-written");
        let next = self.path.join(NEXT);
        symlink(&name, &next)?;
        files::sync_dir(&self.path)?;
        fs::rename(&next, self.path.join(CURRENT))?;
        files::sync_dir(&self.path)?;
        crate::fault("G-switched");
        Ok(Self { number, ..self })
    }
}

/// Make the directory `path` with its first generation: completely, under another name, then
/// renamed. Two commands that do it at once take turns, and the second one finds `path`.
pub(crate) fn create(path: &Path, write: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| refused(format!("{}: no directory name", path.display())))?;
    let mut hidden = std::ffi::OsString::from(".");
    hidden.push(name);
    hidden.push(".partial");
    let temp = path.with_file_name(hidden);
    let parent = match path.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let lock = fs::File::open(parent)?;
    lock.lock()?;
    check_absent(path)?;
    // What an interrupted init left: keys that nobody else ever saw.
    if temp.symlink_metadata().is_ok() {
        fs::remove_dir_all(&temp)?;
    }
    files::private_dir(&temp)?;
    write(&temp.join(name_of(1)))?;
    symlink(name_of(1), temp.join(CURRENT))?;
    files::sync_dir(&temp)?;
    crate::fault("N-dir-written");
    check_absent(path)?;
    fs::rename(&temp, path)?;
    files::sync_dir(parent)?;
    crate::fault("N-dir-renamed");
    Ok(())
}

pub(crate) fn check_absent(path: &Path) -> Result<()> {
    if path.symlink_metadata().is_ok() {
        return Err(refused(format!("{} already exists", path.display())));
    }
    Ok(())
}

fn check_dir(path: &Path) -> Result<()> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| bad(format!("{}: {e}", path.display())))?;
    if !meta.is_dir() {
        return Err(bad(format!("{}: not a directory", path.display())));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(bad(format!(
            "{}: permissions {mode:o} are too open; the directory must be 0700",
            path.display()
        )));
    }
    Ok(())
}

fn remove_if_there(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}
