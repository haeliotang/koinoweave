// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Files, passphrases and output of the commands.

use anyhow::{Result, anyhow, bail};
use kw_contract::{Digest, MAX_LARGE_FILE_BYTES, RECOVERY_FILE_FORMAT, Timestamp};
use kw_crypto::Suite;
use kw_kernel::{Clock, Device, KernelError, SystemClock};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Code of a file that cannot be read or written, as in `kw-storage`.
const FILE_ERROR: &str = "KW-4001";
const TOO_LARGE: &str = "KW-1001";

pub trait KernelResultExt<T> {
    fn kw(self) -> Result<T>;
}

impl<T, E: Into<KernelError>> KernelResultExt<T> for Result<T, E> {
    fn kw(self) -> Result<T> {
        self.map_err(|error| {
            let error = error.into();
            anyhow!("[{}] {}", error.code(), error.detail())
        })
    }
}

/// A fixed clock if a `test-hooks` build is given `KW_TEST_NOW` (RFC 3339), else the system's,
/// and "now" in unix milliseconds, the precision grant windows are compared at.
pub fn clock() -> Result<(Arc<dyn Clock>, i64)> {
    let millis = |at: OffsetDateTime| -> Result<i64> {
        i64::try_from(at.unix_timestamp_nanos().div_euclid(1_000_000))
            .map_err(|_| anyhow!("clock out of range"))
    };
    #[cfg(feature = "test-hooks")]
    if let Ok(raw) = std::env::var("KW_TEST_NOW") {
        let at = OffsetDateTime::parse(&raw, &time::format_description::well_known::Rfc3339)
            .map_err(|e| anyhow!("KW_TEST_NOW `{raw}`: {e}"))?;
        return Ok((
            Arc::new(kw_kernel::FixedClock::new(at.unix_timestamp())),
            millis(at)?,
        ));
    }
    Ok((
        Arc::new(SystemClock::new()),
        millis(OffsetDateTime::now_utc())?,
    ))
}

/// Open an existing device. No command but `init` and `recover --new-device` makes one.
pub fn open(data_dir: &Path) -> Result<Device> {
    Ok(open_millis(data_dir)?.0)
}

/// [`open`] with "now" in unix seconds.
pub fn open_now(data_dir: &Path) -> Result<(Device, i64)> {
    let (device, millis) = open_millis(data_dir)?;
    Ok((device, millis.div_euclid(1000)))
}

/// [`open`] with "now" in unix milliseconds.
pub fn open_millis(data_dir: &Path) -> Result<(Device, i64)> {
    let (clock, millis) = clock()?;
    Ok((Device::open_with_clock(data_dir, clock).kw()?, millis))
}

/// Read a file of at most `limit` bytes.
pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| anyhow!("[{FILE_ERROR}] read {}: {e}", path.display()))?;
    if bytes.len() > limit {
        bail!(
            "[{TOO_LARGE}] {}: larger than {limit} bytes",
            path.display()
        );
    }
    Ok(bytes)
}

pub fn read_all(paths: &[PathBuf], limit: usize) -> Result<Vec<Vec<u8>>> {
    paths.iter().map(|path| read(path, limit)).collect()
}

/// Write a public file, readable for its owner only: operational data says who got what where.
/// An existing file is replaced in one step; a pipe or device is written to. Key material is
/// never replaced, nor is anything written into a directory that holds it: see [`protected`].
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    write_file(path, bytes).map_err(|e| anyhow!("[{FILE_ERROR}] write {}: {e}", path.display()))
}

fn write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let target = place(path)?;
    if !is_file_target(&target) {
        return OpenOptions::new()
            .write(true)
            .open(&target)?
            .write_all(bytes);
    }
    if let Some(why) = protected(&target) {
        return Err(std::io::Error::other(why));
    }
    let temp = beside(&target)?;
    let mut file = create(&temp)?;
    let done = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp, &target));
    if done.is_err() {
        let _ = fs::remove_file(&temp);
    }
    done
}

/// The file behind a link, not the link; for a new file its name in the real directory.
fn place(path: &Path) -> std::io::Result<PathBuf> {
    match path.canonicalize() {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let name = path.file_name().ok_or(ErrorKind::InvalidInput)?;
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            Ok(parent.canonicalize()?.join(name))
        }
        other => other,
    }
}

/// `false` for a pipe or device.
fn is_file_target(target: &Path) -> bool {
    target.metadata().map_or(true, |meta| meta.is_file())
}

fn beside(target: &Path) -> std::io::Result<PathBuf> {
    let name = target.file_name().ok_or(ErrorKind::InvalidInput)?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(".{}.tmp", std::process::id()));
    Ok(target.with_file_name(temp_name))
}

fn create(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Why no output may go to `target` (from [`place`]). One mistyped path must not destroy the only
/// copy of a key.
fn protected(target: &Path) -> Option<&'static str> {
    if target.is_file() {
        let name = target.file_name().and_then(|name| name.to_str());
        if matches!(name, Some("kw.key" | "wr.key" | "owner.key")) {
            return Some("this is a private key; it is never replaced");
        }
        if is_recovery_file(target) {
            return Some("this is a recovery file; it is never replaced");
        }
    }
    for dir in target.ancestors().skip(1) {
        if dir.join("kw.db").symlink_metadata().is_ok() {
            return Some("this is inside the data directory of a device");
        }
        if dir.join("owner.key").symlink_metadata().is_ok() {
            return Some("this is inside the directory of an owner key");
        }
        let generation = fs::read_link(dir.join("current"));
        if generation.is_ok_and(|to| to.to_str().is_some_and(|to| to.starts_with("gen-"))) {
            return Some("this is inside an issuer directory");
        }
    }
    None
}

fn is_recovery_file(path: &Path) -> bool {
    #[derive(serde::Deserialize)]
    struct Head {
        format: String,
    }
    let head = read(path, MAX_LARGE_FILE_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Head>(&bytes).ok());
    head.is_some_and(|head| head.format == RECOVERY_FILE_FORMAT)
}

/// Check the files a command will write, before it changes anything: each can be written, and
/// none is another output or one of `others`, the inputs and the files that the kernel makes.
pub fn check_outputs(others: &[&Path], outputs: &[&Path]) -> Result<()> {
    let mut taken = Vec::new();
    for path in others {
        // An input that is not there is for the command to report.
        if let Ok(target) = place(path) {
            taken.push(target);
        }
    }
    for path in outputs {
        let fail = |e: &dyn std::fmt::Display| {
            anyhow!(
                "[{FILE_ERROR}] output {}: {e}; nothing was changed",
                path.display()
            )
        };
        let target = place(path).map_err(|e| fail(&e))?;
        if target.is_dir() {
            return Err(fail(&"this is a directory"));
        }
        if !is_file_target(&target) {
            continue;
        }
        if taken.iter().any(|other| same_file(other, &target)) {
            return Err(fail(&"another file of this command has the same name"));
        }
        if let Some(why) = protected(&target) {
            return Err(fail(&why));
        }
        let probe = beside(&target).map_err(|e| fail(&e))?;
        create(&probe)
            .and_then(|_| fs::remove_file(&probe))
            .map_err(|e| fail(&e))?;
        taken.push(target);
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    // Many file systems do not distinguish the case of names.
    if a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase() {
        return true;
    }
    match (a.metadata(), b.metadata()) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

pub fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    write(path, &serde_json::to_vec_pretty(value)?)
}

/// Write the public records of an identity. One file holds at most 1 MiB, so there can be more:
/// they get `.2`, `.3` ... after the name.
pub fn write_records(out: &Path, files: &[Vec<u8>]) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    for (index, bytes) in files.iter().enumerate() {
        let mut path = out.as_os_str().to_owned();
        if index > 0 {
            path.push(format!(".{}", index + 1));
        }
        let path = PathBuf::from(path);
        write(&path, bytes)?;
        written.push(path);
    }
    Ok(written)
}

/// `println!` for one line that may hold text from others, see [`printable`]. If standard output
/// is gone, the command still does its work; [`finish`] tells.
macro_rules! say {
    ($($arg:tt)*) => { $crate::io::print_line(&format!($($arg)*)) };
}
/// The same for standard error.
macro_rules! complain {
    ($($arg:tt)*) => { $crate::io::error_line(&format!($($arg)*)) };
}
pub(crate) use {complain, say};

/// Characters that move the cursor, start a terminal command, or change how or whether other
/// text is shown.
fn is_unprintable(c: char) -> bool {
    c.is_control()
        || matches!(
            u32::from(c),
            0xAD | 0x61C | 0x180E | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0xFEFF
                | 0xFFF9..=0xFFFB | 0xE0000..=0xE0FFF
        )
}

fn escape(text: &str, keep_newline: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unprintable(c) && !(keep_newline && c == '\n') {
            // As in JSON, so that JSON output keeps its meaning.
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Text for one line of the terminal. Names, notes and file names come from other people.
pub fn printable(text: &str) -> String {
    escape(text, false)
}

/// The first error of standard output. Afterwards nothing is written to it.
static OUTPUT_ERROR: Mutex<Option<std::io::Error>> = Mutex::new(None);

fn output(write: impl FnOnce(&mut std::io::StdoutLock) -> std::io::Result<()>) {
    let mut error = OUTPUT_ERROR.lock().unwrap_or_else(|e| e.into_inner());
    if error.is_none() {
        *error = write(&mut std::io::stdout().lock()).err();
    }
}

pub fn print_line(text: &str) {
    output(|out| writeln!(out, "{}", printable(text)));
}

pub fn error_line(text: &str) {
    // There is nowhere to report that this failed.
    let _ = writeln!(std::io::stderr(), "{}", printable(text));
}

/// Print a JSON document as it is but for characters that a terminal must not get.
pub fn print_document(json: &str) {
    output(|out| writeln!(out, "{}", escape(json, true)));
}

pub fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    print_document(&serde_json::to_string_pretty(value)?);
    Ok(())
}

/// End the program. A reader that went away (`kw ... | head`) is no error; output that was lost
/// for another reason, for example a full disk, is.
pub fn finish(code: i32) -> ! {
    output(|out| out.flush());
    let error = OUTPUT_ERROR
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let lost = error.filter(|error| error.kind() != ErrorKind::BrokenPipe);
    if let Some(error) = &lost {
        complain!(
            "kw error: [{FILE_ERROR}] standard output: {error}; the command itself was carried out"
        );
    }
    std::process::exit(if code == 0 && lost.is_some() { 1 } else { code })
}

pub fn warn(text: &str) {
    complain!("kw warning: {text}");
}

pub fn parse_ts(value: &str) -> Result<Timestamp> {
    Timestamp::parse(value).map_err(|e| anyhow!("invalid RFC 3339 UTC timestamp `{value}`: {e}"))
}

pub fn parse_unix(value: Option<&str>) -> Result<Option<i64>> {
    value
        .map(|raw| parse_ts(raw).map(|ts| ts.unix_seconds()))
        .transpose()
}

pub fn parse_digest(value: &str) -> Result<Digest> {
    Digest::parse_prefixed(value).map_err(|e| anyhow!("invalid digest `{value}`: {e}"))
}

pub fn parse_suite(value: &str) -> Result<Suite> {
    Suite::from_id(value).map_err(|e| anyhow!("[{}] suite `{value}`: {e}", e.code()))
}

/// A value with a name in kebab-case, as in the JSON artifacts.
pub fn parse_name<T: serde::de::DeserializeOwned>(what: &str, value: &str) -> Result<T> {
    serde_json::from_value(value.into()).map_err(|_| anyhow!("unknown {what} `{value}`"))
}

/// More than any passphrase.
const MAX_PASSPHRASE_BYTES: usize = 1024;

/// The passphrase in `file`, or typed on the terminal without echo. `new` asks twice.
/// Without a file and a terminal the command refuses: a passphrase never comes from an argument,
/// the environment or a pipe that happens to be there.
pub fn passphrase(file: Option<&Path>, prompt: &str, new: bool) -> Result<Zeroizing<String>> {
    if let Some(path) = file {
        let bytes = kw_storage::files::read_private(path, MAX_PASSPHRASE_BYTES).kw()?;
        let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        return passphrase_text(line);
    }
    if !std::io::stdin().is_terminal() {
        bail!("no terminal to ask for the {prompt}; pass it in a file with --passphrase-file");
    }
    let typed = type_passphrase(prompt)?;
    if new && *type_passphrase(&format!("{prompt} again"))? != *typed {
        bail!("the two passphrases differ");
    }
    Ok(typed)
}

fn passphrase_text(bytes: &[u8]) -> Result<Zeroizing<String>> {
    let text = std::str::from_utf8(bytes).map_err(|_| anyhow!("the passphrase is not UTF-8"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// The terminal without echo, and with the interrupt key as a character that ends the input: a
/// signal would end the program with the echo still off. Restored also after an error.
struct Silent {
    before: Termios,
    interrupt: u8,
}

impl Silent {
    fn new() -> rustix::io::Result<Self> {
        let before = tcgetattr(std::io::stdin())?;
        let interrupt = before.special_codes[SpecialCodeIndex::VINTR];
        let mut silent = before.clone();
        silent
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ISIG);
        silent.local_modes.insert(LocalModes::ECHONL);
        silent.special_codes[SpecialCodeIndex::VEOL] = interrupt;
        tcsetattr(std::io::stdin(), OptionalActions::Flush, &silent)?;
        Ok(Self { before, interrupt })
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        let _ = tcsetattr(std::io::stdin(), OptionalActions::Flush, &self.before);
    }
}

fn type_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    let failed = |e: rustix::io::Errno| anyhow!("[{FILE_ERROR}] terminal: {e}");
    let silent = Silent::new().map_err(failed)?;
    let _ = write!(std::io::stderr(), "{}: ", printable(prompt));
    // Read without `Stdin`, whose buffer would keep a copy.
    let mut buffer = Zeroizing::new([0u8; MAX_PASSPHRASE_BYTES]);
    let mut length = 0;
    loop {
        let count = match rustix::io::read(std::io::stdin(), &mut buffer[length..]) {
            Err(rustix::io::Errno::INTR) => continue,
            other => other.map_err(failed)?,
        };
        length += count;
        if buffer[..length].contains(&silent.interrupt) {
            error_line("");
            bail!("interrupted");
        }
        if length > 0 && buffer[length - 1] == b'\n' {
            let text = passphrase_text(&buffer[..length - 1])?;
            // An arrow key or Ctrl-Z that nobody saw would lock the file for ever.
            if text.chars().any(char::is_control) {
                bail!("a control character was typed; nothing was accepted");
            }
            return Ok(text);
        }
        if count == 0 {
            bail!("no passphrase was typed, or it is too long");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_others_stays_on_its_line_and_visible() {
        assert_eq!(
            printable("a\u{1b}[2J\nb\r\u{7f}\u{9b}\u{202e}\u{200b}\u{2028}"),
            "a\\u001b[2J\\u000ab\\u000d\\u007f\\u009b\\u202e\\u200b\\u2028"
        );
        assert_eq!(printable("Müller 配给 \\ \"x\""), "Müller 配给 \\ \"x\"");
        // Outside the basic plane too, and JSON means the same afterwards.
        let value = serde_json::json!({"a\u{e0041}": "\u{85}\u{1b}\n"});
        let text = escape(&serde_json::to_string_pretty(&value).unwrap(), true);
        assert!(text.contains("\\udb40\\udc41") && !text.contains('\u{85}'));
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, value);
    }

    #[test]
    fn outputs_are_checked_against_keys_and_each_other() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let file = |name: &str, text: &str| {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        };
        let recovery = file("recovery", r#"{"format":"kw-recovery-key/1","x":1}"#);
        let database = file("device/kw.db", "db");
        let owner = file("owner/owner.key", "key");
        let test_key = file("identity/kw.key", "key");
        let issuer = file("issuer/gen-1/kw.key", "key");
        std::os::unix::fs::symlink("gen-1", root.join("issuer/current")).unwrap();
        std::os::unix::fs::symlink(&recovery, root.join("link")).unwrap();
        let no = [
            recovery,
            root.join("link"),
            database,
            root.join("device/new.json"),
            root.join("device/../device/deep"),
            owner,
            test_key,
            issuer,
            root.join("issuer/new.json"),
            root.join("missing/new.json"),
        ];
        for path in &no {
            let before = fs::read(path).ok();
            let error = check_outputs(&[], &[path]).unwrap_err().to_string();
            assert!(
                error.contains("KW-4001") && error.contains("nothing was changed"),
                "{error}"
            );
            assert!(write(path, b"other").is_err(), "{}", path.display());
            assert_eq!(fs::read(path).ok(), before);
        }
        let (a, b) = (root.join("a.json"), file("b.json", "old"));
        check_outputs(&[], &[&a, &b, Path::new("/dev/null")]).unwrap();
        fs::hard_link(&b, root.join("c.json")).unwrap();
        for (others, outputs) in [
            (vec![], vec![a.clone(), root.join("A.json")]),
            (vec![], vec![b.clone(), root.join("c.json")]),
            (vec![b.clone()], vec![root.join("device/../b.json")]),
            (vec![a.clone()], vec![a.clone()]),
        ] {
            let others: Vec<&Path> = others.iter().map(PathBuf::as_path).collect();
            let outputs: Vec<&Path> = outputs.iter().map(PathBuf::as_path).collect();
            let error = check_outputs(&others, &outputs).unwrap_err().to_string();
            assert!(error.contains("the same name"), "{error}");
        }
        assert!(!a.exists(), "checking leaves nothing");
        write(&b, b"new").unwrap();
        assert_eq!(fs::read(&b).unwrap(), b"new");
    }
}
