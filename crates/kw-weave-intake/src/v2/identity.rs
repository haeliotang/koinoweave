// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's weave identities (section 5 of the format), each in a directory outside the
//! database (`crate::gendir`).
//!
//! ```text
//! gen-<n>/
//!   log.jsonl      the identity log: one record file in each line, oldest first
//!   manifest.key   signs containers (an identity for exports), or
//!   record.key     signs records (an identity for the capability issuer)
//!   control.key    signs the next rotation; it can be kept elsewhere until then
//! ```
//!
//! The recovery key is in the recovery file only. The external verifier judges every change of
//! the log before it is used: a recovery that it does not accept would have no effect, and the
//! owner would not know.

use crate::error::{IntakeError, Result, codes};
use crate::gendir::{self, GenDir};
use crate::v2::judge::{self, Policy};
use crate::v2::recovery::{Opened, RecoveryPath};
use crate::v2::text;
use kw_bridge_weave::v2::record::{Event, KeyPurpose};
use kw_bridge_weave::wr;
use kw_crypto::weave2::{self, Weave2SecretKey, Weave2Suite};
use kw_storage::files;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const LOG_FILE: &str = "log.jsonl";
/// 1,024 events with room for the largest of each.
const MAX_LOG_BYTES: usize = 64 * 1024 * 1024;
/// Larger than any secret key.
const MAX_KEY_BYTES: usize = 1024;

fn bad(message: impl std::fmt::Display) -> IntakeError {
    IntakeError::new(codes::WEAVE_IDENTITY, message.to_string())
}

/// The shared directory code speaks with the codes of the capability issuer.
fn dir_error(error: IntakeError) -> IntakeError {
    match error.code {
        codes::ISSUER_KEY_FILE | codes::ISSUER_REFUSED => bad(error.message),
        _ => error,
    }
}

/// What an identity is for. It decides the class and which key it has beside the control key, so
/// a stolen key of one use is worth nothing in the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// Signs exported containers.
    Export,
    /// The grantee of grants: shows that it may propose a capability. The format lets grants
    /// authorise agents only.
    Issuer,
}

impl Use {
    pub const fn class(self) -> &'static str {
        match self {
            Self::Export => "device",
            Self::Issuer => "agent",
        }
    }

    const fn purpose(self) -> KeyPurpose {
        match self {
            Self::Export => KeyPurpose::Manifest,
            Self::Issuer => KeyPurpose::Record,
        }
    }

    fn of_class(class: &str) -> Result<Self> {
        [Self::Export, Self::Issuer]
            .into_iter()
            .find(|used| used.class() == class)
            .ok_or_else(|| {
                bad(format!(
                    "an identity of the class `{class}` has no use here"
                ))
            })
    }
}

fn key_file(purpose: KeyPurpose) -> String {
    format!("{}.key", purpose.as_str())
}

/// An identity log that is one line, checked by the external verifier against its own start.
#[derive(Clone, Debug)]
pub struct Log {
    /// Never empty.
    values: Vec<Value>,
    files: Vec<Vec<u8>>,
    digests: Vec<String>,
}

impl Log {
    /// The bytes of `log.jsonl`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let values = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).map_err(|e| bad(format!("log: {e}"))))
            .collect::<Result<_>>()?;
        Self::from_values(values)
    }

    pub(crate) fn from_values(values: Vec<Value>) -> Result<Self> {
        let files = values
            .iter()
            .map(|value| Ok(wr::canonical(value)?.into_bytes()))
            .collect::<Result<Vec<_>>>()?;
        let digests = files
            .iter()
            .map(|file| {
                judge::record_digest(file).ok_or_else(|| bad("the log has a malformed event"))
            })
            .collect::<Result<Vec<_>>>()?;
        let linked = values.iter().enumerate().all(|(index, value)| {
            let before = index.checked_sub(1).map(|before| digests[before].as_str());
            text(value, "/body/prev") == before
        });
        if values.is_empty() || !linked {
            return Err(bad("the log is not one line of events from an inception"));
        }
        let log = Self {
            values,
            files,
            digests,
        };
        log.check()?;
        Ok(log)
    }

    /// The last event is valid, and the head of the log.
    fn check(&self) -> Result<()> {
        // The verdict on events depends on no instant; any serves.
        let verdict = Policy::for_own(self.identity(), self.inception())
            .at(0, &self.files)?
            .record(&self.files[self.files.len() - 1])?;
        let head = text(&verdict.report, "/identities/0/head");
        if verdict.accepted && head == Some(self.head()) {
            return Ok(());
        }
        Err(bad(format!(
            "the verifier does not accept the log of {}: {}",
            self.identity(),
            verdict.summary()
        )))
    }

    fn with(&self, event: Value) -> Result<Self> {
        let mut values = self.values.clone();
        values.push(event);
        Self::from_values(values)
    }

    fn last(&self) -> &Value {
        &self.values[self.values.len() - 1]
    }

    fn member(&self, pointer: &str) -> &str {
        text(self.last(), pointer).unwrap_or_default()
    }

    pub fn identity(&self) -> &str {
        self.member("/origin/instance")
    }
    pub fn class(&self) -> &str {
        self.member("/body/class")
    }
    /// The digest that others anchor.
    pub fn inception(&self) -> &str {
        &self.digests[0]
    }
    pub fn head(&self) -> &str {
        &self.digests[self.digests.len() - 1]
    }
    /// The kind of the last event.
    pub fn last_event(&self) -> &str {
        self.member("/body/type")
    }
    /// The key id of the recovery key in force.
    pub fn recovery(&self) -> &str {
        self.member("/body/recovery")
    }
    pub(crate) fn values(&self) -> &[Value] {
        &self.values
    }
    /// The record files, oldest first.
    pub fn files(&self) -> &[Vec<u8>] {
        &self.files
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.files.join(&b'\n');
        bytes.push(b'\n');
        bytes
    }

    fn number(&self, name: &str) -> u64 {
        self.last()["body"][name].as_u64().unwrap_or_default()
    }

    /// Id and suite of the keys with this purpose in the last event.
    fn keys(&self, purpose: KeyPurpose) -> Vec<(String, Weave2Suite)> {
        Self::keys_of(self.last(), purpose)
    }

    /// Ids of the keys with this purpose that were in the directory at `since` or later: those
    /// of the last event, and those that an event after `since` replaced.
    fn keys_since(&self, purpose: KeyPurpose, since: &str) -> BTreeSet<String> {
        // `recorded_at` is this owner's own word, and has one width.
        let replaced = self.values.windows(2).filter(|pair| {
            text(&pair[1], "/recorded_at").is_none_or(|replaced_at| replaced_at >= since)
        });
        replaced
            .map(|pair| &pair[0])
            .chain([self.last()])
            .flat_map(|event| Self::keys_of(event, purpose))
            .map(|(id, _)| id)
            .collect()
    }

    fn keys_of(event: &Value, purpose: KeyPurpose) -> Vec<(String, Weave2Suite)> {
        let keys = event["body"]["keys"].as_array();
        keys.into_iter()
            .flatten()
            .filter(|key| key["purpose"] == purpose.as_str())
            .filter_map(|key| {
                let id = key["key"].as_str()?;
                let suite = Weave2Suite::from_id(id.split_once(':')?.0).ok()?;
                Some((id.to_owned(), suite))
            })
            .collect()
    }

    /// The longer one of two copies. Logs that differ are an accident or a theft, and nobody but
    /// the owner can say which one counts.
    fn longest(self, other: Self) -> Result<Self> {
        let (long, short) = if self.digests.len() >= other.digests.len() {
            (self, other)
        } else {
            (other, self)
        };
        if long.digests.starts_with(&short.digests) {
            return Ok(long);
        }
        Err(bad(format!(
            "two logs of {} and {} differ; keep only the events that you made yourself and try \
             again",
            long.identity(),
            short.identity()
        )))
    }
}

/// The opened directory of an identity, locked against other commands.
pub struct IdentityDir {
    files: GenDir,
    log: Log,
    used: Use,
    /// The key of the use; `None` if the identity has ended.
    key: Option<Weave2SecretKey>,
    _lock: fs::File,
}

impl IdentityDir {
    pub fn open(path: &Path) -> Result<Self> {
        let lock = fs::File::open(path)
            .and_then(|dir| dir.lock().map(|()| dir))
            .map_err(|e| bad(format!("{}: {e}", path.display())))?;
        let files = GenDir::open(path).map_err(dir_error)?;
        let log = files.files().join(LOG_FILE);
        let log = Log::parse(&files::read_private(&log, MAX_LOG_BYTES).map_err(bad)?)?;
        let used = Use::of_class(log.class())?;
        let mut dir = Self {
            files,
            log,
            used,
            key: None,
            _lock: lock,
        };
        if dir.log.last_event() != "deactivation" {
            dir.key = Some(dir.read_key(used.purpose())?);
        }
        Ok(dir)
    }

    fn read_key(&self, purpose: KeyPurpose) -> Result<Weave2SecretKey> {
        let path = self.files.files().join(key_file(purpose));
        let secret = files::read_private(&path, MAX_KEY_BYTES).map_err(bad)?;
        let listed = self.log.keys(purpose);
        let found = listed.iter().find_map(|(id, suite)| {
            let key = Weave2SecretKey::from_secret_bytes(*suite, &secret).ok()?;
            (key.key_id() == *id).then_some(key)
        });
        found.ok_or_else(|| {
            bad(format!(
                "{}: not the {} key of the last event in the log",
                path.display(),
                purpose.as_str()
            ))
        })
    }

    pub fn path(&self) -> &Path {
        self.files.path()
    }
    pub fn log(&self) -> &Log {
        &self.log
    }
    pub fn used(&self) -> Use {
        self.used
    }
    /// The key for the use `used`.
    pub fn key(&self, used: Use) -> Result<&Weave2SecretKey> {
        if self.used != used {
            return Err(bad(format!(
                "{} has the class `{}`; this needs one of the class `{}`",
                self.log.identity(),
                self.used.class(),
                used.class()
            )));
        }
        self.key
            .as_ref()
            .ok_or_else(|| bad(format!("{} has ended", self.log.identity())))
    }

    /// Finish what an interrupted change left. `true` if the change itself was complete.
    fn settle(&self) -> Result<bool> {
        self.files.discard_unfinished()?;
        let replaced = self.files.has_replaced()?;
        self.files.remove_replaced()?;
        Ok(replaced)
    }
}

/// After a command that changed an identity.
#[derive(Clone, Debug)]
pub struct Changed {
    pub log: Log,
    /// An earlier, interrupted change was finished; no other one was made.
    pub finished_interrupted: bool,
}

/// The keys that an event introduces.
struct Keys {
    control: Weave2SecretKey,
    other: Weave2SecretKey,
    purpose: KeyPurpose,
}

impl Keys {
    fn generate(used: Use, suite: Weave2Suite) -> Result<Self> {
        Ok(Self {
            control: Weave2SecretKey::generate(suite).map_err(bad)?,
            other: Weave2SecretKey::generate(suite).map_err(bad)?,
            purpose: used.purpose(),
        })
    }

    fn list(&self) -> [(KeyPurpose, &Weave2SecretKey); 2] {
        [
            (KeyPurpose::Control, &self.control),
            (self.purpose, &self.other),
        ]
    }
}

fn write_generation(dir: &Path, log: &Log, keys: Option<&Keys>) -> Result<()> {
    files::private_dir(dir)?;
    files::write_new(&dir.join(LOG_FILE), &log.to_bytes())?;
    for (purpose, key) in keys.iter().flat_map(|keys| keys.list()) {
        files::write_new(&dir.join(key_file(purpose)), &key.to_secret_bytes())?;
    }
    Ok(())
}

fn new_event_id() -> Result<String> {
    let random = kw_crypto::rng::array::<16>().map_err(bad)?;
    Ok(format!(
        "koinoweave-identity-{}",
        hex::encode(random.as_slice())
    ))
}

fn recovery_key() -> Result<Weave2SecretKey> {
    Weave2SecretKey::generate(Weave2Suite::SlhDsa).map_err(bad)
}

/// Make a new identity in the new directory `path`. After an error without `path` nothing was
/// used yet: delete the recovery file and start again.
pub fn init(
    path: &Path,
    used: Use,
    recovery: &RecoveryPath,
    data_dir: &Path,
    now_millis: i64,
) -> Result<Changed> {
    gendir::check_absent(path).map_err(dir_error)?;
    recovery.check(&[data_dir])?;
    let keys = Keys::generate(used, Weave2Suite::Composite)?;
    let next = recovery_key()?;
    let identity = weave2::new_identity_id().map_err(bad)?;
    let event = Event {
        identity: &identity,
        id: &new_event_id()?,
        recorded_at: &judge::ts(now_millis)?,
        kind: "inception",
        class: used.class(),
        seq: 0,
        epoch: 0,
        prev: None,
        keys: &keys.list(),
        recovery: &next.key_id(),
        recovery_key: None,
        reason: None,
        cutoffs: &[],
        history_cutoff: None,
    };
    let log = Log::from_values(vec![event.sign(None)?])?;
    recovery.store(&log, &next)?;
    crate::fault("N-recovery-stored");
    gendir::create(path, |dir| write_generation(dir, &log, Some(&keys))).map_err(dir_error)?;
    Ok(Changed {
        log,
        finished_interrupted: false,
    })
}

/// The members that an event takes over from the one before it.
fn after<'a>(log: &'a Log, id: &'a str, recorded_at: &'a str) -> Event<'a> {
    Event {
        identity: log.identity(),
        id,
        recorded_at,
        kind: "rotation",
        class: log.class(),
        seq: log.number("seq") + 1,
        epoch: log.number("epoch"),
        prev: Some(log.head()),
        keys: &[],
        recovery: log.recovery(),
        recovery_key: None,
        reason: None,
        cutoffs: &[],
        history_cutoff: None,
    }
}

/// Cutoffs for every record or manifest key that could have been taken at `at` or later. A key that
/// was replaced since counts here too: what it signed is believed until somebody says otherwise.
fn cutoffs(
    log: &Log,
    purpose: KeyPurpose,
    at: &str,
    reason: &'static str,
) -> Vec<(String, String, &'static str)> {
    let keys = log.keys_since(purpose, at);
    keys.into_iter()
        .map(|id| (id, at.to_owned(), reason))
        .collect()
}

fn past(since_millis: i64, now_millis: i64) -> Result<String> {
    if since_millis > now_millis {
        return Err(bad(
            "the time of the compromise or failure is in the future",
        ));
    }
    judge::ts(since_millis)
}

/// Replace both keys by the authority of the control key. With `compromised_since` every
/// record or manifest key that was here at that time or later counts from then on only with
/// evidence of an earlier time.
///
/// Repeated after a crash it finishes the interrupted rotation and makes no second one.
pub fn rotate(path: &Path, compromised_since: Option<i64>, now_millis: i64) -> Result<Changed> {
    let dir = IdentityDir::open(path)?;
    dir.key(dir.used)?;
    if dir.settle()? {
        return Ok(Changed {
            log: dir.log,
            finished_interrupted: true,
        });
    }
    let control = dir.read_key(KeyPurpose::Control)?;
    let keys = Keys::generate(dir.used, control.suite())?;
    let cutoffs = match compromised_since {
        Some(since) => {
            let at = past(since, now_millis)?;
            cutoffs(&dir.log, keys.purpose, &at, "compromised")
        }
        None => Vec::new(),
    };
    let (id, now) = (new_event_id()?, judge::ts(now_millis)?);
    let event = Event {
        keys: &keys.list(),
        cutoffs: &cutoffs,
        ..after(&dir.log, &id, &now)
    };
    let log = dir.log.with(event.sign(Some(&control))?)?;
    dir.files
        .switch(|next| write_generation(next, &log, Some(&keys)))
        .map_err(dir_error)?
        .remove_replaced()?;
    Ok(Changed {
        log,
        finished_interrupted: false,
    })
}

/// Why the recovery key is used. The times are unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The directory is lost, or the recovery key is replaced.
    Planned,
    /// Somebody else has a key. What the keys that were here at `since` or later signed from then
    /// on needs evidence.
    KeyCompromise { since: i64 },
    /// The composite suite is broken. What any composite key signed from `since` on needs
    /// evidence; the new keys are SLH-DSA keys.
    AlgorithmFailure { since: i64 },
}

/// What [`recover`] and [`end`] start from.
pub struct Recovery<'a> {
    /// The directory; missing if it is lost, and made then.
    pub path: &'a Path,
    pub opened: Opened,
    /// A newer log than that of the recovery file, for example out of an export, if the directory
    /// is lost. Rotations that are missing here are undone by the recovery.
    pub newer_log: Option<Log>,
    pub data_dir: &'a Path,
    pub now_millis: i64,
}

impl Reason {
    const fn name(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::KeyCompromise { .. } => "key-compromise",
            Self::AlgorithmFailure { .. } => "algorithm-failure",
        }
    }
}

impl Recovery<'_> {
    /// The directory, if it is there, and the last log known. `Err`: an interrupted run with the
    /// same recovery key that made an event of this `kind` with this `reason` got to its end.
    fn start(
        &mut self,
        kind: &str,
        reason: Option<&str>,
    ) -> Result<std::result::Result<(Option<IdentityDir>, Log), Changed>> {
        let used_key = self.opened.key.key_id();
        let held = if self.path.symlink_metadata().is_ok() {
            Some(IdentityDir::open(self.path)?)
        } else {
            None
        };
        let mut log = self.opened.log.clone();
        if let Some(newer) = self.newer_log.take() {
            log = log.longest(newer)?;
        }
        if let Some(dir) = &held {
            log = log.longest(dir.log.clone())?;
            dir.settle()?;
            let last = dir.log.last();
            if text(last, "/body/recovery_key/key") == Some(used_key.as_str())
                && (dir.log.last_event(), text(last, "/body/reason")) == (kind, reason)
            {
                return Ok(Err(Changed {
                    log: dir.log.clone(),
                    finished_interrupted: true,
                }));
            }
        }
        if log.recovery() != used_key || log.last_event() == "deactivation" {
            return Err(bad(
                "this recovery key was used already, or belongs to an older recovery file; a \
                 second use would put the identity in conflict with itself",
            ));
        }
        Ok(Ok((held, log)))
    }

    fn put(&self, held: Option<IdentityDir>, log: &Log, keys: Option<&Keys>) -> Result<()> {
        match held {
            Some(dir) => {
                let files = dir.files;
                files
                    .switch(|next| write_generation(next, log, keys))
                    .map_err(dir_error)?
                    .remove_replaced()
            }
            None => {
                gendir::create(self.path, |dir| write_generation(dir, log, keys)).map_err(dir_error)
            }
        }
    }
}

/// Replace all keys by the authority of the recovery key, which must be destroyed afterwards.
/// `next` takes the new one.
///
/// After an error or a crash before the switch nothing has changed and nobody has seen the event:
/// delete the new recovery file, keep the old one and start again. Later, a repetition finds that
/// the recovery is complete.
pub fn recover(mut recovery: Recovery<'_>, reason: Reason, next: &RecoveryPath) -> Result<Changed> {
    let (held, log) = match recovery.start("recovery", Some(reason.name()))? {
        Ok(start) => start,
        Err(finished) => {
            // The owner destroys the old file after this. Without the new one nothing is left that
            // could recover or end the identity.
            let opened = next.open().map_err(|e| {
                bad(format!(
                    "the recovery was made before, but its new recovery file is not there: {}. \
                     Name the file that the first run wrote",
                    e.message
                ))
            })?;
            if opened.key.key_id() != finished.log.recovery() {
                return Err(bad(format!(
                    "the recovery was made before, but {} is not the recovery file that it wrote",
                    next.path().display()
                )));
            }
            return Ok(finished);
        }
    };
    next.check(&[recovery.data_dir, recovery.path])?;
    let used = Use::of_class(log.class())?;
    let now = recovery.now_millis;
    let suite = log
        .keys(KeyPurpose::Control)
        .first()
        .map_or(Weave2Suite::Composite, |(_, suite)| *suite);
    let (suite, cutoffs, history_cutoff) = match reason {
        Reason::Planned => (suite, Vec::new(), None),
        Reason::KeyCompromise { since } => {
            let at = past(since, now)?;
            let cutoffs = cutoffs(&log, used.purpose(), &at, "compromised");
            (suite, cutoffs, None)
        }
        Reason::AlgorithmFailure { since } => {
            (Weave2Suite::SlhDsa, Vec::new(), Some(past(since, now)?))
        }
    };
    let keys = Keys::generate(used, suite)?;
    let next_key = recovery_key()?;
    let (id, at) = (new_event_id()?, judge::ts(now)?);
    let event = Event {
        kind: "recovery",
        epoch: log.number("epoch") + 1,
        keys: &keys.list(),
        recovery: &next_key.key_id(),
        recovery_key: Some(&recovery.opened.key),
        reason: Some(reason.name()),
        cutoffs: &cutoffs,
        history_cutoff: history_cutoff.as_deref(),
        ..after(&log, &id, &at)
    };
    let log = log.with(event.sign(None)?)?;
    next.store(&log, &next_key)?;
    crate::fault("G-recovery-stored");
    recovery.put(held, &log, Some(&keys))?;
    Ok(Changed {
        log,
        finished_interrupted: false,
    })
}

/// End the identity for good (a final deactivation). The last key counts from now on only with
/// evidence of an earlier time.
pub fn end(mut recovery: Recovery<'_>) -> Result<Changed> {
    let (held, log) = match recovery.start("deactivation", None)? {
        Ok(start) => start,
        Err(finished) => return Ok(finished),
    };
    let (id, at) = (new_event_id()?, judge::ts(recovery.now_millis)?);
    let cutoffs = cutoffs(&log, Use::of_class(log.class())?.purpose(), &at, "retired");
    let event = Event {
        kind: "deactivation",
        epoch: log.number("epoch") + 1,
        recovery_key: Some(&recovery.opened.key),
        cutoffs: &cutoffs,
        ..after(&log, &id, &at)
    };
    let log = log.with(event.sign(None)?)?;
    recovery.put(held, &log, None)?;
    Ok(Changed {
        log,
        finished_interrupted: false,
    })
}

/// The entry for `anchors` of somebody else's policy. They have to get it through a channel that
/// does not depend on these keys.
pub fn anchor(log: &Log) -> Value {
    json!({"head": log.head(), "identity": log.identity(), "inception": log.inception()})
}
