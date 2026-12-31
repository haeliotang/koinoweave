// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The set of valid KW-004 records of one identity, and its state.
//!
//! A record is judged by its own ancestry only. The state is a pure function of the set of valid
//! records, so it never depends on the order of arrival. Storage, pinning and trust belong to
//! the kernel. See `docs/protocols/kw-004-identity-0.2.md`.

use crate::canonical::Digest;
use crate::error::{ContractError, ErrorCode};
use crate::identity::{
    CheckedRecord, IDENTITY_PROTOCOL, IdentityRecord, RecordBody, RecordSignature, RecoverReason,
    RevokeAuthority, RevokeReason, invalid, key_fingerprints,
};
use crate::keys::{IdentityId, KeyRef, KeyRegistry, RegisteredKey};
use crate::time::Timestamp;
use crate::util::{PROTOCOL_VERSION, decode_base64, encode_base64};
use kw_crypto::{KeyId, Policy, PublicKey, Purpose, SecretKey, Suite, Usage};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// At most this many `rotate` records between recovery-signed records.
pub const MAX_ROTATES_IN_A_ROW: u32 = 31;
/// At most this many `recover` records on a path.
pub const MAX_RECOVERS: u32 = 7;
/// The epoch of the g-th `recover` on a path is g times this.
pub const RECOVER_EPOCH_STEP: u32 = 65_536;

/// Answers whether a key id or a component digest of this key belongs to *another* pinned
/// identity. An error means that the registry could not be read; it aborts the import.
pub type ForeignKeyCheck<'a> = &'a dyn Fn(&PublicKey) -> Result<bool, ContractError>;

/// For an identity judged alone, for example in a recovery file.
pub fn no_other_identities(_: &PublicKey) -> Result<bool, ContractError> {
    Ok(false)
}

/// Cryptographic check of one record signature, without policy.
type SignatureCheck = fn(&PublicKey, Purpose, &[u8], &str) -> Result<(), ContractError>;

fn check_signature(
    key: &PublicKey,
    purpose: Purpose,
    message: &[u8],
    value: &str,
) -> Result<(), ContractError> {
    // `VouchedHistory` ignores tightenings, but not the built-in policy: a composite key never
    // passes as recovery key, whatever the checks before this one. The caller applies the policy
    // itself, because which usage applies depends on the record's descendants.
    Ok(kw_crypto::verify(
        key,
        purpose,
        message,
        &decode_base64(value)?,
        &Policy::builtin(),
        Usage::VouchedHistory,
    )?)
}

/// What a record's ancestry, itself included, says about the point it stands at.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lineage {
    /// Record that introduced the operational key in force here, and that key's epoch.
    key_record: Digest,
    epoch: u32,
    /// Record that introduced the recovery key in force here.
    recovery_record: Digest,
    /// `rotate` records back to the nearest `recover` or genesis.
    rotates: u32,
    /// `recover` records back to genesis.
    recovers: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    checked: CheckedRecord,
    lineage: Lineage,
    fingerprints: Vec<String>,
}

impl Held {
    fn digest(&self) -> Digest {
        self.checked.digest()
    }

    fn body(&self) -> &RecordBody {
        &self.checked.record().body
    }

    fn seq(&self) -> u32 {
        self.checked.record().seq
    }

    fn is_recover(&self) -> bool {
        matches!(self.body(), RecordBody::Recover { .. })
    }
}

/// A record with a valid ancestry and valid signatures. `permitted` is the policy verdict for
/// usage `New`, not applied yet.
struct Candidate {
    position: usize,
    held: Held,
    permitted: Result<(), ContractError>,
}

type Candidates = BTreeMap<Digest, Candidate>;

/// The valid records held for one identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityChain {
    identity_id: IdentityId,
    records: BTreeMap<Digest, Held>,
}

/// One refused record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordIssue {
    /// Position in the supplied list.
    pub position: usize,
    /// `None` if the record failed before its digest could be computed.
    pub record_digest: Option<Digest>,
    pub error: ContractError,
}

/// What an import did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Newly held records, parents before children. These are the ones to store.
    pub added: Vec<Digest>,
    /// Records that were held already: no-ops.
    pub known: Vec<Digest>,
    /// By position.
    pub issues: Vec<RecordIssue>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityStatus {
    Active,
    /// The head is an operational `revoke`; a later `recover` lifts it.
    Stopped,
    /// Two branches of equal right.
    Conflict,
    /// Revoked by the recovery key. Final.
    Revoked,
}

impl IdentityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Stopped => "STOPPED",
            Self::Conflict => "CONFLICT",
            Self::Revoked => "REVOKED",
        }
    }

    /// May a new artifact of this identity be accepted? `KW-8008` in conflict, `KW-8010` if
    /// stopped or revoked.
    pub fn check_accepting(self) -> Result<(), ContractError> {
        let code = match self {
            Self::Active => return Ok(()),
            Self::Conflict => ErrorCode::IdentityConflict,
            Self::Stopped | Self::Revoked => ErrorCode::IdentityRevoked,
        };
        Err(ContractError::new(
            code,
            format!("identity is {}", self.as_str()),
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyState {
    /// The current key of an ACTIVE identity.
    Active,
    /// Replaced by a `rotate` on the way to the head.
    Retired { accept_until: Timestamp },
    /// Final. Refused for every new acceptance.
    Compromised,
    /// None of the above, `none` in text: the identity is not ACTIVE, so nothing is accepted from
    /// this key now.
    Inactive,
}

/// Outcome of [`KeyState::first_acceptance`] when it is not a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstAcceptance {
    Accept,
    /// The device's time does not decide it: quarantine, whatever the time policy
    /// (`KW-1104`, or `KW-1103` without a time anchor).
    Uncertain,
}

impl KeyState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired { .. } => "retired",
            Self::Compromised => "compromised",
            Self::Inactive => "none",
        }
    }

    fn refuse(&self) -> ContractError {
        ContractError::new(
            ErrorCode::KeyEpochNotAccepted,
            format!("signing key is {}", self.as_str()),
        )
    }

    /// First acceptance of a capability at a device time within `[earliest, latest]` (Unix
    /// seconds). `KW-8009` if the key is compromised or certainly past `accept_until`.
    pub fn first_acceptance(
        &self,
        earliest_unix: i64,
        latest_unix: i64,
    ) -> Result<FirstAcceptance, ContractError> {
        let nanos = |seconds: i64| i128::from(seconds) * 1_000_000_000;
        match self {
            Self::Active => Ok(FirstAcceptance::Accept),
            Self::Retired { accept_until } if nanos(latest_unix) < accept_until.unix_nanos() => {
                Ok(FirstAcceptance::Accept)
            }
            Self::Retired { accept_until } if nanos(earliest_unix) < accept_until.unix_nanos() => {
                Ok(FirstAcceptance::Uncertain)
            }
            _ => Err(self.refuse()),
        }
    }

    /// For a receipt and its witnesses: a retired key is accepted if the executor's `signed_at`
    /// is not after `accept_until`. `KW-8009` otherwise, and for a compromised key.
    pub fn check_signed_at(&self, signed_at: &Timestamp) -> Result<(), ContractError> {
        match self {
            Self::Active => Ok(()),
            Self::Retired { accept_until }
                if signed_at.unix_nanos() <= accept_until.unix_nanos() =>
            {
                Ok(())
            }
            _ => Err(self.refuse()),
        }
    }
}

/// One key introduced by a held record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    /// The record that introduced it.
    pub record_digest: Digest,
    pub epoch: u32,
    pub key_id: KeyId,
    pub key: PublicKey,
    pub purposes: Vec<Purpose>,
    pub state: KeyState,
}

/// State of an identity: a pure function of the set of valid records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityState {
    pub status: IdentityStatus,
    /// The last record that counts; for STOPPED the `revoke`. `None` in CONFLICT and REVOKED.
    pub head: Option<Digest>,
    /// Every introduced key, by (epoch, record digest).
    pub keys: Vec<KeyEntry>,
}

impl IdentityState {
    /// The key in force of an ACTIVE identity.
    pub fn current_key(&self) -> Option<&KeyEntry> {
        self.keys.iter().find(|k| k.state == KeyState::Active)
    }

    pub fn key(&self, epoch: u32, key_id: &KeyId) -> Option<&KeyEntry> {
        self.keys
            .iter()
            .find(|k| k.epoch == epoch && k.key_id == *key_id)
    }
}

/// What a new `recover` record says; see [`IdentityChain::recover`].
pub struct RecoverPlan<'a> {
    /// Any held record that is not a `revoke`. It must descend from the latest recovery-signed
    /// record that can be found, or the identity ends in permanent CONFLICT.
    pub parent: Digest,
    pub new_key: &'a SecretKey,
    pub purposes: &'a [Purpose],
    /// `None` keeps the recovery key.
    pub new_recovery_key: Option<&'a SecretKey>,
    pub reason: RecoverReason,
    /// Epochs of ancestors, besides the parent's, whose keys are declared compromised.
    pub compromised_epochs: &'a [u32],
    pub issued_at: Timestamp,
}

impl IdentityChain {
    /// An identity of which nothing is held yet.
    pub fn new(identity_id: IdentityId) -> Self {
        Self {
            identity_id,
            records: BTreeMap::new(),
        }
    }

    /// Rebuild a chain from records that were accepted before. Ancestry and signatures are
    /// checked again; the crypto policy is not, since a record stays valid after a tightening.
    /// The first problem is the error. This grants nothing to records from outside: use
    /// [`Self::import`] for those.
    pub fn load(identity_id: IdentityId, records: &[Value]) -> Result<Self, ContractError> {
        let mut chain = Self::new(identity_id);
        let report = chain.import_with(records, None, &no_other_identities, check_signature)?;
        match report.issues.into_iter().next() {
            Some(issue) => Err(issue.error),
            None => Ok(chain),
        }
    }

    /// Add records from outside, in any order. Refusals are in the report and do not stop
    /// unrelated records; an outer error comes only from `foreign` and leaves the chain
    /// unchanged. Importing a held record again changes nothing.
    pub fn import(
        &mut self,
        records: &[Value],
        policy: &Policy,
        foreign: ForeignKeyCheck,
    ) -> Result<ImportReport, ContractError> {
        let judged = Some((policy, Usage::New));
        self.import_with(records, judged, foreign, check_signature)
    }

    /// [`Self::import`] for ledger replay only: the records were accepted at an earlier event, and
    /// `policy` is the one of that event. A suite that was retired since then (`HistoryOnly`) is
    /// permitted. Never use this for records from outside.
    pub fn import_recorded(
        &mut self,
        records: &[Value],
        policy: &Policy,
        foreign: ForeignKeyCheck,
    ) -> Result<ImportReport, ContractError> {
        let judged = Some((policy, Usage::History));
        self.import_with(records, judged, foreign, check_signature)
    }

    /// Like [`Self::load`], for a chain that must be exactly one line in ascending order: each
    /// record is checked in full, with the one before it as its parent, before the next. A
    /// repeated or reordered record or a second branch is `KW-8007`.
    pub(crate) fn load_line(
        identity_id: IdentityId,
        records: &[Value],
    ) -> Result<Self, ContractError> {
        let mut chain = Self::new(identity_id);
        let mut last = None;
        for value in records {
            let checked = CheckedRecord::new(value)?;
            if checked.record().previous_digest != last {
                return Err(invalid("a record does not follow the one before it"));
            }
            last = Some(checked.digest());
            let record = std::slice::from_ref(value);
            let report = chain.import_with(record, None, &no_other_identities, check_signature)?;
            if let Some(issue) = report.issues.into_iter().next() {
                return Err(issue.error);
            }
        }
        Ok(chain)
    }

    fn import_with(
        &mut self,
        records: &[Value],
        judged: Option<(&Policy, Usage)>,
        foreign: ForeignKeyCheck,
        check: SignatureCheck,
    ) -> Result<ImportReport, ContractError> {
        let mut report = ImportReport::default();
        // Copies of one record differ in their signatures only. There is one issue for each
        // refused digest, not for each copy.
        let mut copies: BTreeMap<(u32, Digest), Vec<(usize, CheckedRecord)>> = BTreeMap::new();
        let mut foreign_records = BTreeSet::new();
        for (position, value) in records.iter().enumerate() {
            let checked = match CheckedRecord::new(value) {
                Ok(checked) => checked,
                Err(error) => {
                    report.refuse(position, None, error);
                    continue;
                }
            };
            let digest = checked.digest();
            if checked.record().identity_id != self.identity_id {
                if foreign_records.insert(digest) {
                    let error = invalid("record of another identity");
                    report.refuse(position, Some(digest), error);
                }
            } else if self.records.contains_key(&digest) {
                report.known.push(digest);
            } else {
                copies
                    .entry((checked.record().seq, digest))
                    .or_default()
                    .push((position, checked));
            }
        }

        // Ancestry and signatures, parents first.
        let mut candidates = Candidates::new();
        let mut order = Vec::new();
        for ((_, digest), copies) in copies {
            let (first, checked) = &copies[0];
            let lineage = match self.lineage(checked, &candidates, foreign) {
                Ok(lineage) => lineage,
                Err(error) if error.code() == ErrorCode::IdentityRecordInvalid => {
                    report.refuse(*first, Some(digest), error);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let expected = self.expected_signers(checked, &candidates)?;
            let verdict = |copy: &CheckedRecord| check_signatures(copy, &expected, check);
            let first_failure = match verdict(checked) {
                Ok(()) => None,
                Err(error) => Some((*first, error)),
            };
            let good = match &first_failure {
                None => Some(0),
                Some(_) => (1..copies.len()).find(|i| verdict(&copies[*i].1).is_ok()),
            };
            let (Some(good), permitted) = (good, permitted(&expected, checked, judged)) else {
                if let Some((position, error)) = first_failure {
                    report.refuse(position, Some(digest), error);
                }
                continue;
            };
            let (position, checked) = copies.into_iter().nth(good).expect("index of a copy");
            let fingerprints = checked.new_keys().flat_map(key_fingerprints).collect();
            order.push(digest);
            candidates.insert(
                digest,
                Candidate {
                    position,
                    permitted,
                    held: Held {
                        checked,
                        lineage,
                        fingerprints,
                    },
                },
            );
        }

        // A recovery-signed record that is permitted by itself vouches for all its ancestors.
        let mut vouched = BTreeSet::new();
        for candidate in candidates.values() {
            if candidate.held.body().is_recovery_signed() && candidate.permitted.is_ok() {
                let mut parent = candidate.held.checked.record().previous_digest;
                while let Some(ancestor) = parent.and_then(|p| candidates.get(&p)) {
                    vouched.insert(ancestor.held.digest());
                    parent = ancestor.held.checked.record().previous_digest;
                }
            }
        }

        for digest in order {
            let candidate = candidates.remove(&digest).expect("listed once");
            let parent = candidate.held.checked.record().previous_digest;
            let verdict = if vouched.contains(&digest) {
                Ok(())
            } else {
                candidate.permitted
            };
            let verdict = verdict.and_then(|()| match parent {
                Some(parent) if !self.records.contains_key(&parent) => {
                    Err(invalid("the parent record was refused"))
                }
                _ => Ok(()),
            });
            match verdict {
                Ok(()) => {
                    self.records.insert(digest, candidate.held);
                    report.added.push(digest);
                }
                Err(error) => report.refuse(candidate.position, Some(digest), error),
            }
        }
        report.issues.sort_by_key(|issue| issue.position);
        Ok(report)
    }

    /// Section 2 of the specification: everything that follows from the ancestors.
    fn lineage(
        &self,
        checked: &CheckedRecord,
        candidates: &Candidates,
        foreign: ForeignKeyCheck,
    ) -> Result<Lineage, ContractError> {
        let record = checked.record();
        let digest = checked.digest();
        let parent = match record.previous_digest {
            None => {
                if record.genesis_identity_id()? != record.identity_id {
                    return Err(invalid("identity_id is not the hash of this genesis"));
                }
                None
            }
            Some(parent) => {
                let parent = self
                    .find(&parent, candidates)
                    .ok_or_else(|| invalid("the parent record is missing or invalid"))?;
                if matches!(parent.body(), RecordBody::Revoke { .. }) {
                    return Err(invalid("nothing follows a revoke"));
                }
                if u64::from(record.seq) != u64::from(parent.seq()) + 1 {
                    return Err(invalid("seq is not the parent's plus one"));
                }
                Some(parent)
            }
        };

        let mut used: BTreeSet<&str> = BTreeSet::new();
        let mut ancestor_epochs = BTreeSet::new();
        let mut next = parent;
        while let Some(ancestor) = next {
            used.extend(ancestor.fingerprints.iter().map(String::as_str));
            ancestor_epochs.extend(ancestor.body().new_key().map(|(epoch, ..)| epoch));
            next = self.parent(ancestor, candidates);
        }
        let own: Vec<_> = checked.new_keys().flat_map(key_fingerprints).collect();
        if !own.iter().all(|fingerprint| used.insert(fingerprint)) {
            return Err(invalid("a key or component was used before"));
        }
        for key in checked.new_keys() {
            if foreign(key)? {
                return Err(invalid("a key or component belongs to another identity"));
            }
        }

        let Some(parent) = parent else {
            return Ok(Lineage {
                key_record: digest,
                epoch: 0,
                recovery_record: digest,
                rotates: 0,
                recovers: 0,
            });
        };
        let mut lineage = parent.lineage.clone();
        match &record.body {
            RecordBody::Genesis { .. } => return Err(invalid("a genesis has no parent")),
            RecordBody::Rotate { .. } => {
                lineage.key_record = digest;
                lineage.epoch += 1;
                lineage.rotates += 1;
                if lineage.rotates > MAX_ROTATES_IN_A_ROW {
                    return Err(invalid("too many rotate records without a recover"));
                }
            }
            RecordBody::Recover {
                reason,
                compromised_epochs,
                ..
            } => {
                lineage.recovers += 1;
                if lineage.recovers > MAX_RECOVERS {
                    return Err(invalid("too many recover records"));
                }
                if !compromised_epochs
                    .iter()
                    .all(|epoch| ancestor_epochs.contains(epoch))
                {
                    return Err(invalid("a compromised epoch is not an ancestor's"));
                }
                let old = self.key_of(&parent.lineage.key_record, candidates)?;
                if *reason == RecoverReason::AlgorithmFailure
                    && checked.key().is_some_and(|new| new.suite() == old.suite())
                {
                    return Err(invalid("algorithm-failure needs a different suite"));
                }
                lineage.key_record = digest;
                lineage.epoch = lineage.recovers * RECOVER_EPOCH_STEP;
                lineage.rotates = 0;
                if checked.recovery_key().is_some() {
                    lineage.recovery_record = digest;
                }
            }
            RecordBody::Revoke { .. } => {}
        }
        if record
            .body
            .new_key()
            .is_some_and(|(epoch, ..)| epoch != lineage.epoch)
        {
            return Err(invalid("epoch is not the one its ancestry gives"));
        }
        Ok(lineage)
    }

    fn find<'a>(&'a self, digest: &Digest, candidates: &'a Candidates) -> Option<&'a Held> {
        self.records
            .get(digest)
            .or_else(|| candidates.get(digest).map(|c| &c.held))
    }

    fn parent<'a>(&'a self, held: &Held, candidates: &'a Candidates) -> Option<&'a Held> {
        self.find(&held.checked.record().previous_digest?, candidates)
    }

    fn key_of<'a>(
        &'a self,
        digest: &Digest,
        candidates: &'a Candidates,
    ) -> Result<&'a PublicKey, ContractError> {
        self.find(digest, candidates)
            .and_then(|held| held.checked.key())
            .ok_or_else(|| invalid("no key in force"))
    }

    /// The keys that must have signed, one for each required signature. Call after
    /// [`Self::lineage`] accepted the record.
    fn expected_signers(
        &self,
        checked: &CheckedRecord,
        candidates: &Candidates,
    ) -> Result<Vec<PublicKey>, ContractError> {
        let parent = checked
            .record()
            .previous_digest
            .and_then(|digest| self.find(&digest, candidates));
        let mut own_recovery = checked.recovery_key();
        // The first recovery signature is by the key in force at the parent, if there is one.
        let mut old_recovery = match parent {
            Some(parent) => self
                .find(&parent.lineage.recovery_record, candidates)
                .and_then(|held| held.checked.recovery_key()),
            None => None,
        };
        let required = checked.record().body.required_signatures().iter();
        required
            .map(|purpose| {
                match purpose {
                    Purpose::IdentityControl => parent.and_then(|parent| {
                        self.key_of(&parent.lineage.key_record, candidates).ok()
                    }),
                    Purpose::IdentityProofOfPossession => checked.key(),
                    _ => old_recovery.take().or_else(|| own_recovery.take()),
                }
                .cloned()
                .ok_or_else(|| invalid("no key in force for a signature"))
            })
            .collect()
    }

    pub fn identity_id(&self) -> &IdentityId {
        &self.identity_id
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn record(&self, digest: &Digest) -> Option<&CheckedRecord> {
        self.records.get(digest).map(|held| &held.checked)
    }

    /// Every held record, by (`seq`, digest).
    pub fn records(&self) -> Vec<&CheckedRecord> {
        let mut all: Vec<_> = self.records.values().map(|held| &held.checked).collect();
        all.sort_by_key(|checked| (checked.record().seq, checked.digest()));
        all
    }

    /// Key ids and component digests of every held key, for the rule that a key belongs to one
    /// pinned identity only.
    pub fn fingerprints(&self) -> impl Iterator<Item = &str> {
        self.records
            .values()
            .flat_map(|held| held.fingerprints.iter().map(String::as_str))
    }

    /// Strict ancestors, nearest first.
    fn ancestors<'a>(&'a self, held: &'a Held) -> impl Iterator<Item = &'a Held> {
        let parent = |held: &'a Held| {
            held.checked
                .record()
                .previous_digest
                .and_then(|digest| self.records.get(&digest))
        };
        std::iter::successors(parent(held), move |held| parent(held))
    }

    fn is_ancestor(&self, ancestor: &Held, of: &Held) -> bool {
        self.ancestors(of)
            .any(|held| held.digest() == ancestor.digest())
    }

    /// The ancestry of a held record from genesis, itself included. Empty if it is not held.
    pub fn path_to(&self, digest: &Digest) -> Vec<&CheckedRecord> {
        let Some(held) = self.records.get(digest) else {
            return Vec::new();
        };
        let mut path: Vec<_> = std::iter::once(held)
            .chain(self.ancestors(held))
            .map(|held| &held.checked)
            .collect();
        path.reverse();
        path
    }

    /// `Ok`: the last record of a set that is one line. `Err`: two unrelated records of it.
    fn last_of<'a>(&'a self, set: &[&'a Held]) -> Option<Result<&'a Held, [&'a Held; 2]>> {
        let last = *set.iter().max_by_key(|held| (held.seq(), held.digest()))?;
        let other = set
            .iter()
            .find(|held| held.digest() != last.digest() && !self.is_ancestor(held, last));
        Some(match other {
            None => Ok(last),
            Some(other) => Err([last, other]),
        })
    }

    /// The last `recover`, or genesis: the base of the state and the end of the chain in a
    /// recovery file. `None` if nothing is held or two `recover` records are unrelated.
    pub fn recovery_base(&self) -> Option<Digest> {
        self.base()?.ok().map(Held::digest)
    }

    fn base(&self) -> Option<Result<&Held, [&Held; 2]>> {
        let recovers: Vec<_> = self.records.values().filter(|h| h.is_recover()).collect();
        self.last_of(&recovers)
            .or_else(|| self.records.values().find(|h| h.seq() == 0).map(Ok))
    }

    fn verdict(&self) -> Option<Verdict<'_>> {
        let revoked = self.records.values().find(|held| {
            matches!(held.body(), RecordBody::Revoke { .. }) && held.body().is_recovery_signed()
        });
        if let Some(revoke) = revoked {
            return Some(Verdict::Revoked(revoke));
        }
        let base = match self.base()? {
            Ok(base) => base,
            Err(pair) => return Some(Verdict::Conflict(pair)),
        };
        let line: Vec<_> = self
            .records
            .values()
            .filter(|held| held.digest() == base.digest() || self.is_ancestor(base, held))
            .collect();
        Some(match self.last_of(&line)? {
            Ok(head) => Verdict::Head(head),
            Err(pair) => Verdict::Conflict(pair),
        })
    }

    /// The state, or `None` if nothing is held.
    pub fn state(&self) -> Option<IdentityState> {
        let (status, head) = match self.verdict()? {
            Verdict::Revoked(_) => (IdentityStatus::Revoked, None),
            Verdict::Conflict(_) => (IdentityStatus::Conflict, None),
            Verdict::Head(head) if matches!(head.body(), RecordBody::Revoke { .. }) => {
                (IdentityStatus::Stopped, Some(head))
            }
            Verdict::Head(head) => (IdentityStatus::Active, Some(head)),
        };
        // Which `rotate` on the way to the head replaced which key, and until when it counts.
        let mut retired = BTreeMap::new();
        let mut current = None;
        if let (IdentityStatus::Active, Some(head)) = (status, head) {
            current = Some(head.lineage.key_record);
            let line = std::iter::once(head).chain(self.ancestors(head));
            for held in line {
                if let (RecordBody::Rotate { accept_until, .. }, Some(parent)) =
                    (held.body(), self.ancestors(held).next())
                {
                    retired.insert(parent.lineage.key_record, accept_until);
                }
            }
        }
        let compromised = self.compromised_keys();
        let mut keys = Vec::new();
        for held in self.records.values() {
            let (Some((epoch, _, purposes)), Some(key)) =
                (held.body().new_key(), held.checked.key())
            else {
                continue;
            };
            let record_digest = held.digest();
            let key_id = key.key_id();
            let is_current = current == Some(record_digest);
            let state = if compromised.contains(&key_id) {
                KeyState::Compromised
            } else if is_current {
                KeyState::Active
            } else if let Some(accept_until) = retired.get(&record_digest) {
                KeyState::Retired {
                    accept_until: (*accept_until).clone(),
                }
            } else {
                KeyState::Inactive
            };
            keys.push(KeyEntry {
                record_digest,
                epoch,
                key_id,
                key: key.clone(),
                purposes: purposes.to_vec(),
                state,
            });
        }
        keys.sort_by_key(|entry| (entry.epoch, entry.record_digest));
        Some(IdentityState {
            status,
            head: head.map(Held::digest),
            keys,
        })
    }

    /// Union over every held `recover`, so a key never leaves this set as records are added. It
    /// is by key id: a key that also stands at another epoch or branch is compromised there too.
    fn compromised_keys(&self) -> BTreeSet<KeyId> {
        let mut compromised = BTreeSet::new();
        for recover in self.records.values() {
            let RecordBody::Recover {
                reason,
                compromised_epochs,
                ..
            } = recover.body()
            else {
                continue;
            };
            let before: BTreeSet<Digest> = self.ancestors(recover).map(Held::digest).collect();
            let replaced = self
                .ancestors(recover)
                .next()
                .map(|parent| parent.lineage.key_record);
            let failed_suite = replaced
                .filter(|_| *reason == RecoverReason::AlgorithmFailure)
                .and_then(|digest| self.records.get(&digest))
                .and_then(|held| held.checked.key())
                .map(PublicKey::suite);
            for held in self.records.values() {
                let (Some((epoch, ..)), Some(key)) = (held.body().new_key(), held.checked.key())
                else {
                    continue;
                };
                let digest = held.digest();
                let hit = if before.contains(&digest) {
                    replaced == Some(digest)
                        || compromised_epochs.contains(&epoch)
                        || failed_suite == Some(key.suite())
                } else {
                    digest != recover.digest() && !self.is_ancestor(recover, held)
                };
                if hit {
                    compromised.insert(key.key_id());
                }
            }
        }
        compromised
    }

    /// The records another device needs to reach this state: the ancestry of the head, of the
    /// recovery `revoke`, or of two unrelated records that prove the conflict. By (`seq`, digest).
    pub fn export_records(&self) -> Vec<&CheckedRecord> {
        let ends = match self.verdict() {
            None => Vec::new(),
            Some(Verdict::Head(held) | Verdict::Revoked(held)) => vec![held],
            Some(Verdict::Conflict(pair)) => pair.to_vec(),
        };
        let mut records = BTreeMap::new();
        for end in ends {
            for checked in self.path_to(&end.digest()) {
                records.insert((checked.record().seq, checked.digest()), checked);
            }
        }
        records.into_values().collect()
    }

    /// Reference of the key in force of an ACTIVE identity, to sign as it. Otherwise the error
    /// of [`IdentityStatus::check_accepting`], or `KW-8007` if nothing is held.
    pub fn current_signer(&self) -> Result<KeyRef, ContractError> {
        let state = self
            .state()
            .ok_or_else(|| invalid("no record of this identity is held"))?;
        state.status.check_accepting()?;
        let entry = state.current_key().ok_or_else(|| {
            ContractError::new(
                ErrorCode::KeyEpochNotAccepted,
                "the key in force is compromised",
            )
        })?;
        Ok(KeyRef::new(
            self.identity_id.clone(),
            entry.epoch,
            &entry.key,
        ))
    }

    // ---- Making records. Each result is checked in full before it is returned; nothing is added
    // to the chain until the caller imports it.

    /// Make the genesis record of a new identity.
    pub fn create_genesis(
        key: &SecretKey,
        recovery_key: &SecretKey,
        purposes: &[Purpose],
        issued_at: Timestamp,
        policy: &Policy,
    ) -> Result<IdentityRecord, ContractError> {
        let nonce = kw_crypto::rng::array::<32>()?;
        let body = RecordBody::Genesis {
            nonce: encode_base64(nonce.as_slice()),
            epoch: 0,
            key: key.public_key().into(),
            recovery_key: recovery_key.public_key().into(),
            purposes: sorted(purposes),
        };
        // The id is computed from the record without it, so any well-formed value can stand in.
        let placeholder = IdentityId::from_digest(Digest::from_bytes([0; 32]));
        let mut record = Self::new(placeholder).unsigned(body, None, issued_at);
        record.identity_id = record.genesis_identity_id()?;
        Self::new(record.identity_id.clone()).seal(record, &[key, recovery_key], policy)
    }

    /// Replace the key in force by `new_key`. Only for an ACTIVE identity. It never claims a
    /// compromise: use [`Self::recover`] for that.
    pub fn rotate(
        &self,
        current: &SecretKey,
        new_key: &SecretKey,
        purposes: &[Purpose],
        accept_until: Timestamp,
        issued_at: Timestamp,
        policy: &Policy,
    ) -> Result<IdentityRecord, ContractError> {
        let head = self.active_head()?;
        let body = RecordBody::Rotate {
            epoch: head.lineage.epoch + 1,
            key: new_key.public_key().into(),
            purposes: sorted(purposes),
            accept_until,
        };
        let record = self.unsigned(body, Some(head), issued_at);
        self.seal(record, &[current, new_key], policy)
    }

    /// Replace the key in force with the recovery key's authority.
    pub fn recover(
        &self,
        recovery_key: &SecretKey,
        plan: &RecoverPlan,
        policy: &Policy,
    ) -> Result<IdentityRecord, ContractError> {
        let parent = self.held(&plan.parent)?;
        let epochs: BTreeSet<u32> = plan.compromised_epochs.iter().copied().collect();
        let body = RecordBody::Recover {
            epoch: (parent.lineage.recovers + 1) * RECOVER_EPOCH_STEP,
            key: plan.new_key.public_key().into(),
            purposes: sorted(plan.purposes),
            recovery_key: plan.new_recovery_key.map(|key| key.public_key().into()),
            reason: plan.reason,
            compromised_epochs: epochs.into_iter().collect(),
        };
        let record = self.unsigned(body, Some(parent), plan.issued_at.clone());
        let mut signers = vec![recovery_key, plan.new_key];
        signers.extend(plan.new_recovery_key);
        self.seal(record, &signers, policy)
    }

    /// Stop an ACTIVE identity with its operational key.
    pub fn revoke_operational(
        &self,
        current: &SecretKey,
        reason: RevokeReason,
        issued_at: Timestamp,
        policy: &Policy,
    ) -> Result<IdentityRecord, ContractError> {
        let body = RecordBody::Revoke {
            reason,
            authority: RevokeAuthority::Operational,
        };
        let record = self.unsigned(body, Some(self.active_head()?), issued_at);
        self.seal(record, &[current], policy)
    }

    /// Revoke the identity for ever. `parent` is any held record that is not a `revoke`.
    pub fn revoke_final(
        &self,
        recovery_key: &SecretKey,
        parent: &Digest,
        reason: RevokeReason,
        issued_at: Timestamp,
        policy: &Policy,
    ) -> Result<IdentityRecord, ContractError> {
        let body = RecordBody::Revoke {
            reason,
            authority: RevokeAuthority::Recovery,
        };
        let record = self.unsigned(body, Some(self.held(parent)?), issued_at);
        self.seal(record, &[recovery_key], policy)
    }

    fn held(&self, digest: &Digest) -> Result<&Held, ContractError> {
        self.records
            .get(digest)
            .ok_or_else(|| invalid("the parent record is not held"))
    }

    fn active_head(&self) -> Result<&Held, ContractError> {
        self.current_signer()?;
        match self.verdict() {
            Some(Verdict::Head(head)) => Ok(head),
            _ => Err(invalid("the identity has no head")),
        }
    }

    fn unsigned(
        &self,
        body: RecordBody,
        parent: Option<&Held>,
        issued_at: Timestamp,
    ) -> IdentityRecord {
        IdentityRecord {
            protocol: IDENTITY_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            identity_id: self.identity_id.clone(),
            seq: parent.map_or(0, |parent| parent.seq() + 1),
            body,
            previous_digest: parent.map(Held::digest),
            issued_at,
            signatures: Vec::new(),
        }
    }

    /// Sign with the given keys in the order of the required signatures, then check the result.
    fn seal(
        &self,
        mut record: IdentityRecord,
        signers: &[&SecretKey],
        policy: &Policy,
    ) -> Result<IdentityRecord, ContractError> {
        let message = record.signing_bytes()?;
        for (purpose, key) in record.body.required_signatures().iter().zip(signers) {
            let value = kw_crypto::sign(key, *purpose, &message, policy)?;
            record.signatures.push(RecordSignature {
                purpose: *purpose,
                key_id: key.public_key().key_id(),
                suite: key.suite().id().to_owned(),
                value: encode_base64(&value),
            });
        }
        let checked = CheckedRecord::new(&record.to_value()?)?;
        let none = Candidates::new();
        self.lineage(&checked, &none, &no_other_identities)?;
        check_signatures(
            &checked,
            &self.expected_signers(&checked, &none)?,
            check_signature,
        )?;
        Ok(record)
    }
}

enum Verdict<'a> {
    Revoked(&'a Held),
    Conflict([&'a Held; 2]),
    Head(&'a Held),
}

impl ImportReport {
    fn refuse(&mut self, position: usize, record_digest: Option<Digest>, error: ContractError) {
        self.issues.push(RecordIssue {
            position,
            record_digest,
            error,
        });
    }
}

impl KeyRegistry for IdentityChain {
    fn keys_at(
        &self,
        identity_id: &IdentityId,
        epoch: u32,
    ) -> Result<Vec<RegisteredKey>, ContractError> {
        if *identity_id != self.identity_id {
            return Ok(Vec::new());
        }
        let entry = |held: &Held| {
            let (at, _, purposes) = held.body().new_key()?;
            (at == epoch).then_some(RegisteredKey {
                key: held.checked.key()?.clone(),
                purposes: purposes.to_vec(),
            })
        };
        Ok(self.records.values().filter_map(entry).collect())
    }
}

/// Step I4: for each signature the expected key and suite (`KW-8004`), then the cryptography
/// (`KW-1005`).
fn check_signatures(
    checked: &CheckedRecord,
    expected: &[PublicKey],
    check: SignatureCheck,
) -> Result<(), ContractError> {
    let message = checked.record().signing_bytes()?;
    for (signature, key) in checked.record().signatures.iter().zip(expected) {
        key.check_claim(Suite::from_id(&signature.suite)?, signature.key_id.as_str())?;
        check(key, signature.purpose, &message, &signature.value)?;
    }
    Ok(())
}

/// Step I5; without a policy everything is permitted.
fn permitted(
    signers: &[PublicKey],
    checked: &CheckedRecord,
    judged: Option<(&Policy, Usage)>,
) -> Result<(), ContractError> {
    if let Some((policy, usage)) = judged {
        for (key, signature) in signers.iter().zip(&checked.record().signatures) {
            policy.check_verify(key.suite(), signature.purpose, usage)?;
        }
    }
    Ok(())
}

fn sorted(purposes: &[Purpose]) -> Vec<Purpose> {
    let mut purposes = purposes.to_vec();
    purposes.sort_by_key(|purpose| purpose.name());
    purposes
}

#[cfg(test)]
mod tests;
