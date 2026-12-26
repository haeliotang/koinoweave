// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Making an identity and replacing its keys, without storing anything.
//!
//! A [`KeyChange`] holds the new secrets, the identity record that announces them and the
//! binding of the WR key. A device commits it to its database; an issuer directory writes it to
//! files. Whoever stores it keeps this order: the recovery key and the chain durable in a
//! [`crate::RecoverySink`], then the new secrets, only then may the new record leave the
//! machine. Until it is stored nothing has changed, and a [`KeyChange`] can be dropped.

use crate::context::timestamp;
use crate::error::KernelError;
use crate::trust::identity_files;
use kw_contract::{
    BindingRole, CheckedRecord, ContractError, Digest, ErrorCode, IdentityChain, IdentityId,
    IdentityRecord, IdentityRecordsFile, IdentityState, InteropKeyBinding, KeyRef,
    OPERATIONAL_PURPOSES, OpenedRecovery, RecordBody, RecoverPlan, RecoverReason, RevokeReason,
    no_other_identities,
};
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Policy, PublicKey, SecretKey, Suite};
use serde_json::Value;

/// To show wherever a recovery file is used or replaced.
pub const OUTDATED_RECOVERY_WARNING: &str = "Use only the newest recovery file and pass every \
     newer public record you can find. A recovery from an outdated file that others receive \
     beside the newer one puts the identity into CONFLICT for ever; then it can only be revoked.";

/// To show after every recovery; [`crate::KeyChangeReport`] carries it.
pub const UNKNOWN_USE_WARNING: &str = "This device knows only the deliveries in its own ledger. \
     What this identity delivered on a lost device, or after the copy of the database in use here \
     was made, is not known and not counted. Do not deliver under capabilities issued before the \
     recovery: have them issued again.";

pub struct KeyChange {
    /// Every record known, the new one included.
    pub chain: IdentityChain,
    /// The new record.
    pub record: IdentityRecord,
    pub signing: SecretKey,
    /// `None`: the WR key stays the same.
    pub new_weave: Option<WrSecretKey>,
    /// The WR key, bound by the new signing key.
    pub binding: InteropKeyBinding,
    /// `None`: the recovery key stays the same, or this was a rotation.
    pub new_recovery_key: Option<SecretKey>,
}

impl KeyChange {
    /// The new key as it stands in signatures.
    pub fn signer(&self) -> &KeyRef {
        &self.binding.signature.signer
    }

    /// The new record with its ancestors, genesis first.
    pub(crate) fn line(&self) -> Result<Vec<Value>, KernelError> {
        let digest = self.record.digest()?;
        values(self.chain.path_to(&digest))
    }
}

#[derive(Clone, Debug)]
pub struct RotateOptions {
    /// `None` keeps the suite.
    pub suite: Option<Suite>,
    /// Until when others accept what the old key signed. Not before now: an old key that must
    /// not count any more needs a `recover`.
    pub accept_until_unix: i64,
    /// `kw-identity-records/1` files of this identity from other places. If one holds a record
    /// that is not known here, this copy of the identity is outdated and the rotation is
    /// refused.
    pub newer_records: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct RecoverOptions {
    pub reason: RecoverReason,
    /// `None` keeps the suite, which `algorithm-failure` does not allow.
    pub suite: Option<Suite>,
    /// Earlier epochs whose keys may be known to others. The key replaced now and every key on
    /// another branch are declared compromised in any case.
    pub compromised_epochs: Vec<u32>,
    /// Also replace the recovery key.
    pub new_recovery_key: bool,
    /// `kw-identity-records/1` files of this identity, as many as can be found.
    pub newer_records: Vec<Vec<u8>>,
}

/// Make a new identity. `weave` is a WR key to adopt; without one a new one is made.
/// `new_recovery_key` is always there.
pub fn new_identity(
    role: BindingRole,
    suite: Suite,
    weave: Option<&WrSecretKey>,
    now_unix: i64,
    policy: &Policy,
) -> Result<KeyChange, KernelError> {
    let signing = SecretKey::generate(suite)?;
    let recovery_key = SecretKey::generate(Suite::SlhDsaSha2_192s)?;
    let record = IdentityChain::create_genesis(
        &signing,
        &recovery_key,
        &OPERATIONAL_PURPOSES,
        timestamp(now_unix)?,
        policy,
    )?;
    let chain = IdentityChain::new(record.identity_id.clone());
    let recovery_key = Some(recovery_key);
    change(chain, record, signing, recovery_key, weave, role, policy)
}

/// Replace the key in force `signing`. The WR key `weave` stays and gets a new binding.
pub fn rotate_identity(
    chain: &IdentityChain,
    signing: &SecretKey,
    weave: &WrSecretKey,
    role: BindingRole,
    options: &RotateOptions,
    now_unix: i64,
    policy: &Policy,
) -> Result<KeyChange, KernelError> {
    let mut records = values(chain.records())?;
    records.extend(read_records(chain.identity_id(), &options.newer_records)?);
    if load(chain.identity_id(), &records)?.len() > chain.len() {
        return Err(KernelError::new(
            ErrorCode::LocalIdentityDiverged,
            "there are newer records of this identity than its keys here: a copy was restored \
             or somebody else holds a key. Only a recovery helps",
        ));
    }
    if options.accept_until_unix < now_unix {
        return Err(ContractError::schema("accept_until is in the past").into());
    }
    let new = SecretKey::generate(options.suite.unwrap_or(signing.suite()))?;
    let record = chain.rotate(
        signing,
        &new,
        &OPERATIONAL_PURPOSES,
        timestamp(options.accept_until_unix)?,
        timestamp(now_unix)?,
        policy,
    )?;
    change(chain.clone(), record, new, None, Some(weave), role, policy)
}

/// What is left of an identity on the machine that recovers it.
pub struct Held<'a> {
    pub chain: &'a IdentityChain,
    /// The key held here. It is declared compromised, unless a later recovery did so already.
    pub signer: &'a KeyRef,
    pub weave: &'a WrSecretKey,
}

/// Replace the key in force with the recovery key's authority, whatever the state of the
/// identity, except after a final revocation (`KW-8010`) or two unrelated recoveries
/// (`KW-8008`).
///
/// The new record descends from the latest recovery in the file, in `held` and in
/// `newer_records`. If `held` is known, it follows the record of that key, so everything others
/// added after it has no effect.
///
/// The WR key stays only for `algorithm-failure` and only if `held` has it.
pub fn recover_identity(
    recovery: &OpenedRecovery,
    held: Option<Held>,
    role: BindingRole,
    options: &RecoverOptions,
    now_unix: i64,
    policy: &Policy,
) -> Result<KeyChange, KernelError> {
    let id = recovery.chain.identity_id();
    let mut records = values(recovery.chain.records())?;
    if let Some(held) = &held {
        if held.chain.identity_id() != id {
            return Err(KernelError::new(
                ErrorCode::KeyMismatch,
                format!("the recovery file belongs to {id}"),
            ));
        }
        records.extend(values(held.chain.records())?);
    }
    records.extend(read_records(id, &options.newer_records)?);
    // Without the crypto policy: records of a suite that is forbidden by now are needed as
    // ancestors. This accepts nothing yet; the new record vouches for them at import.
    let chain = load(id, &records)?;
    let state = chain
        .state()
        .ok_or_else(|| KernelError::internal("a recovery file without records"))?;
    if state.status == kw_contract::IdentityStatus::Revoked {
        state.status.check_accepting()?;
    }
    let base = chain.recovery_base().ok_or_else(|| {
        KernelError::new(
            ErrorCode::IdentityConflict,
            "two recoveries of this identity contradict each other; it can only be revoked",
        )
    })?;
    let in_force = chain
        .path_to(&base)
        .into_iter()
        .rev()
        .find_map(CheckedRecord::recovery_key);
    if in_force != Some(recovery.recovery_key.public_key()) {
        return Err(KernelError::new(
            ErrorCode::KeyMismatch,
            "the recovery file is outdated: a later recovery replaced its key",
        ));
    }
    let signer = held.as_ref().map(|held| held.signer);
    let parent = recovery_parent(&chain, &state, base, signer);
    let replaced = chain
        .path_to(&parent)
        .into_iter()
        .rev()
        .find_map(CheckedRecord::key)
        .map(PublicKey::suite);
    let suite = options
        .suite
        .or(replaced)
        .ok_or_else(|| KernelError::internal("no key in force before the recovery"))?;
    let signing = SecretKey::generate(suite)?;
    let new_recovery_key = options
        .new_recovery_key
        .then(|| SecretKey::generate(Suite::SlhDsaSha2_192s))
        .transpose()?;
    let record = chain.recover(
        &recovery.recovery_key,
        &RecoverPlan {
            parent,
            new_key: &signing,
            purposes: &OPERATIONAL_PURPOSES,
            new_recovery_key: new_recovery_key.as_ref(),
            reason: options.reason,
            compromised_epochs: &options.compromised_epochs,
            issued_at: timestamp(now_unix)?,
        },
        policy,
    )?;
    let weave = held
        .map(|held| held.weave)
        .filter(|_| options.reason == RecoverReason::AlgorithmFailure);
    change(
        chain,
        record,
        signing,
        new_recovery_key,
        weave,
        role,
        policy,
    )
}

/// End an identity for ever with the authority of its recovery key. Returns its records, the new
/// one included, as `kw-identity-records/1` files. Nothing is changed anywhere until they are
/// imported: every device that receives them refuses the identity from then on (`KW-8010`).
///
/// The recovery file alone is enough. It works on a lost device's identity, in CONFLICT, and
/// also with a file that a later recovery outdated: the record follows the newest one in the file.
pub fn revoke_identity(
    recovery: &OpenedRecovery,
    reason: RevokeReason,
    now_unix: i64,
    policy: &Policy,
) -> Result<Vec<Vec<u8>>, KernelError> {
    let mut chain = recovery.chain.clone();
    let parent = chain
        .recovery_base()
        .ok_or_else(|| KernelError::internal("a recovery file without records"))?;
    let record = chain.revoke_final(
        &recovery.recovery_key,
        &parent,
        reason,
        timestamp(now_unix)?,
        policy,
    )?;
    add(&mut chain, &record, policy)?;
    identity_files(&chain)
}

/// The record that a `recover` follows. The key in force there becomes compromised and later
/// records lose their effect, so take the record of the key held here if it counts at all.
fn recovery_parent(
    chain: &IdentityChain,
    state: &IdentityState,
    base: Digest,
    held: Option<&KeyRef>,
) -> Digest {
    let descends = |digest: &Digest| chain.path_to(digest).iter().any(|r| r.digest() == base);
    let own = held
        .and_then(|signer| state.key(signer.key_epoch, &signer.key_id))
        .map(|key| key.record_digest)
        .filter(descends);
    let head = || {
        let path = chain.path_to(&state.head?);
        // Nothing can follow a `revoke`.
        path.into_iter()
            .rev()
            .find(|checked| !matches!(checked.record().body, RecordBody::Revoke { .. }))
            .map(CheckedRecord::digest)
    };
    own.or_else(head).unwrap_or(base)
}

fn change(
    mut chain: IdentityChain,
    record: IdentityRecord,
    signing: SecretKey,
    new_recovery_key: Option<SecretKey>,
    weave: Option<&WrSecretKey>,
    role: BindingRole,
    policy: &Policy,
) -> Result<KeyChange, KernelError> {
    add(&mut chain, &record, policy)?;
    let new_weave = match weave {
        Some(_) => None,
        None => Some(WrSecretKey::generate()?),
    };
    let binding = InteropKeyBinding::create(
        chain.current_signer()?,
        role,
        record.issued_at.clone(),
        weave
            .or(new_weave.as_ref())
            .ok_or_else(|| KernelError::internal("no WR key"))?,
        &signing,
        policy,
    )?;
    Ok(KeyChange {
        chain,
        record,
        signing,
        new_weave,
        binding,
        new_recovery_key,
    })
}

fn add(
    chain: &mut IdentityChain,
    record: &IdentityRecord,
    policy: &Policy,
) -> Result<(), KernelError> {
    let report = chain.import(&[record.to_value()?], policy, &no_other_identities)?;
    match report.issues.into_iter().next() {
        Some(issue) => Err(issue.error.into()),
        None => Ok(()),
    }
}

fn load(id: &IdentityId, records: &[Value]) -> Result<IdentityChain, KernelError> {
    Ok(IdentityChain::load(id.clone(), records)?)
}

fn values(records: Vec<&CheckedRecord>) -> Result<Vec<Value>, KernelError> {
    records
        .into_iter()
        .map(|checked| Ok(checked.record().to_value()?))
        .collect()
}

fn read_records(id: &IdentityId, files: &[Vec<u8>]) -> Result<Vec<Value>, KernelError> {
    let mut records = Vec::new();
    for file in files {
        let file = IdentityRecordsFile::parse(file)?;
        if file.identity_id != *id {
            return Err(KernelError::new(
                ErrorCode::IdentityRecordInvalid,
                format!("a file of records is about {}, not {id}", file.identity_id),
            ));
        }
        records.extend(file.records);
    }
    Ok(records)
}
