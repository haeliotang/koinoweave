// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whom this device knows and what it lets them do: pinned identities, issuer trust, peer roles
//! and the crypto policy.
//!
//! Knowing an identity never implies trusting it. Trust and roles are written once for each
//! identity, and their revocation is final. A key change of a pinned identity needs no new
//! decision here: it comes with the identity's own signed records.

use crate::authorize::{Act, authorize, recheck_all};
use crate::context::{Pinned, Tx, View, read};
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::identity::binding_row;
use crate::model::{CapabilityView, IdentityImportReport, ImportIssue, PeerView, TrustIssuerView};
use kw_contract::{
    BindingRole, ContractError, Digest, ErrorCode, IdentityChain, IdentityId, IdentityRecordsFile,
    ImportReport, InteropKeyBinding, MAX_CARRIER_BYTES, MAX_CARRIER_ITEMS, SourceAssurance,
};
use kw_crypto::{Policy, PublicKey, Tightening, Usage};
use kw_storage::{IdentityRow, PeerRole, PeerRoleRow, PeerRow, TighteningRow, TrustIssuerRow};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::BTreeSet;

/// What an issuer is trusted for. `POST_QUANTUM` provenance is always accepted; the two weaker
/// kinds are separate decisions, and neither implies the other.
#[derive(Clone, Debug, Default)]
pub struct IssuerTerms {
    pub label: String,
    /// At least one `sha256:` digest.
    pub accepted_policy_digests: Vec<String>,
    pub accept_classical_provenance: bool,
    pub accept_unestablished_provenance: bool,
    /// Bounds exist only if the operator sets them.
    pub valid_from_unix: Option<i64>,
    pub valid_until_unix: Option<i64>,
}

impl IssuerTerms {
    fn into_row(self, id: &IdentityId, now: i64) -> Result<TrustIssuerRow, KernelError> {
        check_text(&self.label, "label", 0, 128)?;
        if self.accepted_policy_digests.is_empty() {
            return Err(KernelError::new(
                ErrorCode::PolicyNotAccepted,
                "at least one accepted policy digest is required",
            ));
        }
        let digests: BTreeSet<String> = self
            .accepted_policy_digests
            .iter()
            .map(|text| Digest::parse_prefixed(text).map(|digest| digest.to_prefixed_hex()))
            .collect::<Result<_, _>>()
            .map_err(|e| ContractError::schema(e.to_string()))?;
        if let (Some(from), Some(until)) = (self.valid_from_unix, self.valid_until_unix)
            && from > until
        {
            return Err(ContractError::schema("the trust window ends before it begins").into());
        }
        let mut assurance = vec![SourceAssurance::PostQuantum];
        if self.accept_classical_provenance {
            assurance.push(SourceAssurance::ClassicalOnly);
        }
        if self.accept_unestablished_provenance {
            assurance.push(SourceAssurance::NotEstablished);
        }
        Ok(TrustIssuerRow {
            identity_id: id.to_string(),
            label: self.label,
            accepted_policy_digests: digests.into_iter().collect(),
            accepted_assurance: assurance.iter().map(|a| a.as_str().to_owned()).collect(),
            valid_from_unix: self.valid_from_unix,
            valid_until_unix: self.valid_until_unix,
            revoked_at_unix: None,
            revoke_reason: None,
            added_at_unix: now,
        })
    }
}

impl Device {
    /// Pin `identity_id` with the records of an identity-records file and trust it as an issuer.
    /// The id must come from a channel the operator trusts; the file need not.
    ///
    /// Repeating it with the same terms changes nothing. Other terms are refused (`KW-6001`),
    /// and so is an issuer that was revoked (`KW-1210`).
    pub fn add_trusted_issuer(
        &mut self,
        identity_id: &str,
        records: &[u8],
        terms: IssuerTerms,
    ) -> Result<(), KernelError> {
        self.add_trusted_issuer_files(identity_id, &[records], terms)
    }

    /// [`Self::add_trusted_issuer`] with the records in several files, as
    /// [`Self::export_identity`] gives a long chain. They are judged together: a key of a suite
    /// that is forbidden now is accepted only if the recovery that vouches for it is among them.
    pub fn add_trusted_issuer_files(
        &mut self,
        identity_id: &str,
        files: &[impl AsRef<[u8]>],
        terms: IssuerTerms,
    ) -> Result<(), KernelError> {
        let id = IdentityId::parse(identity_id)?;
        self.write(|tx| {
            if id == *tx.own.id() {
                return Err(KernelError::invalid_state(
                    "this is the device's own identity; trusting it as an issuer needs the \
                     explicit command",
                ));
            }
            let row = terms.into_row(&id, tx.now)?;
            if check_new_trust(tx, &row)? {
                pin(tx, &id, files)?;
                insert_trust(tx, &row)
            } else {
                pin(tx, &id, files)
            }
        })
    }

    /// Trust capabilities that this device's own identity issues.
    pub fn trust_own_identity_as_issuer(&mut self, terms: IssuerTerms) -> Result<(), KernelError> {
        self.write(|tx| {
            let row = terms.into_row(tx.own.id(), tx.now)?;
            if check_new_trust(tx, &row)? {
                insert_trust(tx, &row)?;
            }
            Ok(())
        })
    }

    /// End the trust in an issuer for ever. `KW-1207` if it was never trusted; nothing changes
    /// if it is revoked already.
    pub fn revoke_trusted_issuer(
        &mut self,
        identity_id: &str,
        reason: &str,
    ) -> Result<(), KernelError> {
        check_text(reason, "reason", 1, 256)?;
        self.write(|tx| {
            if kw_storage::get_trust_issuer(tx.conn, identity_id)?.is_none() {
                return Err(KernelError::new(
                    ErrorCode::IssuerNotTrusted,
                    "there is no trust record for this identity",
                ));
            }
            if kw_storage::revoke_trust_issuer(tx.conn, identity_id, tx.now, reason)? {
                tx.event(
                    kind::TRUST_ISSUER_REVOKED,
                    &events::TrustIssuerRevoked {
                        identity_id: identity_id.to_owned(),
                        reason: reason.to_owned(),
                    },
                )?;
                recheck_all(tx)?;
            }
            Ok(())
        })
    }

    pub fn list_trusted_issuers(&self) -> Result<Vec<TrustIssuerView>, KernelError> {
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            kw_storage::list_trust_issuers(view.conn)?
                .into_iter()
                .map(|row| {
                    let key = identity_facts(view, &row.identity_id)?;
                    Ok(TrustIssuerView {
                        identity_id: row.identity_id,
                        label: row.label,
                        key_epoch: key.epoch,
                        key_id: key.id,
                        suite: key.suite,
                        accepted_policy_digests: row.accepted_policy_digests,
                        accepted_assurance: row.accepted_assurance,
                        valid_from_unix: row.valid_from_unix,
                        valid_until_unix: row.valid_until_unix,
                        revoked_at_unix: row.revoked_at_unix,
                        state: key.state,
                        added_at_unix: row.added_at_unix,
                    })
                })
                .collect()
        })
    }

    /// Pin `identity_id` like [`Self::add_trusted_issuer`] and give it roles for receipts.
    /// The same rules apply to repeating it: roles are chosen once.
    pub fn add_peer(
        &mut self,
        identity_id: &str,
        records: &[u8],
        label: &str,
        roles: &[PeerRole],
    ) -> Result<(), KernelError> {
        let id = IdentityId::parse(identity_id)?;
        check_text(label, "label", 0, 128)?;
        let roles: BTreeSet<PeerRole> = roles.iter().copied().collect();
        if roles.is_empty() {
            return Err(ContractError::schema("a peer needs at least one role").into());
        }
        self.write(|tx| {
            if id == *tx.own.id() {
                return Err(KernelError::invalid_state(
                    "the device's own identity cannot be a peer",
                ));
            }
            if let Some(peer) = kw_storage::get_peer(tx.conn, id.as_str())? {
                let held = kw_storage::list_peer_roles(tx.conn, Some(id.as_str()))?;
                if peer.revoked_at_unix.is_some()
                    || held.iter().any(|r| r.revoked_at_unix.is_some())
                {
                    return Err(revoked_for_ever());
                }
                if peer.label != label || !held.iter().map(|r| r.role).eq(roles) {
                    return Err(registered_differently());
                }
                return pin(tx, &id, &[records]);
            }
            pin(tx, &id, &[records])?;
            kw_storage::insert_peer(
                tx.conn,
                &PeerRow {
                    identity_id: id.to_string(),
                    label: label.to_owned(),
                    revoked_at_unix: None,
                    revoke_reason: None,
                    added_at_unix: tx.now,
                },
            )?;
            for role in &roles {
                kw_storage::insert_peer_role(
                    tx.conn,
                    &PeerRoleRow {
                        identity_id: id.to_string(),
                        role: *role,
                        revoked_at_unix: None,
                        revoke_reason: None,
                        added_at_unix: tx.now,
                    },
                )?;
            }
            tx.event(
                kind::PEER_ADDED,
                &events::PeerAdded {
                    identity_id: id.to_string(),
                    label: label.to_owned(),
                    roles: roles.iter().map(|role| role.as_str().to_owned()).collect(),
                },
            )?;
            Ok(())
        })
    }

    /// Revoke one role, or with `None` the peer with every role, for ever. `KW-1207` if there is
    /// no such peer or role; nothing changes if it is revoked already.
    pub fn revoke_peer(
        &mut self,
        identity_id: &str,
        role: Option<PeerRole>,
        reason: &str,
    ) -> Result<(), KernelError> {
        check_text(reason, "reason", 1, 256)?;
        self.write(|tx| {
            let exists = match role {
                None => kw_storage::get_peer(tx.conn, identity_id)?.is_some(),
                Some(role) => kw_storage::list_peer_roles(tx.conn, Some(identity_id))?
                    .iter()
                    .any(|row| row.role == role),
            };
            if !exists {
                return Err(KernelError::new(
                    ErrorCode::IssuerNotTrusted,
                    "there is no such peer or role",
                ));
            }
            let changed = match role {
                None => kw_storage::revoke_peer(tx.conn, identity_id, tx.now, reason)?,
                Some(role) => {
                    kw_storage::revoke_peer_role(tx.conn, identity_id, role, tx.now, reason)?
                }
            };
            if changed {
                tx.event(
                    kind::PEER_REVOKED,
                    &events::PeerRevoked {
                        identity_id: identity_id.to_owned(),
                        role: role.map(|role| role.as_str().to_owned()),
                        reason: reason.to_owned(),
                    },
                )?;
            }
            Ok(())
        })
    }

    pub fn list_peers(&self) -> Result<Vec<PeerView>, KernelError> {
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            kw_storage::list_peers(view.conn)?
                .into_iter()
                .map(|row| {
                    let key = identity_facts(view, &row.identity_id)?;
                    // Only what the peer may do now.
                    let roles = kw_storage::list_peer_roles(view.conn, Some(&row.identity_id))?
                        .into_iter()
                        .filter(|role| role.revoked_at_unix.is_none())
                        .filter(|_| row.revoked_at_unix.is_none())
                        .map(|role| role.role.as_str().to_owned())
                        .collect();
                    Ok(PeerView {
                        identity_id: row.identity_id,
                        label: row.label,
                        key_epoch: key.epoch,
                        key_id: key.id,
                        suite: key.suite,
                        roles,
                        revoked_at_unix: row.revoked_at_unix,
                        state: key.state,
                        added_at_unix: row.added_at_unix,
                    })
                })
                .collect()
        })
    }

    /// Import more records of an identity that is pinned already, or of the device's own;
    /// `KW-1006` for any other. Refused records are issues and do not stop the others.
    pub fn import_identity_records(
        &mut self,
        file: &[u8],
    ) -> Result<IdentityImportReport, KernelError> {
        let file = IdentityRecordsFile::parse(file)?;
        self.write(|tx| {
            let report = import_records(tx, &file.identity_id, &file.records)?;
            let state = tx.known_identity(&file.identity_id)?.state.status;
            Ok(IdentityImportReport {
                identity_id: file.identity_id.to_string(),
                state: state.as_str().to_owned(),
                records_added: report.added.len() as u32,
                records_known: report.known.len() as u32,
                issues: report
                    .issues
                    .into_iter()
                    .map(|issue| {
                        ImportIssue::new(
                            "identity_record",
                            issue.position,
                            None,
                            &issue.error.into(),
                        )
                    })
                    .collect(),
            })
        })
    }

    /// The records another device needs to pin this device's identity or to follow it, as
    /// `kw-identity-records/1` files. One file, unless they exceed the size limit.
    pub fn export_own_identity(&self) -> Result<Vec<Vec<u8>>, KernelError> {
        self.export_identity(self.identity_id())
    }

    /// Like [`Self::export_own_identity`] for any pinned identity.
    pub fn export_identity(&self, identity_id: &str) -> Result<Vec<Vec<u8>>, KernelError> {
        let id = IdentityId::parse(identity_id)?;
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            identity_files(&view.known_identity(&id)?.chain)
        })
    }

    /// Store the binding of the WR key of an issuer that is pinned here, or of the device's own
    /// identity as an issuer. Exports use exactly this text, so there is one for each key:
    /// storing it again changes nothing, another one is refused (`KW-6001`). The identity must be
    /// ACTIVE and the key that signs it not compromised.
    pub fn store_issuer_binding(&mut self, binding: &[u8]) -> Result<(), KernelError> {
        let binding = InteropKeyBinding::parse(binding)?;
        self.write(|tx| {
            if binding.role != BindingRole::Issuer {
                return Err(ContractError::schema("the binding is not one of an issuer").into());
            }
            tx.known_identity(&binding.identity_id)?;
            binding.verify(&tx.verify_with(Usage::New))?;
            authorize(tx, &binding.signature.signer, Act::Bind)?;
            check_wr_key(tx.conn, &binding)?;
            let row = binding_row(&binding, tx.now)?;
            let stored = kw_storage::list_interop_bindings(tx.conn, &row.identity_id)?;
            let existing = stored.iter().find(|other| {
                (&other.role, &other.wr_key_id, other.key_epoch)
                    == (&row.role, &row.wr_key_id, row.key_epoch)
            });
            match existing {
                Some(existing) if existing.canonical_json == row.canonical_json => return Ok(()),
                Some(_) => {
                    return Err(KernelError::invalid_state(
                        "another binding of this key is stored; it is made once and reused",
                    ));
                }
                None => {}
            }
            kw_storage::insert_interop_binding(tx.conn, &row)?;
            tx.event(
                kind::INTEROP_BINDING_STORED,
                &events::InteropBindingStored {
                    interop_binding: serde_json::to_value(&binding)?,
                },
            )?;
            Ok(())
        })
    }

    /// Canonical texts of the bindings of an identity, also of the device's own, that are current:
    /// none if the identity is not ACTIVE, and none by a key that is compromised by now. The others
    /// stay stored but are not to be exported.
    pub fn interop_bindings(&self, identity_id: &str) -> Result<Vec<String>, KernelError> {
        read(self.storage.connection(), self.clock.as_ref(), |view| {
            let mut current = Vec::new();
            for row in kw_storage::list_interop_bindings(view.conn, identity_id)? {
                let binding = InteropKeyBinding::parse(row.canonical_json.as_bytes())?;
                match authorize(view, &binding.signature.signer, Act::Bind) {
                    Ok(_) => current.push(row.canonical_json),
                    Err(error) if error.is_local_failure() => return Err(error),
                    Err(_) => {}
                }
            }
            Ok(current)
        })
    }

    /// Restrict the crypto policy of this device for ever. `false` if it was that strict before.
    /// Forbidding the suite of the device's own key stops its signatures.
    pub fn tighten_crypto_policy(&mut self, tightening: &Tightening) -> Result<bool, KernelError> {
        self.write(|tx| {
            if !tx.policy.tighten(tightening) {
                return Ok(false);
            }
            let event = tx.event(
                kind::CRYPTO_POLICY_TIGHTENED,
                &events::CryptoPolicyTightened {
                    tightening: *tightening,
                },
            )?;
            kw_storage::insert_tightening(
                tx.conn,
                &TighteningRow {
                    event_seq: event.seq,
                    tightening: *tightening,
                    created_at_unix: tx.now,
                },
            )?;
            recheck_all(tx)?;
            Ok(true)
        })
    }

    /// The built-in policy with this device's restrictions.
    pub fn crypto_policy(&self) -> Result<Policy, KernelError> {
        Ok(kw_storage::effective_policy(self.storage.connection())?)
    }

    /// Judge the authorization of every capability again; returns those whose authority state
    /// changed.
    pub fn recheck_capabilities(&mut self) -> Result<Vec<CapabilityView>, KernelError> {
        self.write(|tx| Ok(recheck_all(tx)?.iter().map(CapabilityView::from).collect()))
    }
}

/// A WR key belongs to one identity (`KW-8004`).
pub(crate) fn check_wr_key(
    conn: &Connection,
    binding: &InteropKeyBinding,
) -> Result<(), KernelError> {
    match kw_storage::wr_key_owner(conn, &binding.wr_key_id)? {
        Some(owner) if owner != binding.identity_id.as_str() => Err(KernelError::new(
            ErrorCode::KeyMismatch,
            format!("the WR key is bound to {owner}"),
        )),
        _ => Ok(()),
    }
}

fn revoked_for_ever() -> KernelError {
    KernelError::new(
        ErrorCode::IssuerKeyRevoked,
        "this identity was revoked here; a revocation is final",
    )
}

fn registered_differently() -> KernelError {
    KernelError::invalid_state("this identity is registered with other terms, which cannot change")
}

/// May the row be inserted? `false` if the same one is there already.
fn check_new_trust(tx: &Tx, row: &TrustIssuerRow) -> Result<bool, KernelError> {
    let Some(existing) = kw_storage::get_trust_issuer(tx.conn, &row.identity_id)? else {
        return Ok(true);
    };
    if existing.revoked_at_unix.is_some() {
        return Err(revoked_for_ever());
    }
    let same = TrustIssuerRow {
        added_at_unix: existing.added_at_unix,
        ..row.clone()
    };
    if existing != same {
        return Err(registered_differently());
    }
    Ok(false)
}

fn insert_trust(tx: &Tx, row: &TrustIssuerRow) -> Result<(), KernelError> {
    kw_storage::insert_trust_issuer(tx.conn, row)?;
    tx.event(
        kind::TRUST_ISSUER_ADDED,
        &events::TrustIssuerAdded {
            identity_id: row.identity_id.clone(),
            label: row.label.clone(),
            accepted_policy_digests: row.accepted_policy_digests.clone(),
            accepted_assurance: row.accepted_assurance.clone(),
            valid_from_unix: row.valid_from_unix,
            valid_until_unix: row.valid_until_unix,
        },
    )?;
    recheck_all(tx)?;
    Ok(())
}

/// Make sure that `id` is pinned and holds the records of the file. Any refused record refuses
/// all: the operator named exactly this file.
fn pin(tx: &Tx, id: &IdentityId, files: &[impl AsRef<[u8]>]) -> Result<(), KernelError> {
    let mut records = Vec::new();
    for file in files {
        let file = IdentityRecordsFile::parse(file.as_ref())?;
        if file.identity_id != *id {
            return Err(KernelError::new(
                ErrorCode::IdentityRecordInvalid,
                format!("the file is about {}, not {id}", file.identity_id),
            ));
        }
        records.extend(file.records);
    }
    let first_issue = |report: ImportReport| match report.issues.into_iter().next() {
        Some(issue) => Err(KernelError::from(issue.error)),
        None => Ok(report.added),
    };
    if tx.identity(id)?.is_some() {
        first_issue(import_records(tx, id, &records)?)?;
        return Ok(());
    }
    let mut chain = IdentityChain::new(id.clone());
    let added = first_issue(add_records(tx, &mut chain, &records)?)?;
    let identity = Pinned::new(chain)?;
    identity.state.status.check_accepting()?;
    kw_storage::insert_identity(
        tx.conn,
        &IdentityRow::new(id, false, &identity.state, tx.now),
    )?;
    store_records(tx, identity, &added, true)
}

pub(crate) fn add_records(
    tx: &Tx,
    chain: &mut IdentityChain,
    records: &[Value],
) -> Result<ImportReport, KernelError> {
    let id = chain.identity_id().clone();
    let foreign = |key: &PublicKey| {
        kw_storage::key_belongs_to_another_identity(tx.conn, &id, key)
            .map_err(|error| KernelError::from(error).into_contract())
    };
    Ok(chain.import(records, &tx.policy, &foreign)?)
}

/// Import records of a pinned identity and draw every consequence: its state, whether this
/// device may still sign, and the authority of the capabilities.
pub(crate) fn import_records(
    tx: &Tx,
    id: &IdentityId,
    records: &[Value],
) -> Result<ImportReport, KernelError> {
    let mut chain = tx.known_identity(id)?.chain.clone();
    let report = add_records(tx, &mut chain, records)?;
    if report.added.is_empty() {
        return Ok(report);
    }
    let own = tx.own;
    let could_sign = own.id() == id && own.is_in_force(&*tx.known_identity(id)?);
    let identity = Pinned::new(chain)?;
    let state = identity.state.status.as_str();
    kw_storage::update_identity_state(tx.conn, id, &identity.state)?;
    store_records(tx, identity, &report.added, false)?;
    if could_sign && !own.is_in_force(&*tx.known_identity(id)?) {
        tx.event(
            kind::LOCAL_IDENTITY_DIVERGED,
            &events::LocalIdentityDiverged {
                identity_id: id.to_string(),
                state: state.to_owned(),
                own_key_epoch: own.signer.key_epoch,
                own_key_id: own.signer.key_id.to_string(),
            },
        )?;
    }
    recheck_all(tx)?;
    Ok(report)
}

/// Insert those of the chain's records that are new. Returns them.
pub(crate) fn insert_records(
    tx: &Tx,
    chain: &IdentityChain,
    added: &[Digest],
) -> Result<Vec<Value>, KernelError> {
    let mut records = Vec::with_capacity(added.len());
    for checked in added.iter().filter_map(|digest| chain.record(digest)) {
        kw_storage::insert_identity_record(tx.conn, checked, tx.now)?;
        records.push(checked.record().to_value()?);
    }
    Ok(records)
}

/// The identity row is there already.
fn store_records(
    tx: &Tx,
    identity: Pinned,
    added: &[Digest],
    newly_pinned: bool,
) -> Result<(), KernelError> {
    let records = insert_records(tx, &identity.chain, added)?;
    tx.event(
        kind::IDENTITY_RECORDS_IMPORTED,
        &events::IdentityRecordsImported {
            identity_id: identity.chain.identity_id().to_string(),
            newly_pinned,
            records,
            state: identity.state.status.as_str().to_owned(),
            head_digest: identity.state.head.map(|digest| digest.to_prefixed_hex()),
        },
    )?;
    tx.replace_identity(identity);
    Ok(())
}

struct IdentityFacts {
    state: String,
    epoch: Option<u32>,
    id: Option<String>,
    suite: Option<String>,
}

fn identity_facts(view: &View, identity_id: &str) -> Result<IdentityFacts, KernelError> {
    let identity = view.known_identity(&IdentityId::parse(identity_id)?)?;
    let key = identity.state.current_key();
    Ok(IdentityFacts {
        state: identity.state.status.as_str().to_owned(),
        epoch: key.map(|key| key.epoch),
        id: key.map(|key| key.key_id.to_string()),
        suite: key.map(|key| key.key.suite().id().to_owned()),
    })
}

/// The exportable records of a chain in as few files as the limits allow, in `seq` order.
pub fn identity_files(chain: &IdentityChain) -> Result<Vec<Vec<u8>>, KernelError> {
    /// Room for the members around the records.
    const FRAME: usize = 256;
    let mut files = Vec::new();
    let mut records = Vec::new();
    let mut size = FRAME;
    for checked in chain.export_records() {
        let record = checked.record();
        let length = record.to_canonical()?.len() + 1;
        if size + length > MAX_CARRIER_BYTES || records.len() == MAX_CARRIER_ITEMS {
            files.push(IdentityRecordsFile::encode(chain.identity_id(), &records)?);
            records.clear();
            size = FRAME;
        }
        size += length;
        records.push(record.clone());
    }
    files.push(IdentityRecordsFile::encode(chain.identity_id(), &records)?);
    Ok(files)
}

/// Operator text that is stored and shown: no control characters, bounded length.
pub(crate) fn check_text(
    text: &str,
    what: &str,
    min: usize,
    max: usize,
) -> Result<(), KernelError> {
    if !(min..=max).contains(&text.chars().count()) || text.chars().any(char::is_control) {
        return Err(KernelError::new(
            ErrorCode::SchemaInvalid,
            format!("{what} must have {min} to {max} printable characters"),
        ));
    }
    Ok(())
}
