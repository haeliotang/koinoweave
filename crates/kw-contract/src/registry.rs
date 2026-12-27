// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! An in-memory registry of pinned identities, for ledger replay, validators and tests.

use crate::chain::{ForeignKeyCheck, IdentityChain, ImportReport};
use crate::error::{ContractError, ErrorCode};
use crate::identity::{invalid, key_fingerprints};
use crate::keys::{IdentityId, KeyRegistry, RegisteredKey};
use kw_crypto::{Policy, PublicKey};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

type Import = fn(
    &mut IdentityChain,
    &[Value],
    &Policy,
    ForeignKeyCheck,
) -> Result<ImportReport, ContractError>;

/// Pinned identities and the rule that a key or component belongs to one of them only.
///
/// Pinning is a local decision and is always explicit: importing never pins.
#[derive(Clone, Debug, Default)]
pub struct IdentityRegistry {
    chains: BTreeMap<IdentityId, IdentityChain>,
    /// Key id or component digest to its identity.
    owners: HashMap<String, IdentityId>,
}

impl IdentityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin an identity. Nothing changes if it is pinned already.
    pub fn pin(&mut self, identity_id: &IdentityId) {
        self.chains
            .entry(identity_id.clone())
            .or_insert_with(|| IdentityChain::new(identity_id.clone()));
    }

    /// Pin an identity with records that were accepted before, for example from storage. Refused
    /// with `KW-8007` if the identity is pinned already or shares a key with another one.
    pub fn insert(&mut self, chain: IdentityChain) -> Result<(), ContractError> {
        if self.chains.contains_key(chain.identity_id()) {
            return Err(invalid("the identity is pinned already"));
        }
        if chain.fingerprints().any(|f| self.owners.contains_key(f)) {
            return Err(invalid("a key or component belongs to another identity"));
        }
        for fingerprint in chain.fingerprints() {
            self.owners
                .insert(fingerprint.to_owned(), chain.identity_id().clone());
        }
        self.chains.insert(chain.identity_id().clone(), chain);
        Ok(())
    }

    /// Import records of a pinned identity; `KW-1006` if it is not pinned.
    pub fn import(
        &mut self,
        identity_id: &IdentityId,
        records: &[Value],
        policy: &Policy,
    ) -> Result<ImportReport, ContractError> {
        self.import_by(IdentityChain::import, identity_id, records, policy)
    }

    /// [`Self::import`] for ledger replay only, see [`IdentityChain::import_recorded`].
    pub fn import_recorded(
        &mut self,
        identity_id: &IdentityId,
        records: &[Value],
        policy: &Policy,
    ) -> Result<ImportReport, ContractError> {
        self.import_by(IdentityChain::import_recorded, identity_id, records, policy)
    }

    fn import_by(
        &mut self,
        import: Import,
        identity_id: &IdentityId,
        records: &[Value],
        policy: &Policy,
    ) -> Result<ImportReport, ContractError> {
        let chain = self.chains.get_mut(identity_id).ok_or_else(|| {
            ContractError::new(
                ErrorCode::SignatureKeyUnknown,
                format!("{identity_id} is not pinned"),
            )
        })?;
        let owners = &self.owners;
        let foreign = |key: &PublicKey| {
            Ok(key_fingerprints(key)
                .iter()
                .any(|f| owners.get(f).is_some_and(|owner| owner != identity_id)))
        };
        let report = import(chain, records, policy, &foreign)?;
        for checked in report.added.iter().filter_map(|d| chain.record(d)) {
            for fingerprint in checked.new_keys().flat_map(key_fingerprints) {
                self.owners.insert(fingerprint, identity_id.clone());
            }
        }
        Ok(report)
    }

    pub fn chain(&self, identity_id: &IdentityId) -> Option<&IdentityChain> {
        self.chains.get(identity_id)
    }

    /// All pinned identities, by id.
    pub fn chains(&self) -> impl Iterator<Item = &IdentityChain> {
        self.chains.values()
    }
}

impl KeyRegistry for IdentityRegistry {
    fn keys_at(
        &self,
        identity_id: &IdentityId,
        epoch: u32,
    ) -> Result<Vec<RegisteredKey>, ContractError> {
        self.chains
            .get(identity_id)
            .map_or_else(|| Ok(Vec::new()), |chain| chain.keys_at(identity_id, epoch))
    }
}
