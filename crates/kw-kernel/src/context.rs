// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What one kernel operation works with: the database, the key registry, the crypto policy and
//! the assessed time, all read from the same snapshot.

use crate::clock::{Clock, TimeAssessment};
use crate::error::KernelError;
use crate::events;
use crate::identity::{OwnIdentity, OwnKeys};
use kw_contract::{
    ContractError, ErrorCode, IdentityChain, IdentityId, IdentityState, KeyRegistry, RegisteredKey,
    Timestamp, VerifyContext,
};
use kw_crypto::{Policy, SecretKey, Usage};
use kw_ledger::EventRecord;
use kw_storage::StorageError;
use rusqlite::Connection;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;
use time::OffsetDateTime;

/// A stored identity: the local one or a pinned one.
pub(crate) struct Pinned {
    pub chain: IdentityChain,
    pub state: IdentityState,
}

impl Pinned {
    pub fn new(chain: IdentityChain) -> Result<Self, KernelError> {
        let state = chain
            .state()
            .ok_or_else(|| KernelError::internal("an identity without records"))?;
        Ok(Self { chain, state })
    }
}

/// The readable side. It is the key registry: chains are loaded from storage, with their
/// signatures checked again, when they are first needed.
pub(crate) struct View<'a> {
    pub conn: &'a Connection,
    pub policy: Policy,
    pub time: TimeAssessment,
    identities: RefCell<BTreeMap<IdentityId, Option<Rc<Pinned>>>>,
}

impl<'a> View<'a> {
    pub fn new(conn: &'a Connection, clock: &dyn Clock) -> Result<Self, KernelError> {
        let anchor = kw_storage::latest_time_anchor(conn)?;
        Ok(Self {
            conn,
            policy: kw_storage::effective_policy(conn)?,
            time: TimeAssessment::from_anchor(anchor.as_ref(), clock),
            identities: RefCell::default(),
        })
    }

    /// `None` if the identity is not pinned here.
    pub fn identity(&self, id: &IdentityId) -> Result<Option<Rc<Pinned>>, KernelError> {
        if let Some(known) = self.identities.borrow().get(id) {
            return Ok(known.clone());
        }
        let loaded = match kw_storage::get_identity(self.conn, id.as_str())? {
            Some(_) => Some(Rc::new(Pinned::new(kw_storage::load_identity_chain(
                self.conn, id,
            )?)?)),
            None => None,
        };
        self.identities
            .borrow_mut()
            .insert(id.clone(), loaded.clone());
        Ok(loaded)
    }

    /// [`Self::identity`], or `KW-1006`.
    pub fn known_identity(&self, id: &IdentityId) -> Result<Rc<Pinned>, KernelError> {
        self.identity(id)?.ok_or_else(|| {
            KernelError::new(
                ErrorCode::SignatureKeyUnknown,
                format!("{id} is not pinned on this device"),
            )
        })
    }

    pub fn verify_with(&self, usage: Usage) -> VerifyContext<'_> {
        VerifyContext::new(self, &self.policy, usage)
    }
}

impl KeyRegistry for View<'_> {
    fn keys_at(
        &self,
        identity_id: &IdentityId,
        epoch: u32,
    ) -> Result<Vec<RegisteredKey>, ContractError> {
        let identity = self
            .identity(identity_id)
            .map_err(KernelError::into_contract)?;
        identity.map_or_else(
            || Ok(Vec::new()),
            |identity| identity.chain.keys_at(identity_id, epoch),
        )
    }
}

/// One write transaction.
pub(crate) struct Tx<'a> {
    view: View<'a>,
    /// The device's clock, for time stamps. Never decide about authorization with it: that is
    /// what [`View::time`] is for.
    pub now: i64,
    pub own: &'a OwnIdentity,
    keys: &'a OwnKeys,
}

impl<'a> Deref for Tx<'a> {
    type Target = View<'a>;

    fn deref(&self) -> &View<'a> {
        &self.view
    }
}

impl<'a> DerefMut for Tx<'a> {
    fn deref_mut(&mut self) -> &mut View<'a> {
        &mut self.view
    }
}

impl<'a> Tx<'a> {
    pub fn new(
        conn: &'a Connection,
        clock: &dyn Clock,
        own: &'a OwnIdentity,
        keys: &'a OwnKeys,
    ) -> Result<Self, KernelError> {
        own.require_current(conn)?;
        Ok(Self {
            view: View::new(conn, clock)?,
            now: clock.now_unix(),
            own,
            keys,
        })
    }

    pub fn event<T: serde::Serialize>(
        &self,
        kind: &str,
        payload: &T,
    ) -> Result<EventRecord, KernelError> {
        let payload = events::payload(payload)?;
        Ok(kw_storage::append_event(
            self.conn, kind, &payload, self.now,
        )?)
    }

    /// The device's operational key, unless its identity has diverged (`KW-8012`).
    pub fn signing_key(&self) -> Result<&'a SecretKey, KernelError> {
        let identity = self.known_identity(self.own.id())?;
        self.own.require_in_force(self.conn, &identity)?;
        Ok(&self.keys.signing)
    }

    /// The device's secrets, for replacing them. To sign use [`Self::signing_key`].
    pub fn secrets(&self) -> &'a OwnKeys {
        self.keys
    }

    /// The registry must not answer from the state before records were added.
    pub fn replace_identity(&self, identity: Pinned) -> Rc<Pinned> {
        let id = identity.chain.identity_id().clone();
        let identity = Rc::new(identity);
        self.identities
            .borrow_mut()
            .insert(id, Some(Rc::clone(&identity)));
        identity
    }
}

/// Outcome of a transaction that must commit although the operation is refused: the refusal and
/// what was found out with it are recorded.
pub(crate) enum Flow<T> {
    Done(T),
    Rejected(KernelError),
}

impl<T> Flow<T> {
    pub fn into_result(self) -> Result<T, KernelError> {
        match self {
            Self::Done(value) => Ok(value),
            Self::Rejected(error) => Err(error),
        }
    }
}

pub(crate) fn timestamp(unix: i64) -> Result<Timestamp, KernelError> {
    match OffsetDateTime::from_unix_timestamp(unix) {
        Ok(at) if unix >= 0 => Ok(Timestamp::from_datetime_utc(at)),
        _ => Err(KernelError::invalid_state(
            "the device clock is out of range",
        )),
    }
}

/// Run `f` on one consistent snapshot, also while another process writes.
pub(crate) fn read<T>(
    conn: &Connection,
    clock: &dyn Clock,
    f: impl FnOnce(&View) -> Result<T, KernelError>,
) -> Result<T, KernelError> {
    let snapshot = conn.unchecked_transaction().map_err(StorageError::from)?;
    let value = f(&View::new(&snapshot, clock)?)?;
    snapshot.finish().map_err(StorageError::from)?;
    Ok(value)
}
