// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The one place that decides whether a verified signature is also authorized here, and the
//! authority state of capabilities that follows from it.
//!
//! A valid signature says who signed. Whether that identity may do so is local: its identity
//! state, the state of the key, and a trust record or a role. Nothing here reads the wall clock;
//! time is always the assessed interval.

use crate::clock::{TimeDecision, decide_time};
use crate::context::{Tx, View};
use crate::error::KernelError;
use crate::events::{self, kind};
use kw_contract::{
    CapabilityEnvelope, ErrorCode, FirstAcceptance, IdentityState, IdentityStatus, KeyEntry,
    KeyRef, KeyState, TimePolicy, Timestamp, VerifiedCapability, parse_capability,
};
use kw_crypto::Usage;
use kw_storage::{AuthorityState, CapabilityRow, PeerRole, get_trust_issuer};
use rusqlite::Connection;

/// What a signature is to be used for. The purpose follows from it.
#[derive(Clone, Copy)]
pub(crate) enum Act<'a> {
    /// The issuer of a capability that is to be accepted or used.
    Issue {
        envelope: &'a CapabilityEnvelope,
        /// It was accepted before, so a key that has retired since does not matter.
        accepted_before: bool,
    },
    /// Executor or witness of a receipt that is prepared, committed or imported.
    Receipt {
        role: PeerRole,
        signed_at: &'a Timestamp,
    },
    /// Witness of an accepted receipt, judged again (`Usage::History`).
    Reconcile { role: PeerRole },
    /// The binding of a WR key that is to be stored or exported.
    Bind,
}

/// An outcome that is not a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accept,
    /// Accepted although time does not decide it: the capability is `ALLOW_DEGRADED`.
    AcceptDegraded,
    /// Keep it, but do not use it: time does not decide it. `KW-1103` or `KW-1104`.
    Quarantine(ErrorCode),
}

/// Refusals are errors. A refusal wins over a quarantine, whichever is found first.
pub(crate) fn authorize(view: &View, signer: &KeyRef, act: Act) -> Result<Verdict, KernelError> {
    let identity = view.known_identity(&signer.identity_id)?;
    let key = registered_key(&identity.state, signer)?;
    let refuse_compromised = || match key.state {
        KeyState::Compromised => Err(KernelError::new(
            ErrorCode::KeyEpochNotAccepted,
            "signing key is compromised",
        )),
        _ => Ok(()),
    };
    match act {
        Act::Issue {
            envelope,
            accepted_before,
        } => {
            identity.state.status.check_accepting()?;
            let mut verdict = Verdict::Accept;
            if accepted_before {
                refuse_compromised()?;
            } else if key
                .state
                .first_acceptance(view.time.earliest_unix, view.time.latest_unix)?
                == FirstAcceptance::Uncertain
            {
                verdict = Verdict::Quarantine(uncertain(view));
            }
            authorize_issuer(view, signer, envelope, verdict)
        }
        Act::Receipt { role, signed_at } => {
            authorize_receipt(view.conn, &identity.state, signer, role, signed_at)?;
            Ok(Verdict::Accept)
        }
        Act::Reconcile { role } => {
            refuse_compromised()?;
            // The keys of a revoked identity have no state any more, not even `compromised`, but
            // a final revocation must not leave more standing than a recovery.
            if identity.state.status == IdentityStatus::Revoked {
                identity.state.status.check_accepting()?;
            }
            require_role(view.conn, signer, role)?;
            Ok(Verdict::Accept)
        }
        Act::Bind => {
            identity.state.status.check_accepting()?;
            refuse_compromised()?;
            Ok(Verdict::Accept)
        }
    }
}

fn registered_key<'a>(
    state: &'a IdentityState,
    signer: &KeyRef,
) -> Result<&'a KeyEntry, KernelError> {
    state.key(signer.key_epoch, &signer.key_id).ok_or_else(|| {
        KernelError::new(
            ErrorCode::KeyMismatch,
            format!("{} is not the registered key of that epoch", signer.key_id),
        )
    })
}

/// [`Act::Receipt`]. It depends on nothing but the state of the identity and the roles, so replay
/// can ask again what the answer was at an event.
pub(crate) fn authorize_receipt(
    conn: &Connection,
    state: &IdentityState,
    signer: &KeyRef,
    role: PeerRole,
    signed_at: &Timestamp,
) -> Result<(), KernelError> {
    let key = registered_key(state, signer)?;
    state.status.check_accepting()?;
    key.state.check_signed_at(signed_at)?;
    require_role(conn, signer, role)
}

fn uncertain(view: &View) -> ErrorCode {
    if view.time.is_unverified() {
        ErrorCode::TimeUnverified
    } else {
        ErrorCode::TimeBoundaryUncertain
    }
}

fn authorize_issuer(
    view: &View,
    signer: &KeyRef,
    envelope: &CapabilityEnvelope,
    mut verdict: Verdict,
) -> Result<Verdict, KernelError> {
    let id = &signer.identity_id;
    let trust = get_trust_issuer(view.conn, id.as_str())?.ok_or_else(|| {
        KernelError::new(
            ErrorCode::IssuerNotTrusted,
            format!("issuer {id} is not trusted on this device"),
        )
    })?;
    if trust.revoked_at_unix.is_some() {
        return Err(KernelError::new(
            ErrorCode::IssuerKeyRevoked,
            format!("trust in issuer {id} is revoked"),
        ));
    }
    let time_policy = envelope.constraints.effective_time_policy();
    if trust.valid_from_unix.is_some() || trust.valid_until_unix.is_some() {
        let window = (
            trust.valid_from_unix.unwrap_or(i64::MIN),
            trust.valid_until_unix.unwrap_or(i64::MAX),
        );
        verdict = check_window(view, window, time_policy, verdict).map_err(|_| {
            KernelError::new(
                ErrorCode::IssuerKeyRevoked,
                format!("the trust record of issuer {id} is outside its validity window"),
            )
        })?;
    }
    let policy_digest = envelope.authority.policy_digest.to_prefixed_hex();
    if !trust.accepted_policy_digests.contains(&policy_digest) {
        return Err(KernelError::new(
            ErrorCode::PolicyNotAccepted,
            format!("policy digest {policy_digest} is not accepted for issuer {id}"),
        ));
    }
    let assurance = envelope.source.assurance.as_str();
    if !trust.accepted_assurance.iter().any(|a| a == assurance) {
        return Err(KernelError::new(
            ErrorCode::SourceAssuranceNotAccepted,
            format!("source assurance {assurance} is not accepted for issuer {id}"),
        ));
    }
    let window = (
        envelope.constraints.not_before.unix_seconds(),
        envelope.constraints.expires_at.unix_seconds(),
    );
    check_window(view, window, time_policy, verdict)
        .map_err(|code| KernelError::new(code, "the capability is outside its validity window"))
}

/// `verdict`, or the weaker one of this window. The error is the certain violation.
fn check_window(
    view: &View,
    (from, until): (i64, i64),
    policy: TimePolicy,
    verdict: Verdict,
) -> Result<Verdict, ErrorCode> {
    Ok(
        match (decide_time(&view.time, from, until, policy), verdict) {
            (TimeDecision::Reject(code), _) => return Err(code),
            (_, Verdict::Quarantine(_)) | (TimeDecision::Proceed, _) => verdict,
            (TimeDecision::ProceedDegraded, _) => Verdict::AcceptDegraded,
            (TimeDecision::Quarantine(_), _) => Verdict::Quarantine(uncertain(view)),
        },
    )
}

fn require_role(conn: &Connection, signer: &KeyRef, role: PeerRole) -> Result<(), KernelError> {
    let id = signer.identity_id.as_str();
    if kw_storage::peer_has_role(conn, id, role)? {
        return Ok(());
    }
    // The device's own identity cannot be a peer, but the device does not doubt what it has
    // witnessed itself. Its own deliveries are in its ledger, so it is no executor here.
    if role == PeerRole::Witness && kw_storage::local_identity(conn)?.identity_id == id {
        return Ok(());
    }
    let held_before = kw_storage::list_peer_roles(conn, Some(id))?
        .iter()
        .any(|row| row.role == role);
    let (code, what) = if held_before {
        (ErrorCode::IssuerKeyRevoked, "was revoked")
    } else {
        (ErrorCode::IssuerNotTrusted, "was never given")
    };
    Err(KernelError::new(
        code,
        format!("the {} role of {id} {what}", role.as_str()),
    ))
}

/// Why a stored capability cannot be used now.
pub(crate) struct Refusal {
    pub state: AuthorityState,
    pub error: KernelError,
}

/// Judge a stored capability again from its stored bytes. The outer error is a failure to judge.
pub(crate) fn judge(
    view: &View,
    row: &CapabilityRow,
) -> Result<Result<VerifiedCapability, Refusal>, KernelError> {
    let refusal = |state, error| Ok(Err(Refusal { state, error }));
    if row.authority_state == AuthorityState::Revoked {
        return refusal(
            AuthorityState::Revoked,
            KernelError::new(
                ErrorCode::IssuerKeyRevoked,
                "the authorization behind this capability was revoked",
            ),
        );
    }
    let verified =
        match parse_capability(row.canonical_json.as_bytes(), &view.verify_with(Usage::New)) {
            // The row is found by its digest, so other content in it was put there later.
            Ok(verified) if verified.content_digest.to_prefixed_hex() == row.content_digest => {
                verified
            }
            Ok(_) => {
                return refusal(
                    AuthorityState::Suspended,
                    KernelError::new(
                        ErrorCode::StorageCorrupt,
                        "the stored capability does not have its content digest",
                    ),
                );
            }
            Err(error) => {
                let error = KernelError::from(error);
                if error.is_local_failure() {
                    return Err(error);
                }
                // What revokes for ever must be found also when the crypto policy already refuses the
                // signature. The digest covers the signer's reference.
                let envelope = CapabilityEnvelope::parse(row.canonical_json.as_bytes())
                    .and_then(|envelope| Ok((envelope.content_digest()?, envelope)));
                let state = match envelope {
                    Ok((digest, envelope))
                        if digest.to_prefixed_hex() == row.content_digest
                            && is_final(view, &envelope.signature.signer)? =>
                    {
                        AuthorityState::Revoked
                    }
                    _ => AuthorityState::Suspended,
                };
                return refusal(state, error);
            }
        };
    let act = Act::Issue {
        envelope: &verified.envelope,
        accepted_before: row.accepted_at_unix.is_some(),
    };
    match authorize(view, verified.signer_ref(), act) {
        Ok(Verdict::Accept | Verdict::AcceptDegraded) => Ok(Ok(verified)),
        Ok(Verdict::Quarantine(code)) => refusal(
            AuthorityState::Suspended,
            KernelError::new(code, "local time confidence is insufficient"),
        ),
        Err(error) if error.is_local_failure() => Err(error),
        Err(error) => {
            let state = if is_final(view, verified.signer_ref())? {
                AuthorityState::Revoked
            } else {
                AuthorityState::Suspended
            };
            refusal(state, error)
        }
    }
}

/// Can no later event make this signer acceptable again?
fn is_final(view: &View, signer: &KeyRef) -> Result<bool, KernelError> {
    let revoked = get_trust_issuer(view.conn, signer.identity_id.as_str())?
        .is_some_and(|trust| trust.revoked_at_unix.is_some());
    let Some(identity) = view.identity(&signer.identity_id)? else {
        return Ok(revoked);
    };
    Ok(revoked
        || identity.state.status == IdentityStatus::Revoked
        || identity
            .state
            .key(signer.key_epoch, &signer.key_id)
            .is_some_and(|key| key.state == KeyState::Compromised))
}

/// Judge one capability and record a changed authority state. The caller must let the
/// transaction commit also when the inner result is a refusal.
pub(crate) fn recheck(
    tx: &Tx,
    row: &mut CapabilityRow,
) -> Result<Result<VerifiedCapability, KernelError>, KernelError> {
    let (state, outcome) = match judge(tx, row)? {
        Ok(verified) => (AuthorityState::Active, Ok(verified)),
        Err(refusal) => (refusal.state, Err(refusal.error)),
    };
    if kw_storage::update_capability_authority(tx.conn, &row.content_digest, state)? {
        let error = outcome.as_ref().err();
        tx.event(
            kind::CAPABILITY_AUTHORITY_CHANGED,
            &events::CapabilityAuthorityChanged {
                content_digest: row.content_digest.clone(),
                authority_state: state.as_str().to_owned(),
                reason_code: error.map(|error| error.code().to_owned()),
                detail: error.map_or_else(
                    || "the authorization stands".to_owned(),
                    |error| events::bounded(&error.detail()),
                ),
            },
        )?;
        row.authority_state = state;
    }
    Ok(outcome)
}

/// [`recheck`] for all capabilities: part of every transaction that changes trust, an identity,
/// the crypto policy or the time anchor. Returns the changed rows.
pub(crate) fn recheck_all(tx: &Tx) -> Result<Vec<CapabilityRow>, KernelError> {
    let mut changed = Vec::new();
    for mut row in kw_storage::list_capabilities(tx.conn)? {
        let before = row.authority_state;
        let _ = recheck(tx, &mut row)?;
        if row.authority_state != before {
            changed.push(row);
        }
    }
    Ok(changed)
}
