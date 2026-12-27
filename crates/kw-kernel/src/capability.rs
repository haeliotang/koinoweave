// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Admission of KW-001 capabilities.

use crate::authorize::{Act, Verdict, authorize, recheck};
use crate::context::{Flow, Tx};
use crate::device::Device;
use crate::error::KernelError;
use crate::events::{self, kind};
use crate::model::{AdmissionOutcome, CapabilityReport, CapabilityStatus, CapabilityView};
use crate::recorded::Recorded;
use kw_contract::{CapabilityEnvelope, ErrorCode, VerifiedCapability};
use kw_crypto::Usage;
use kw_storage::{AuthorityState, CapabilityRow, get_capability_by_envelope_id};

impl Device {
    /// Ingest and validate a KW-001 capability envelope.
    ///
    /// Never panics on attacker-controlled bytes. A refused envelope is recorded as a
    /// `capability_rejected` event (for audit) and returned as an error; a quarantined envelope
    /// is stored and reported as such.
    pub fn import_capability(&mut self, bytes: &[u8]) -> Result<CapabilityReport, KernelError> {
        self.write(|tx| {
            Recorded::checked(tx)?;
            let envelope = match CapabilityEnvelope::parse(bytes) {
                Ok(envelope) => envelope,
                Err(error) => return reject(tx, None, error.into()),
            };
            match import(tx, envelope)? {
                Flow::Unverified(error) => reject(tx, None, error),
                flow => Ok(flow),
            }
        })?
        .into_result()
    }

    /// Judge quarantined capabilities again, after a new time anchor or other news. Returns
    /// reports for those that became admitted.
    pub fn reevaluate_quarantined(&mut self) -> Result<Vec<CapabilityReport>, KernelError> {
        self.write(|tx| {
            let mut reports = Vec::new();
            let rows = kw_storage::list_capabilities(tx.conn)?;
            Recorded::checked(tx)?.compare_capabilities(&rows)?;
            for mut row in rows {
                if row.status != CapabilityStatus::Quarantined.as_str()
                    || recheck(tx, &mut row)?.is_err()
                {
                    continue;
                }
                let status = CapabilityStatus::Admitted.as_str();
                kw_storage::update_capability_status(tx.conn, &row.content_digest, status)?;
                kw_storage::mark_capability_accepted(tx.conn, &row.content_digest, tx.now)?;
                tx.event(
                    kind::CAPABILITY_STATUS_CHANGED,
                    &events::CapabilityStatusChanged {
                        content_digest: row.content_digest.clone(),
                        status: status.to_owned(),
                        accepted_at_unix: Some(tx.now),
                        reason_code: None,
                        detail: "every check passes now; quarantine lifted".to_owned(),
                    },
                )?;
                row.status = status.to_owned();
                row.accepted_at_unix = Some(tx.now);
                reports.push(CapabilityReport {
                    capability: CapabilityView::from(&row),
                    outcome: AdmissionOutcome::Admitted,
                    time: tx.time.clone(),
                    note: "quarantine lifted; capability admitted".to_owned(),
                });
            }
            Ok(reports)
        })
    }

    /// All locally held capabilities.
    pub fn list_capabilities(&self) -> Result<Vec<CapabilityView>, KernelError> {
        Ok(kw_storage::list_capabilities(self.storage.connection())?
            .iter()
            .map(CapabilityView::from)
            .collect())
    }

    /// One capability by content digest.
    pub fn get_capability(
        &self,
        content_digest: &str,
    ) -> Result<Option<CapabilityView>, KernelError> {
        Ok(
            kw_storage::get_capability_by_digest(self.storage.connection(), content_digest)?
                .as_ref()
                .map(CapabilityView::from),
        )
    }
}

/// The caller has compared the database with the ledger ([`Recorded::checked`]), and records an
/// envelope that is [`Flow::Unverified`].
pub(crate) fn import(
    tx: &Tx,
    envelope: CapabilityEnvelope,
) -> Result<Flow<CapabilityReport>, KernelError> {
    let verified = match envelope.verify(&tx.verify_with(Usage::New)) {
        Ok(verified) => verified,
        Err(error) => return unverified(error.into()),
    };
    let digest = verified.content_digest.to_prefixed_hex();
    // Only after the signature: otherwise a copy without one would be reported as known.
    if let Some(existing) = kw_storage::get_capability_by_digest(tx.conn, &digest)? {
        return Ok(Flow::Done(CapabilityReport {
            capability: CapabilityView::from(&existing),
            outcome: AdmissionOutcome::AlreadyIngested,
            time: tx.time.clone(),
            note: "already ingested; idempotent no-op".to_owned(),
        }));
    }
    let envelope_id = &verified.envelope.envelope_id;
    let issuer = verified.signer_ref().identity_id.as_str();
    // Each issuer numbers its own envelopes.
    if get_capability_by_envelope_id(tx.conn, issuer, envelope_id)?.is_some() {
        let error = KernelError::new(
            ErrorCode::EnvelopeReplayed,
            format!(
                "envelope `{envelope_id}` of this issuer already ingested with a different body"
            ),
        );
        return reject(tx, Some(&verified), error);
    }
    let act = Act::Issue {
        envelope: &verified.envelope,
        accepted_before: false,
    };
    let verdict = match authorize(tx, verified.signer_ref(), act) {
        Ok(verdict) => verdict,
        Err(error) => return reject(tx, Some(&verified), error),
    };
    let (outcome, reason, note) = match verdict {
        Verdict::Accept => (
            AdmissionOutcome::Admitted,
            None,
            "validity window established from the local time anchor",
        ),
        Verdict::AcceptDegraded => (
            AdmissionOutcome::Admitted,
            Some(ErrorCode::TimeBoundaryUncertain),
            "boundary uncertain; admitted under ALLOW_DEGRADED policy",
        ),
        Verdict::Quarantine(code) => (
            AdmissionOutcome::Quarantined,
            Some(code),
            "retained but not usable until time confidence improves",
        ),
    };
    let (status, authority_state, event_kind) = if outcome == AdmissionOutcome::Admitted {
        (
            CapabilityStatus::Admitted,
            AuthorityState::Active,
            kind::CAPABILITY_ADMITTED,
        )
    } else {
        (
            CapabilityStatus::Quarantined,
            AuthorityState::Suspended,
            kind::CAPABILITY_QUARANTINED,
        )
    };
    let row = CapabilityRow {
        status: status.as_str().to_owned(),
        authority_state,
        accepted_at_unix: (status == CapabilityStatus::Admitted).then_some(tx.now),
        ..new_row(&verified, tx.now)
    };
    kw_storage::insert_capability(tx.conn, &row)?;
    tx.event(
        event_kind,
        &events::CapabilityDecision {
            envelope_id: row.envelope_id.clone(),
            content_digest: digest,
            canonical_json: row.canonical_json.clone(),
            status: row.status.clone(),
            authority_state: authority_state.as_str().to_owned(),
            accepted_at_unix: row.accepted_at_unix,
            decision: events::AdmissionDecision {
                time_confidence: tx.time.confidence.as_str().to_owned(),
                earliest_unix: tx.time.earliest_unix,
                latest_unix: tx.time.latest_unix,
                reason_code: reason.map(|code| code.as_str().to_owned()),
                note: note.to_owned(),
            },
        },
    )?;
    Ok(Flow::Done(CapabilityReport {
        capability: CapabilityView::from(&row),
        outcome,
        time: tx.time.clone(),
        note: note.to_owned(),
    }))
}

/// The row of a capability that is quarantined and was never used. Every column that is not
/// local state follows from the envelope.
pub(crate) fn new_row(verified: &VerifiedCapability, imported_at_unix: i64) -> CapabilityRow {
    let envelope = &verified.envelope;
    let signer = verified.signer_ref();
    let constraints = &envelope.constraints;
    CapabilityRow {
        envelope_id: envelope.envelope_id.clone(),
        content_digest: verified.content_digest.to_prefixed_hex(),
        issuer_id: signer.identity_id.to_string(),
        key_epoch: signer.key_epoch,
        key_id: signer.key_id.to_string(),
        suite: signer.suite.clone(),
        assurance: envelope.source.assurance.as_str().to_owned(),
        policy_digest: envelope.authority.policy_digest.to_prefixed_hex(),
        protocol_version: envelope.version.clone(),
        action: envelope.capability.action.as_str().to_owned(),
        resource_class: envelope.capability.resource_class.as_str().to_owned(),
        unit: envelope.capability.unit.as_str().to_owned(),
        maximum_quantity: envelope.capability.maximum_quantity,
        maximum_offline_uses: constraints.maximum_offline_uses,
        minimum_witnesses: constraints.effective_minimum_witnesses(),
        allow_pending_review: constraints.effective_allow_pending_review(),
        time_policy: constraints.effective_time_policy().as_str().to_owned(),
        not_before_unix: constraints.not_before.unix_seconds(),
        expires_at_unix: constraints.expires_at.unix_seconds(),
        status: CapabilityStatus::Quarantined.as_str().to_owned(),
        authority_state: AuthorityState::Suspended,
        canonical_json: verified.canonical_envelope.clone(),
        imported_at_unix,
        accepted_at_unix: None,
        local_uses: 0,
        local_executed_quantity: 0,
        conflict_flag: false,
    }
}

/// [`Flow::Unverified`], unless it was the database that failed.
pub(crate) fn unverified<T>(error: KernelError) -> Result<Flow<T>, KernelError> {
    if error.is_local_failure() {
        return Err(error);
    }
    Ok(Flow::Unverified(error))
}

fn reject(
    tx: &Tx,
    verified: Option<&VerifiedCapability>,
    error: KernelError,
) -> Result<Flow<CapabilityReport>, KernelError> {
    if error.is_local_failure() {
        return Err(error);
    }
    tx.event(
        kind::CAPABILITY_REJECTED,
        &events::CapabilityRejected {
            envelope_id: verified.map(|v| v.envelope.envelope_id.clone()),
            content_digest: verified.map(|v| v.content_digest.to_prefixed_hex()),
            error_code: error.code().to_owned(),
            detail: events::bounded(&error.detail()),
        },
    )?;
    Ok(Flow::Rejected(error))
}
