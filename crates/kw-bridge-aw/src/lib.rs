// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Candidate adapter between Axioweave AW-001 action records and Koinoweave
//! capabilities.
//!
//! # Status: adapter mapping only, NOT an Axioweave integration
//!
//! This crate contains a **candidate mapping table** and validation helpers.
//! Koinoweave v0.1 is not connected to a live Axioweave deployment, does not
//! read its database, does not verify its signatures with a real trust root, and
//! does not claim that AW-001 currently issues KW-001 envelopes. The reviewed
//! baseline explicitly requires testing against Axioweave's actual exported
//! contract under Gate G5 before any compatibility claim.
//!
//! The mapping is deliberately conservative: Axioweave governance actions are not
//! automatically resource-release capabilities. Only handoff/handover actions are
//! candidates for capability issuance, and even those require an authoritative
//! issuer decision, policy digest and validity window that this crate does not
//! invent.

use serde::{Deserialize, Serialize};

/// The six AW-001 actions named in the reviewed baseline.
pub const AW001_ACTIONS: [&str; 6] = [
    "APPROVE_COMMITMENT",
    "CANCEL_INTERNAL_TICKET",
    "AUTHORIZE_TICKET_HANDOFF",
    "RECORD_TICKET_HANDOFF",
    "LOG_EXTERNAL_RECEIPT",
    "VERIFY_EXECUTION_RECEIPT",
];

/// Candidate mapping from an AW-001 action to a Koinoweave capability action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionMapping {
    pub aw_action: &'static str,
    /// `None` means "this action is not itself an offline resource capability";
    /// it may gate issuance, revoke, or record evidence.
    pub kw_action: Option<&'static str>,
    pub note: &'static str,
}

/// Candidate mappings. Conservative by construction; see the module docs.
pub const CANDIDATE_MAPPINGS: [ActionMapping; 6] = [
    ActionMapping {
        aw_action: "APPROVE_COMMITMENT",
        kw_action: None,
        note: "admission/approval record; may gate a later capability, not a release by itself",
    },
    ActionMapping {
        aw_action: "CANCEL_INTERNAL_TICKET",
        kw_action: None,
        note: "revocation/administrative record; never a new capability",
    },
    ActionMapping {
        aw_action: "AUTHORIZE_TICKET_HANDOFF",
        kw_action: Some("RELEASE_RESOURCE"),
        note: "candidate: handoff authorization may map to a bounded resource release",
    },
    ActionMapping {
        aw_action: "RECORD_TICKET_HANDOFF",
        kw_action: Some("RELEASE_RESOURCE"),
        note: "candidate: recorded handoff may map to a bounded resource release",
    },
    ActionMapping {
        aw_action: "LOG_EXTERNAL_RECEIPT",
        kw_action: None,
        note: "receipt ingestion record; not a capability",
    },
    ActionMapping {
        aw_action: "VERIFY_EXECUTION_RECEIPT",
        kw_action: None,
        note: "audit/verification record; not a capability",
    },
];

#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("unsupported AW-001 action `{0}`")]
    UnsupportedAwAction(String),
    #[error("AW-001 action `{0}` does not map to an offline resource capability")]
    NotAnAuthorization(String),
    #[error("invalid bridge field: {0}")]
    InvalidField(String),
    #[error("Axioweave adapter is not connected in v0.1 (Gate G5)")]
    NotConnected,
}

impl BridgeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedAwAction(_) | Self::NotAnAuthorization(_) | Self::InvalidField(_) => {
                "KW-6005"
            }
            Self::NotConnected => "KW-6005",
        }
    }
}

/// A recorded Axioweave action as read from an export. The digest fields are
/// references, not proofs: this crate does not verify Axioweave signatures.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceRecord {
    /// e.g. `aw001-0.3`; this adapter only checks that it is non-empty.
    pub contract_version: String,
    /// `sha256:<hex>` of the source record body.
    pub record_digest: String,
    pub aw_action: String,
    pub ticket_ref: String,
    /// Digest of the policy bundle in force, if the source exposes one.
    pub policy_digest: Option<String>,
}

/// A validated template that an authorized issuer may turn into a KW-001
/// envelope. The adapter does not sign and does not choose quantities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityTemplate {
    pub kw_action: String,
    pub ticket_ref: String,
    pub contract_version: String,
    pub record_digest: String,
    pub policy_digest: Option<String>,
}

/// Map one AW-001 action name to its candidate Koinoweave action.
pub fn map_action(aw_action: &str) -> Result<Option<&'static str>, BridgeError> {
    CANDIDATE_MAPPINGS
        .iter()
        .find(|mapping| mapping.aw_action == aw_action)
        .map(|mapping| mapping.kw_action)
        .ok_or_else(|| BridgeError::UnsupportedAwAction(aw_action.to_owned()))
}

/// Build a capability template for an authorizing action.
///
/// Returns [`BridgeError::NotAnAuthorization`] for actions that are not
/// candidate resource authorizations; the caller must not fabricate one.
pub fn capability_template(record: &SourceRecord) -> Result<CapabilityTemplate, BridgeError> {
    if record.contract_version.is_empty() || record.contract_version.len() > 64 {
        return Err(BridgeError::InvalidField("contract_version".to_owned()));
    }
    if record.ticket_ref.is_empty() || record.ticket_ref.len() > 256 {
        return Err(BridgeError::InvalidField("ticket_ref".to_owned()));
    }
    for digest in [Some(&record.record_digest), record.policy_digest.as_ref()]
        .into_iter()
        .flatten()
    {
        if kw_contract::Digest::parse_prefixed(digest).is_err() {
            return Err(BridgeError::InvalidField(format!("digest `{digest}`")));
        }
    }
    let action = map_action(&record.aw_action)?;
    let Some(kw_action) = action else {
        return Err(BridgeError::NotAnAuthorization(record.aw_action.clone()));
    };
    Ok(CapabilityTemplate {
        kw_action: kw_action.to_owned(),
        ticket_ref: record.ticket_ref.clone(),
        contract_version: record.contract_version.clone(),
        record_digest: record.record_digest.clone(),
        policy_digest: record.policy_digest.clone(),
    })
}

/// Evidence kind of an Axioweave `weave.grant` that may be turned into a KW-001 capability
/// (J2b, ADR 0007; decision 2026-11-28 #6 ②).
pub const WEAVE_GRANT_EVIDENCE_KIND: &str = "axioweave.ticket-handoff";

/// The one connected path (J2b, ADR 0007): a human-signed Axioweave root `weave.grant` whose
/// evidence is an `axioweave.ticket-handoff` record. By the Axioweave export contract that
/// evidence always records `AUTHORIZE_TICKET_HANDOFF`; the receiver never reads the evidence
/// body. That action maps to `RELEASE_RESOURCE`; every other action stays
/// [`BridgeError::NotConnected`] (`KW-6005`).
pub fn weave_grant_capability_action(aw_action: &str) -> Result<&'static str, BridgeError> {
    match aw_action {
        "AUTHORIZE_TICKET_HANDOFF" => Ok("RELEASE_RESOURCE"),
        _ => Err(BridgeError::NotConnected),
    }
}

/// Live connectivity is intentionally absent in v0.1.
pub fn connect_to_axioweave() -> Result<(), BridgeError> {
    Err(BridgeError::NotConnected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_aw_actions_are_mapped_or_explicitly_non_authorizing() {
        for action in AW001_ACTIONS {
            let mapped = map_action(action).expect("known action");
            if matches!(action, "AUTHORIZE_TICKET_HANDOFF" | "RECORD_TICKET_HANDOFF") {
                assert!(
                    mapped.is_some(),
                    "{action} should be a candidate authorization"
                );
            } else {
                assert!(mapped.is_none(), "{action} must not authorize resources");
            }
        }
        assert!(map_action("NOT_A_REAL_ACTION").is_err());
    }

    #[test]
    fn template_requires_authorizing_action_and_valid_digests() {
        let record = SourceRecord {
            contract_version: "aw001-0.3".to_owned(),
            record_digest: format!("sha256:{}", "a".repeat(64)),
            aw_action: "RECORD_TICKET_HANDOFF".to_owned(),
            ticket_ref: "AW/2B/ticket-1".to_owned(),
            policy_digest: Some(format!("sha256:{}", "b".repeat(64))),
        };
        let template = capability_template(&record).unwrap();
        assert_eq!(template.kw_action, "RELEASE_RESOURCE");

        let mut non_authorizing = record.clone();
        non_authorizing.aw_action = "CANCEL_INTERNAL_TICKET".to_owned();
        assert!(matches!(
            capability_template(&non_authorizing),
            Err(BridgeError::NotAnAuthorization(_))
        ));

        let mut bad_digest = record;
        bad_digest.record_digest = "sha256:xyz".to_owned();
        assert!(matches!(
            capability_template(&bad_digest),
            Err(BridgeError::InvalidField(_))
        ));
    }

    #[test]
    fn only_the_ticket_handoff_grant_path_is_connected() {
        assert_eq!(
            weave_grant_capability_action("AUTHORIZE_TICKET_HANDOFF").unwrap(),
            "RELEASE_RESOURCE"
        );
        for action in AW001_ACTIONS {
            if action == "AUTHORIZE_TICKET_HANDOFF" {
                continue;
            }
            let error = weave_grant_capability_action(action).unwrap_err();
            assert!(matches!(error, BridgeError::NotConnected), "{action}");
            assert_eq!(error.code(), "KW-6005");
        }
        assert_eq!(
            weave_grant_capability_action("NOT_A_REAL_ACTION")
                .unwrap_err()
                .code(),
            "KW-6005"
        );
        assert!(connect_to_axioweave().is_err());
    }

    #[test]
    fn connectivity_is_explicitly_absent() {
        assert!(matches!(
            connect_to_axioweave(),
            Err(BridgeError::NotConnected)
        ));
    }
}
