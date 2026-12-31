// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-001 capability envelope 0.2.0: typed model, validation, signing, verification.
//!
//! A capability envelope is a *candidate* Koinoweave authorization artifact. It
//! is derived by the KW-AW adapter from recorded Axioweave authorization actions;
//! it is not an Axioweave AW-001 ticket and does not by itself prove that a
//! real-world authorization still holds. Signature verification proves that a key
//! of the issuing identity signed this statement. Trust, key state, revocation,
//! policy acceptance, time confidence and replay state are kernel decisions.

use crate::canonical::Digest;
use crate::error::{ContractError, ErrorCode};
use crate::keys::{IdentityId, KeyRef, RegisteredKey, SignatureBlock, VerifyContext, sign_as};
use crate::strict;
use crate::time::Timestamp;
use crate::util::{
    MAX_ARTIFACT_BYTES, MAX_MINIMUM_WITNESSES, MAX_OFFLINE_USES, MAX_QUANTITY, canonical_text,
    canonical_without, chars_between, check_header, check_typed_header, is_uuid_v4, require, typed,
};
use kw_crypto::{Policy, Purpose, SecretKey};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Protocol identifier for capability envelopes.
pub const CAPABILITY_PROTOCOL: &str = "kw-capability";
/// `source.contract_version` of a capability derived from a weave record. The
/// source record carries only an Ed25519 signature.
pub const WEAVE_CONTRACT_VERSION: &str = "weave-record/1";

const CONTENT_DOMAIN: &str = "koinoweave/2/capability";

/// The action a capability authorizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    ReleaseResource,
    ProvisionSafehouse,
    DeployMedicalSupport,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReleaseResource => "RELEASE_RESOURCE",
            Self::ProvisionSafehouse => "PROVISION_SAFEHOUSE",
            Self::DeployMedicalSupport => "DEPLOY_MEDICAL_SUPPORT",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Registered physical resource classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResourceClass {
    Food,
    Water,
    Medical,
    Shelter,
    Communications,
    Other,
}

impl ResourceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Food => "FOOD",
            Self::Water => "WATER",
            Self::Medical => "MEDICAL",
            Self::Shelter => "SHELTER",
            Self::Communications => "COMMUNICATIONS",
            Self::Other => "OTHER",
        }
    }

    pub const ALL: &'static [ResourceClass] = &[
        Self::Food,
        Self::Water,
        Self::Medical,
        Self::Shelter,
        Self::Communications,
        Self::Other,
    ];
}

impl fmt::Display for ResourceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Registered units. Units are opaque labels, not quantities: a `RATION` is
/// defined by the issuing policy, not by this protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Unit {
    Ration,
    Liter,
    Dose,
    BedNight,
    Unit,
}

impl Unit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ration => "RATION",
            Self::Liter => "LITER",
            Self::Dose => "DOSE",
            Self::BedNight => "BED_NIGHT",
            Self::Unit => "UNIT",
        }
    }

    pub const ALL: &'static [Unit] = &[
        Self::Ration,
        Self::Liter,
        Self::Dose,
        Self::BedNight,
        Self::Unit,
    ];
}

impl fmt::Display for Unit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where an envelope claims to have come from. This field is a producer claim;
/// only the signature and local trust policy carry weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceSystem {
    Axioweave,
    AuthorizedLocalIssuer,
    Test,
}

impl SourceSystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Axioweave => "axioweave",
            Self::AuthorizedLocalIssuer => "authorized-local-issuer",
            Self::Test => "test",
        }
    }
}

impl fmt::Display for SourceSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strength of the source record's own authentication, as claimed by the issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SourceAssurance {
    PostQuantum,
    ClassicalOnly,
    NotEstablished,
}

impl SourceAssurance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostQuantum => "POST_QUANTUM",
            Self::ClassicalOnly => "CLASSICAL_ONLY",
            Self::NotEstablished => "NOT_ESTABLISHED",
        }
    }

    pub const ALL: &'static [SourceAssurance] =
        &[Self::PostQuantum, Self::ClassicalOnly, Self::NotEstablished];
}

impl fmt::Display for SourceAssurance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy for evaluating a capability validity window when local time is not
/// fully trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimePolicy {
    /// A boundary that cannot be decided safely results in quarantine.
    Strict,
    /// A boundary that cannot be decided safely may proceed with the
    /// device's recorded `DEGRADED` confidence, if local risk policy permits.
    AllowDegraded,
}

impl TimePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "STRICT",
            Self::AllowDegraded => "ALLOW_DEGRADED",
        }
    }
}

impl fmt::Display for TimePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Origin reference of a capability envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySource {
    pub system: SourceSystem,
    /// Version of the upstream contract the source record claims to conform to.
    pub contract_version: String,
    /// Digest of the upstream record this envelope was derived from.
    pub record_digest: Digest,
    pub assurance: SourceAssurance,
}

/// Signing authority reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityAuthority {
    /// The issuing identity; must equal `signature.identity_id` (`KW-1211`).
    pub issuer_id: IdentityId,
    /// Digest of the policy bundle in force when the authorization was issued.
    pub policy_digest: Digest,
    /// Digest of the upstream authorization record body.
    pub authorization_digest: Digest,
}

/// What the capability authorizes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    pub ticket_ref: String,
    pub action: Action,
    pub resource_class: ResourceClass,
    pub unit: Unit,
    /// Hard upper bound on the total quantity this capability may ever release.
    pub maximum_quantity: u64,
}

/// Limits attached to the capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityConstraints {
    pub not_before: Timestamp,
    pub expires_at: Timestamp,
    /// Maximum number of local execution receipts this capability may produce
    /// on a single device. Cross-device over-use is detected at reconciliation.
    pub maximum_offline_uses: u32,
    /// Optional minimum witness count required by the issuing resource policy.
    /// Absent means `0` (no witness requirement).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_witnesses: Option<u32>,
    /// Whether a receipt that falls short of the witness minimum may still be
    /// recorded as `PENDING_REVIEW` instead of being refused. Defaults to `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_pending_review: Option<bool>,
    /// Time-confidence policy for this capability. Defaults to `STRICT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_policy: Option<TimePolicy>,
}

impl CapabilityConstraints {
    pub fn effective_minimum_witnesses(&self) -> u32 {
        self.minimum_witnesses.unwrap_or(0)
    }

    pub fn effective_allow_pending_review(&self) -> bool {
        self.allow_pending_review.unwrap_or(true)
    }

    pub fn effective_time_policy(&self) -> TimePolicy {
        self.time_policy.unwrap_or(TimePolicy::Strict)
    }
}

/// A KW-001 capability envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityEnvelope {
    pub protocol: String,
    pub version: String,
    pub envelope_id: String,
    pub source: CapabilitySource,
    pub authority: CapabilityAuthority,
    pub capability: CapabilityGrant,
    pub constraints: CapabilityConstraints,
    pub signature: SignatureBlock,
}

impl CapabilityEnvelope {
    /// Pipeline steps P1 to P7: everything that needs no registry.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_ARTIFACT_BYTES)?;
        check_header(&document, CAPABILITY_PROTOCOL)?;
        let envelope: Self = typed(&document)?;
        envelope.check()?;
        Ok(envelope)
    }

    /// Steps P2 to P7 on the typed value. Types already guarantee enum values, digest, id and
    /// timestamp forms.
    fn check(&self) -> Result<(), ContractError> {
        self.check_content()?;
        self.signature.check_structure()?;
        self.check_signer()
    }

    /// Everything of P2 to P4 except the signature block.
    fn check_content(&self) -> Result<(), ContractError> {
        check_typed_header(&self.protocol, &self.version, CAPABILITY_PROTOCOL)?;
        require(is_uuid_v4(&self.envelope_id), "envelope_id")?;
        let source = &self.source;
        require(
            chars_between(&source.contract_version, 1, 64),
            "source.contract_version",
        )?;
        let grant = &self.capability;
        require(is_ticket_ref(&grant.ticket_ref), "capability.ticket_ref")?;
        require(
            (1..=MAX_QUANTITY).contains(&grant.maximum_quantity),
            "capability.maximum_quantity",
        )?;
        let constraints = &self.constraints;
        require(
            (1..=MAX_OFFLINE_USES).contains(&constraints.maximum_offline_uses),
            "constraints.maximum_offline_uses",
        )?;
        require(
            constraints.effective_minimum_witnesses() <= MAX_MINIMUM_WITNESSES,
            "constraints.minimum_witnesses",
        )?;
        require(
            source.assurance_is_consistent(),
            "source.assurance for this source",
        )
    }

    /// P5 and P7.
    fn check_signer(&self) -> Result<(), ContractError> {
        self.signature.signer.suite()?;
        if self.authority.issuer_id != self.signature.signer.identity_id {
            return Err(ContractError::new(
                ErrorCode::AuthorityMismatch,
                "authority.issuer_id differs from signature.identity_id",
            ));
        }
        Ok(())
    }

    /// The signed bytes: KW-CJ of the envelope without `signature.value`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[&["signature", "value"]])
    }

    /// The content digest, which identifies the capability. It does not cover the signature
    /// value: another valid signature over the same content is the same capability.
    pub fn content_digest(&self) -> Result<Digest, ContractError> {
        Ok(Digest::with_domain(CONTENT_DOMAIN, &self.signing_bytes()?))
    }

    /// Steps P8 and P9. P2 to P7 run again, because a value need not come from [`Self::parse`].
    pub fn verify(self, context: &VerifyContext) -> Result<VerifiedCapability, ContractError> {
        self.check()?;
        let message = self.signing_bytes()?;
        let signer = context.verify(
            &self.signature.signer,
            &self.signature.value,
            Purpose::CapabilityIssue,
            &message,
        )?;
        Ok(VerifiedCapability {
            canonical_envelope: canonical_text(&self)?,
            content_digest: Digest::with_domain(CONTENT_DOMAIN, &message),
            signer,
            envelope: self,
        })
    }
}

impl CapabilitySource {
    fn assurance_is_consistent(&self) -> bool {
        let required = |applies: bool, assurance| !applies || self.assurance == assurance;
        required(
            self.contract_version == WEAVE_CONTRACT_VERSION,
            SourceAssurance::ClassicalOnly,
        ) && required(
            self.system == SourceSystem::AuthorizedLocalIssuer,
            SourceAssurance::PostQuantum,
        ) && required(
            self.system == SourceSystem::Test,
            SourceAssurance::NotEstablished,
        )
    }
}

fn is_ticket_ref(value: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._:/-".contains(&b);
    (1..=256).contains(&value.len()) && value.bytes().all(allowed)
}

/// A capability that passed the whole pipeline. This says nothing about trust or key state.
#[derive(Clone, Debug)]
pub struct VerifiedCapability {
    pub envelope: CapabilityEnvelope,
    /// Complete KW-CJ text, signature included: the form to store and export.
    pub canonical_envelope: String,
    pub content_digest: Digest,
    /// The registered key that verified the signature.
    pub signer: RegisteredKey,
}

impl VerifiedCapability {
    /// `(not_before, expires_at)` in Unix seconds.
    pub fn validity_window_unix(&self) -> (i64, i64) {
        (
            self.envelope.constraints.not_before.unix_seconds(),
            self.envelope.constraints.expires_at.unix_seconds(),
        )
    }

    pub fn maximum_quantity(&self) -> u64 {
        self.envelope.capability.maximum_quantity
    }

    pub fn resource_class(&self) -> ResourceClass {
        self.envelope.capability.resource_class
    }

    pub fn unit(&self) -> Unit {
        self.envelope.capability.unit
    }

    pub fn action(&self) -> Action {
        self.envelope.capability.action
    }

    pub fn issuer_id(&self) -> &IdentityId {
        &self.envelope.authority.issuer_id
    }

    /// Identity, epoch, key id and suite of the signature.
    pub fn signer_ref(&self) -> &KeyRef {
        &self.envelope.signature.signer
    }

    pub fn policy_digest(&self) -> Digest {
        self.envelope.authority.policy_digest
    }

    pub fn assurance(&self) -> SourceAssurance {
        self.envelope.source.assurance
    }

    pub fn minimum_witnesses(&self) -> u32 {
        self.envelope.constraints.effective_minimum_witnesses()
    }

    pub fn maximum_offline_uses(&self) -> u32 {
        self.envelope.constraints.maximum_offline_uses
    }
}

/// The whole pipeline, P1 to P9.
pub fn parse_capability(
    bytes: &[u8],
    context: &VerifyContext,
) -> Result<VerifiedCapability, ContractError> {
    CapabilityEnvelope::parse(bytes)?.verify(context)
}

/// Sign in place. `key` must be the key named by `signature` (`KW-8004`), and the envelope must
/// pass P2 to P7, which is checked before anything is signed. On an error `signature.value` is
/// empty.
pub fn sign_capability(
    envelope: &mut CapabilityEnvelope,
    key: &SecretKey,
    policy: &Policy,
) -> Result<(), ContractError> {
    envelope.signature.value.clear();
    envelope.check_content()?;
    envelope.signature.signer.check_structure()?;
    envelope.check_signer()?;
    let message = envelope.signing_bytes()?;
    envelope.signature.value = sign_as(
        &envelope.signature.signer,
        key,
        Purpose::CapabilityIssue,
        &message,
        policy,
    )?;
    Ok(())
}
