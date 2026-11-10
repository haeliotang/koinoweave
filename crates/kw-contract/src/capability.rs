// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-001 capability envelope: typed model, structural validation, Ed25519
//! signing and offline verification.
//!
//! A capability envelope is a *candidate* Koinoweave authorization artifact. It
//! is derived by the KW-AW adapter from recorded Axioweave authorization actions;
//! it is not an Axioweave AW-001 ticket and does not by itself prove that a
//! real-world authorization still holds. Signature verification proves that the
//! holder of `authority.key_id` signed this statement. Trust, revocation,
//! policy acceptance, time confidence and replay state are kernel decisions.

use crate::canonical::{Digest, canonicalize_bytes};
use crate::error::{ContractError, ErrorCode};
use crate::keys::{KeyLookup, verify_ed25519};
use crate::time::{TimeConfidence, Timestamp};
use crate::util::{
    MAX_MINIMUM_WITNESSES, MAX_OFFLINE_USES, MAX_QUANTITY, chars_between, charset,
    decode_ed25519_signature, encode_ed25519_signature, is_supported_version_0_1, is_uuid_v4,
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Protocol identifier for capability envelopes.
pub const CAPABILITY_PROTOCOL: &str = "kw-capability";
/// Supported version generation (`0.1.<patch>`).
pub const CAPABILITY_VERSION_GENERATION: &str = "0.1";

const ID_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-";
const TICKET_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/-";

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
}

/// Signing authority reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityAuthority {
    pub issuer_id: String,
    /// Key id used for signature verification.
    pub key_id: String,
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

/// Signature block (algorithm + Base64 signature over the canonical payload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySignature {
    pub algorithm: String,
    pub value: String,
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
    pub signature: CapabilitySignature,
}

impl CapabilityEnvelope {
    /// Structural (schema-equivalent) validation. Returns `KW-1001` on failure.
    ///
    /// Timestamps and digests are already validated by their types; this checks
    /// string lengths/patterns, numeric bounds and signature wire form.
    pub fn validate_structure(&self) -> Result<(), ContractError> {
        if !chars_between(&self.protocol, 1, 64) {
            return Err(ContractError::schema("protocol length must be 1..=64"));
        }
        if !chars_between(&self.version, 1, 32) {
            return Err(ContractError::schema("version length must be 1..=32"));
        }
        if !is_uuid_v4(&self.envelope_id) {
            return Err(ContractError::schema(
                "envelope_id must be a lowercase v4 UUID",
            ));
        }
        if !chars_between(&self.source.contract_version, 1, 64) {
            return Err(ContractError::schema(
                "source.contract_version length must be 1..=64",
            ));
        }
        if !chars_between(&self.authority.issuer_id, 1, 128)
            || !charset(&self.authority.issuer_id, ID_CHARS)
        {
            return Err(ContractError::schema("authority.issuer_id is malformed"));
        }
        if !chars_between(&self.authority.key_id, 1, 128)
            || !charset(&self.authority.key_id, ID_CHARS)
        {
            return Err(ContractError::schema("authority.key_id is malformed"));
        }
        if !chars_between(&self.capability.ticket_ref, 1, 256)
            || !charset(&self.capability.ticket_ref, TICKET_CHARS)
        {
            return Err(ContractError::schema("capability.ticket_ref is malformed"));
        }
        if self.capability.maximum_quantity == 0 || self.capability.maximum_quantity > MAX_QUANTITY
        {
            return Err(ContractError::schema(
                "capability.maximum_quantity out of range",
            ));
        }
        if !(1..=MAX_OFFLINE_USES).contains(&self.constraints.maximum_offline_uses) {
            return Err(ContractError::schema(
                "constraints.maximum_offline_uses out of range",
            ));
        }
        if let Some(min) = self.constraints.minimum_witnesses
            && min > MAX_MINIMUM_WITNESSES
        {
            return Err(ContractError::schema(
                "constraints.minimum_witnesses out of range",
            ));
        }
        if !chars_between(&self.signature.algorithm, 1, 32) {
            return Err(ContractError::schema(
                "signature.algorithm length must be 1..=32",
            ));
        }
        decode_ed25519_signature(&self.signature.value)?;
        Ok(())
    }

    /// Signature algorithm check (`KW-1010`).
    pub fn validate_algorithm(&self) -> Result<(), ContractError> {
        if self.signature.algorithm != "Ed25519" {
            return Err(ContractError::new(
                ErrorCode::UnsupportedSignatureAlgorithm,
                format!(
                    "unsupported signature algorithm `{}`",
                    self.signature.algorithm
                ),
            ));
        }
        Ok(())
    }

    /// Protocol/version check (`KW-1002` / `KW-1003`).
    pub fn validate_protocol_version(&self) -> Result<(), ContractError> {
        if self.protocol != CAPABILITY_PROTOCOL {
            return Err(ContractError::new(
                ErrorCode::UnsupportedProtocol,
                format!("expected `{CAPABILITY_PROTOCOL}`, got `{}`", self.protocol),
            ));
        }
        if !is_supported_version_0_1(&self.version) {
            return Err(ContractError::new(
                ErrorCode::UnsupportedVersion,
                format!("unsupported capability version `{}`", self.version),
            ));
        }
        Ok(())
    }

    /// Canonical bytes covered by the issuer signature.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let mut value = crate::util::to_json_value(self)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| ContractError::schema("capability envelope must be an object"))?;
        let signature = object
            .get_mut("signature")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| ContractError::schema("capability signature must be an object"))?;
        signature.remove("value");
        canonicalize_bytes(&value).map_err(ContractError::from)
    }

    /// Canonical bytes of the complete envelope, used as the capability digest.
    pub fn canonical_complete_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let value = crate::util::to_json_value(self)?;
        canonicalize_bytes(&value).map_err(ContractError::from)
    }

    /// `sha256:` digest of the complete canonical envelope (signature included).
    pub fn digest(&self) -> Result<Digest, ContractError> {
        Ok(Digest::of_bytes(&self.canonical_complete_bytes()?))
    }

    /// Convenience: validate structure, algorithm and protocol/version in the
    /// fixed pipeline order, returning the first failure.
    pub fn validate_offline(&self) -> Result<(), ContractError> {
        self.validate_structure()?;
        self.validate_algorithm()?;
        self.validate_protocol_version()?;
        Ok(())
    }
}

/// A capability that passed structural validation and issuer signature
/// verification under locally available key material.
#[derive(Clone, Debug)]
pub struct VerifiedCapability {
    pub envelope: CapabilityEnvelope,
    /// Canonical complete envelope bytes, suitable for durable storage.
    pub canonical_envelope: String,
    /// Canonical bytes covered by the issuer signature.
    pub signing_payload: Vec<u8>,
    /// Digest of the complete canonical envelope.
    pub digest: Digest,
    /// Public key that verified the signature (looked up by `authority.key_id`).
    pub signer_public_key: [u8; 32],
}

impl VerifiedCapability {
    /// Resolve the instant validity window in Unix seconds.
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

    pub fn issuer_id(&self) -> &str {
        &self.envelope.authority.issuer_id
    }

    pub fn key_id(&self) -> &str {
        &self.envelope.authority.key_id
    }

    pub fn policy_digest(&self) -> Digest {
        self.envelope.authority.policy_digest
    }

    pub fn minimum_witnesses(&self) -> u32 {
        self.envelope.constraints.effective_minimum_witnesses()
    }

    pub fn maximum_offline_uses(&self) -> u32 {
        self.envelope.constraints.maximum_offline_uses
    }
}

/// Parse, structurally validate and verify a capability envelope.
///
/// Pipeline (see `docs/protocols/validation.md`): JSON parse → schema →
/// semantic constraints → protocol → version → canonical signing payload →
/// signature. Trust and time policy are intentionally out of scope.
pub fn parse_capability(
    bytes: &[u8],
    keys: &impl KeyLookup,
) -> Result<VerifiedCapability, ContractError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| ContractError::schema(format!("invalid JSON: {e}")))?;
    if !value.is_object() {
        return Err(ContractError::schema(
            "capability envelope must be a JSON object",
        ));
    }
    let envelope: CapabilityEnvelope = serde_json::from_value(value)
        .map_err(|e| ContractError::schema(format!("capability schema: {e}")))?;
    envelope.validate_structure()?;
    envelope.validate_algorithm()?;
    envelope.validate_protocol_version()?;
    let signing_payload = envelope.signing_bytes()?;
    let public_key = keys
        .ed25519_public_key(&envelope.authority.key_id)
        .ok_or_else(|| {
            ContractError::new(
                ErrorCode::SignatureKeyUnknown,
                format!("unknown authority key `{}`", envelope.authority.key_id),
            )
        })?;
    verify_ed25519(&public_key, &signing_payload, &envelope.signature.value)?;
    let canonical_envelope = envelope
        .canonical_complete_bytes()
        .map(|b| String::from_utf8(b).expect("canonical JSON is UTF-8"))?;
    let digest = envelope.digest()?;
    Ok(VerifiedCapability {
        envelope,
        canonical_envelope,
        signing_payload,
        digest,
        signer_public_key: public_key,
    })
}

/// Sign a capability envelope in place. Sets `algorithm` to `Ed25519`.
///
/// The caller is responsible for having assembled an envelope that will pass
/// [`CapabilityEnvelope::validate_structure`]; signing is deliberately separate
/// from validation so that fixtures and tests can construct negative cases.
pub fn sign_capability(
    envelope: &mut CapabilityEnvelope,
    signing_key: &SigningKey,
) -> Result<(), ContractError> {
    envelope.signature.algorithm = "Ed25519".to_owned();
    envelope.signature.value = String::new();
    let payload = envelope.signing_bytes()?;
    let signature = signing_key.sign(&payload);
    envelope.signature.value = encode_ed25519_signature(&signature.to_bytes());
    Ok(())
}

/// Public key hex for a signing key, convenience for trust store setup.
pub fn public_key_hex(signing_key: &SigningKey) -> String {
    hex::encode(signing_key.verifying_key().to_bytes())
}

/// A deterministic test helper used by fixture and integration tests.
///
/// Not a security primitive: derives a signing key from a fixed byte. Only
/// available in test/fixture contexts that explicitly choose it.
pub fn signing_key_from_seed(seed: [u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&seed)
}

/// Exposed for callers that need to compare a claimed time confidence with a
/// capability's `time_policy`; does not decide anything itself.
pub fn time_policy_of(envelope: &CapabilityEnvelope) -> TimePolicy {
    envelope.constraints.effective_time_policy()
}

/// Recorded time confidence of an execution; re-exported for convenience.
pub type RecordedTimeConfidence = TimeConfidence;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyRing;
    use crate::util::new_uuid_v4;

    fn test_envelope() -> (CapabilityEnvelope, SigningKey) {
        let signing_key = signing_key_from_seed([42u8; 32]);
        let mut envelope = CapabilityEnvelope {
            protocol: CAPABILITY_PROTOCOL.to_owned(),
            version: "0.1.0".to_owned(),
            envelope_id: new_uuid_v4(),
            source: CapabilitySource {
                system: SourceSystem::Test,
                contract_version: "aw001-0.3".to_owned(),
                record_digest: Digest::of_bytes(b"upstream-record"),
            },
            authority: CapabilityAuthority {
                issuer_id: "kw-test-issuer".to_owned(),
                key_id: "kw-test-issuer-key-1".to_owned(),
                policy_digest: Digest::of_bytes(b"policy"),
                authorization_digest: Digest::of_bytes(b"authorization"),
            },
            capability: CapabilityGrant {
                ticket_ref: "AW/2B/ticket-42".to_owned(),
                action: Action::ReleaseResource,
                resource_class: ResourceClass::Food,
                unit: Unit::Ration,
                maximum_quantity: 10,
            },
            constraints: CapabilityConstraints {
                not_before: Timestamp::parse("2026-11-07T00:00:00Z").unwrap(),
                expires_at: Timestamp::parse("2026-11-14T00:00:00Z").unwrap(),
                maximum_offline_uses: 2,
                minimum_witnesses: Some(2),
                allow_pending_review: Some(true),
                time_policy: Some(TimePolicy::Strict),
            },
            signature: CapabilitySignature {
                algorithm: String::new(),
                value: String::new(),
            },
        };
        sign_capability(&mut envelope, &signing_key).unwrap();
        (envelope, signing_key)
    }

    fn trust(envelope: &CapabilityEnvelope, signing_key: &SigningKey) -> KeyRing {
        let mut ring = KeyRing::new();
        ring.insert_public_hex(&envelope.authority.key_id, &public_key_hex(signing_key))
            .unwrap();
        ring
    }

    #[test]
    fn sign_validate_and_parse_roundtrip() {
        let (envelope, signing_key) = test_envelope();
        envelope.validate_offline().unwrap();
        let ring = trust(&envelope, &signing_key);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let verified = parse_capability(&bytes, &ring).unwrap();
        assert_eq!(verified.digest, envelope.digest().unwrap());
        assert_eq!(verified.maximum_quantity(), 10);
        assert_eq!(verified.minimum_witnesses(), 2);
        assert_eq!(verified.maximum_offline_uses(), 2);
        assert_eq!(
            verified.validity_window_unix(),
            (
                Timestamp::parse("2026-11-07T00:00:00Z")
                    .unwrap()
                    .unix_seconds(),
                Timestamp::parse("2026-11-14T00:00:00Z")
                    .unwrap()
                    .unix_seconds()
            )
        );
        assert_eq!(verified.policy_digest(), envelope.authority.policy_digest);
    }

    #[test]
    fn unknown_key_is_reported() {
        let (envelope, _) = test_envelope();
        let err =
            parse_capability(&serde_json::to_vec(&envelope).unwrap(), &KeyRing::new()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SignatureKeyUnknown);
    }

    #[test]
    fn tampered_signature_is_reported() {
        let (mut envelope, signing_key) = test_envelope();
        let ring = trust(&envelope, &signing_key);
        envelope.capability.maximum_quantity = 11;
        let err = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SignatureInvalid);
    }

    #[test]
    fn protocol_version_and_algorithm_codes() {
        let (mut envelope, signing_key) = test_envelope();
        let ring = trust(&envelope, &signing_key);

        envelope.protocol = "aw-ticket".to_owned();
        sign_capability(&mut envelope, &signing_key).unwrap();
        let err = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedProtocol);

        let (mut envelope, signing_key) = test_envelope();
        envelope.version = "0.2.0".to_owned();
        sign_capability(&mut envelope, &signing_key).unwrap();
        let ring = trust(&envelope, &signing_key);
        let err = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedVersion);

        let (mut envelope, signing_key) = test_envelope();
        envelope.signature.algorithm = "Secp256k1".to_owned();
        sign_capability(&mut envelope, &signing_key).unwrap();
        // sign_capability normalizes the algorithm; force the unsupported value
        // after signing so the structural check remains valid.
        envelope.signature.algorithm = "Secp256k1".to_owned();
        let ring = trust(&envelope, &signing_key);
        let err = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedSignatureAlgorithm);
    }

    #[test]
    fn schema_violations_are_kw1001() {
        let (mut envelope, signing_key) = test_envelope();
        let ring = trust(&envelope, &signing_key);

        envelope.capability.maximum_quantity = 0;
        sign_capability(&mut envelope, &signing_key).unwrap();
        let err = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SchemaInvalid);

        let (mut envelope, signing_key) = test_envelope();
        envelope.envelope_id = new_uuid_v4().to_uppercase();
        sign_capability(&mut envelope, &signing_key).unwrap();
        let ring = trust(&envelope, &signing_key);
        let err = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SchemaInvalid);
    }

    #[test]
    fn extra_fields_are_rejected() {
        let (envelope, signing_key) = test_envelope();
        let ring = trust(&envelope, &signing_key);
        let mut value = serde_json::to_value(&envelope).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("surprise".to_owned(), Value::Bool(true));
        let err = parse_capability(&serde_json::to_vec(&value).unwrap(), &ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SchemaInvalid);
    }

    #[test]
    fn signing_payload_excludes_only_signature_value() {
        let (mut envelope, signing_key) = test_envelope();
        let payload_a = envelope.signing_bytes().unwrap();
        assert!(!payload_a.is_empty());
        // Changing the signature value must not change the signing payload.
        envelope.signature.value = encode_ed25519_signature(&[1u8; 64]);
        let payload_b = envelope.signing_bytes().unwrap();
        assert_eq!(payload_a, payload_b);
        // But it changes the complete-envelope digest.
        let digest_a = envelope.digest().unwrap();
        envelope.signature.value = encode_ed25519_signature(&[2u8; 64]);
        assert_ne!(digest_a, envelope.digest().unwrap());
        // Signer key sanity.
        assert!(!public_key_hex(&signing_key).is_empty());
    }

    #[test]
    fn optional_fields_serialize_identically_when_absent() {
        let (mut envelope, signing_key) = test_envelope();
        envelope.constraints.minimum_witnesses = None;
        envelope.constraints.allow_pending_review = None;
        envelope.constraints.time_policy = None;
        sign_capability(&mut envelope, &signing_key).unwrap();
        let value = serde_json::to_value(&envelope).unwrap();
        let constraints = value["constraints"].as_object().unwrap();
        assert!(!constraints.contains_key("minimum_witnesses"));
        assert!(!constraints.contains_key("allow_pending_review"));
        assert!(!constraints.contains_key("time_policy"));
        let ring = trust(&envelope, &signing_key);
        parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap();
    }

    #[test]
    fn canonical_storage_form_reverifies() {
        let (envelope, signing_key) = test_envelope();
        let ring = trust(&envelope, &signing_key);
        let verified = parse_capability(&serde_json::to_vec(&envelope).unwrap(), &ring).unwrap();
        let again = parse_capability(verified.canonical_envelope.as_bytes(), &ring).unwrap();
        assert_eq!(verified.digest, again.digest);
        assert_eq!(verified.canonical_envelope, again.canonical_envelope);
    }
}
