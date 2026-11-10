// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-002 execution receipt: typed model, structural validation, layered
//! Ed25519 signatures and offline verification.
//!
//! Evidence strength is deliberately layered and must not be conflated:
//!
//! 1. an executor device **signed a claim** that an operation occurred;
//! 2. zero or more **witnesses** signed the same claim (attestation weight
//!    defined by issuing policy, not by this crate);
//! 3. physical delivery to a person is **not proven** by any signature here.
//!
//! A receipt is a provisional record. Reconciliation may flag conflicts; only an
//! authorized settlement process outside this crate can treat deliveries as
//! finally settled. See `docs/protocols/kw-002-receipt.md`.

use crate::canonical::{Digest, canonicalize_bytes};
use crate::error::{ContractError, ErrorCode};
use crate::keys::{KeyLookup, verify_ed25519};
use crate::time::{TimeConfidence, Timestamp};
use crate::util::{
    MAX_PARENT_EVENT_DIGESTS, MAX_QUANTITY, MAX_WITNESSES_TOPOUT, chars_between, charset,
    decode_ed25519_signature, encode_ed25519_signature, is_supported_version_0_1, is_uuid_v4,
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fmt;

/// Protocol identifier for execution receipts.
pub const RECEIPT_PROTOCOL: &str = "kw-execution-receipt";
/// Supported version generation (`0.1.<patch>`).
pub const RECEIPT_VERSION_GENERATION: &str = "0.1";

const ID_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-";

/// Execution state claimed by the executing device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionStatus {
    /// The device claims the operation completed locally.
    LocallyCompleted,
    /// The device performed the operation but the evidence or witness policy is
    /// not fully satisfied; the receipt is preserved for review rather than
    /// discarded. This is NOT a failure state and MUST NOT be auto-rejected.
    PendingReview,
}

impl ExecutionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocallyCompleted => "LOCALLY_COMPLETED",
            Self::PendingReview => "PENDING_REVIEW",
        }
    }
}

impl fmt::Display for ExecutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of evidence digest carried by the receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceKind {
    DeliveryAttestation,
    ServiceAttestation,
    DeviceDeclaration,
}

impl EvidenceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeliveryAttestation => "DELIVERY_ATTESTATION",
            Self::ServiceAttestation => "SERVICE_ATTESTATION",
            Self::DeviceDeclaration => "DEVICE_DECLARATION",
        }
    }
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How much of the receipt's privacy block is disclosed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DisclosurePolicy {
    Minimal,
    None,
}

/// Reserved privacy block. Nullifier fields are defined but are not produced by
/// the v0.1 kernel: anonymous qualification proofs are Gate G3 work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyRecord {
    pub disclosure_policy: DisclosurePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullifier_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nullifier_hash: Option<Digest>,
}

/// Resource actually delivered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResource {
    /// Field is named `class` on the wire (schema compatibility).
    #[serde(rename = "class")]
    pub resource_class: crate::capability::ResourceClass,
    pub quantity: u64,
    pub unit: crate::capability::Unit,
}

/// Execution record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecord {
    pub status: ExecutionStatus,
    /// Digest of the evidence object (photo hash, delivery log hash, etc.).
    /// The evidence itself is not transported by the receipt in v0.1.
    pub evidence_digest: Digest,
    pub evidence_kind: EvidenceKind,
    pub time_confidence: TimeConfidence,
    pub executed_at: Timestamp,
}

/// Causality references: digests of local events this operation depends on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Causality {
    pub parent_event_digests: Vec<Digest>,
}

/// A witness attestation over the receipt claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessSignature {
    pub key_id: String,
    pub algorithm: String,
    pub value: String,
}

impl WitnessSignature {
    /// Create a placeholder witness entry (value filled by `sign_receipt_witness`).
    pub fn placeholder(key_id: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
            algorithm: "Ed25519".to_owned(),
            value: String::new(),
        }
    }
}

/// The executing device's signature block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSignature {
    pub key_id: String,
    pub algorithm: String,
    pub value: String,
}

/// A KW-002 execution receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelope {
    pub protocol: String,
    pub version: String,
    pub receipt_id: String,
    /// Digest of the complete canonical KW-001 capability envelope this receipt
    /// was executed under. The receipt references the authorization bytes, not
    /// just an id.
    pub source_capability_digest: Digest,
    pub operation_id: String,
    pub resource: ReceiptResource,
    pub execution: ExecutionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<PrivacyRecord>,
    pub causality: Causality,
    pub witnesses: Vec<WitnessSignature>,
    pub signature: ReceiptSignature,
}

impl ReceiptEnvelope {
    /// Structural (schema-equivalent) validation. Returns `KW-1001` on failure.
    pub fn validate_structure(&self) -> Result<(), ContractError> {
        if !chars_between(&self.protocol, 1, 64) {
            return Err(ContractError::schema("protocol length must be 1..=64"));
        }
        if !chars_between(&self.version, 1, 32) {
            return Err(ContractError::schema("version length must be 1..=32"));
        }
        if !is_uuid_v4(&self.receipt_id) {
            return Err(ContractError::schema(
                "receipt_id must be a lowercase v4 UUID",
            ));
        }
        if !is_uuid_v4(&self.operation_id) {
            return Err(ContractError::schema(
                "operation_id must be a lowercase v4 UUID",
            ));
        }
        if self.resource.quantity == 0 || self.resource.quantity > MAX_QUANTITY {
            return Err(ContractError::schema("resource.quantity out of range"));
        }
        if self.causality.parent_event_digests.len() > MAX_PARENT_EVENT_DIGESTS {
            return Err(ContractError::schema("too many parent_event_digests"));
        }
        if self.witnesses.len() > MAX_WITNESSES_TOPOUT {
            return Err(ContractError::schema("too many witnesses"));
        }
        for (i, witness) in self.witnesses.iter().enumerate() {
            if !chars_between(&witness.key_id, 1, 128) || !charset(&witness.key_id, ID_CHARS) {
                return Err(ContractError::schema(format!(
                    "witness[{i}].key_id is malformed"
                )));
            }
            if !chars_between(&witness.algorithm, 1, 32) {
                return Err(ContractError::schema(format!(
                    "witness[{i}].algorithm length must be 1..=32"
                )));
            }
            decode_ed25519_signature(&witness.value)?;
        }
        if !chars_between(&self.signature.key_id, 1, 128)
            || !charset(&self.signature.key_id, ID_CHARS)
        {
            return Err(ContractError::schema("signature.key_id is malformed"));
        }
        if !chars_between(&self.signature.algorithm, 1, 32) {
            return Err(ContractError::schema(
                "signature.algorithm length must be 1..=32",
            ));
        }
        decode_ed25519_signature(&self.signature.value)?;
        if let Some(privacy) = &self.privacy
            && let Some(scope) = &privacy.nullifier_scope
            && !chars_between(scope, 1, 128)
        {
            return Err(ContractError::schema(
                "privacy.nullifier_scope length must be 1..=128",
            ));
        }
        Ok(())
    }

    /// Semantic constraints not expressible in JSON Schema.
    pub fn validate_unique_witnesses(&self) -> Result<(), ContractError> {
        let mut seen = HashSet::new();
        for witness in &self.witnesses {
            if !seen.insert(witness.key_id.as_str()) {
                return Err(ContractError::new(
                    ErrorCode::DuplicateWitnessKey,
                    format!("duplicate witness key `{}`", witness.key_id),
                ));
            }
        }
        let mut digests = HashSet::new();
        for digest in &self.causality.parent_event_digests {
            if !digests.insert(*digest) {
                return Err(ContractError::schema(
                    "duplicate causality.parent_event_digests entry",
                ));
            }
        }
        Ok(())
    }

    /// Executor and witness algorithm checks (`KW-1010`).
    pub fn validate_algorithm(&self) -> Result<(), ContractError> {
        if self.signature.algorithm != "Ed25519" {
            return Err(ContractError::new(
                ErrorCode::UnsupportedSignatureAlgorithm,
                format!(
                    "unsupported executor signature algorithm `{}`",
                    self.signature.algorithm
                ),
            ));
        }
        for (i, witness) in self.witnesses.iter().enumerate() {
            if witness.algorithm != "Ed25519" {
                return Err(ContractError::new(
                    ErrorCode::UnsupportedSignatureAlgorithm,
                    format!(
                        "unsupported witness[{i}] signature algorithm `{}`",
                        witness.algorithm
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Protocol/version check (`KW-1002` / `KW-1003`).
    pub fn validate_protocol_version(&self) -> Result<(), ContractError> {
        if self.protocol != RECEIPT_PROTOCOL {
            return Err(ContractError::new(
                ErrorCode::UnsupportedProtocol,
                format!("expected `{RECEIPT_PROTOCOL}`, got `{}`", self.protocol),
            ));
        }
        if !is_supported_version_0_1(&self.version) {
            return Err(ContractError::new(
                ErrorCode::UnsupportedVersion,
                format!("unsupported receipt version `{}`", self.version),
            ));
        }
        Ok(())
    }

    /// Canonical bytes covered by the executor signature.
    pub fn executor_signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let mut value = crate::util::to_json_value(self)?;
        let signature = value
            .as_object_mut()
            .and_then(|o| o.get_mut("signature"))
            .and_then(Value::as_object_mut)
            .ok_or_else(|| ContractError::schema("receipt signature must be an object"))?;
        signature.remove("value");
        canonicalize_bytes(&value).map_err(ContractError::from)
    }

    /// Canonical bytes covered by each witness signature.
    ///
    /// Excludes the executor signature entirely and every witness signature
    /// value, so all witnesses sign the same pre-signature claim.
    pub fn witness_signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let mut value = crate::util::to_json_value(self)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| ContractError::schema("receipt envelope must be an object"))?;
        object.remove("signature");
        if let Some(Value::Array(witnesses)) = object.get_mut("witnesses") {
            for witness in witnesses.iter_mut() {
                if let Some(map) = witness.as_object_mut() {
                    map.remove("value");
                }
            }
        }
        canonicalize_bytes(&value).map_err(ContractError::from)
    }

    /// Canonical bytes of the complete receipt (all signatures included).
    pub fn canonical_complete_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let value = crate::util::to_json_value(self)?;
        canonicalize_bytes(&value).map_err(ContractError::from)
    }

    /// `sha256:` digest of the complete canonical receipt.
    pub fn digest(&self) -> Result<Digest, ContractError> {
        Ok(Digest::of_bytes(&self.canonical_complete_bytes()?))
    }

    /// Run structural, uniqueness, algorithm and protocol/version checks in the
    /// fixed validation order.
    pub fn validate_offline(&self) -> Result<(), ContractError> {
        self.validate_structure()?;
        self.validate_unique_witnesses()?;
        self.validate_algorithm()?;
        self.validate_protocol_version()?;
        Ok(())
    }
}

/// Result of checking one witness signature.
#[derive(Clone, Debug)]
pub struct WitnessCheck {
    pub key_id: String,
    pub verified: bool,
    pub error: Option<ContractError>,
}

/// A receipt whose executor signature verified under locally available key
/// material. Witness checks are reported separately because a missing witness
/// key does not invalidate the executor's claim.
#[derive(Clone, Debug)]
pub struct VerifiedReceipt {
    pub receipt: ReceiptEnvelope,
    /// Canonical complete receipt bytes, suitable for durable storage.
    pub canonical_envelope: String,
    /// Canonical bytes covered by the executor signature.
    pub executor_signing_payload: Vec<u8>,
    /// Digest of the complete canonical receipt.
    pub digest: Digest,
    pub executor_public_key: [u8; 32],
    pub witness_checks: Vec<WitnessCheck>,
}

impl VerifiedReceipt {
    /// All witnesses verified (vacuously true with no witnesses).
    pub fn all_witnesses_verified(&self) -> bool {
        self.witness_checks.iter().all(|c| c.verified)
    }

    /// First witness failure, if any, for strict validation paths.
    pub fn first_witness_error(&self) -> Option<&ContractError> {
        self.witness_checks.iter().find_map(|c| c.error.as_ref())
    }

    pub fn verified_witness_count(&self) -> u32 {
        self.witness_checks.iter().filter(|c| c.verified).count() as u32
    }

    pub fn witness_count(&self) -> u32 {
        self.receipt.witnesses.len() as u32
    }

    pub fn quantity(&self) -> u64 {
        self.receipt.resource.quantity
    }

    pub fn executed_at_unix(&self) -> i64 {
        self.receipt.execution.executed_at.unix_seconds()
    }
}

/// Parse, structurally validate and verify the executor signature of a receipt.
///
/// Witness signatures are verified opportunistically and reported in
/// `witness_checks`; they do not gate ingestion. Callers that require a strict
/// witness policy must inspect the checks. See `docs/protocols/kw-002-receipt.md`.
pub fn parse_receipt(
    bytes: &[u8],
    keys: &impl KeyLookup,
) -> Result<VerifiedReceipt, ContractError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| ContractError::schema(format!("invalid JSON: {e}")))?;
    if !value.is_object() {
        return Err(ContractError::schema(
            "receipt envelope must be a JSON object",
        ));
    }
    let receipt: ReceiptEnvelope = serde_json::from_value(value)
        .map_err(|e| ContractError::schema(format!("receipt schema: {e}")))?;
    receipt.validate_structure()?;
    receipt.validate_unique_witnesses()?;
    receipt.validate_algorithm()?;
    receipt.validate_protocol_version()?;
    let executor_signing_payload = receipt.executor_signing_bytes()?;
    let executor_public_key = keys
        .ed25519_public_key(&receipt.signature.key_id)
        .ok_or_else(|| {
            ContractError::new(
                ErrorCode::SignatureKeyUnknown,
                format!("unknown executor key `{}`", receipt.signature.key_id),
            )
        })?;
    verify_ed25519(
        &executor_public_key,
        &executor_signing_payload,
        &receipt.signature.value,
    )?;
    let witness_checks = verify_witness_signatures(&receipt, keys)?;
    let canonical_envelope = receipt
        .canonical_complete_bytes()
        .map(|b| String::from_utf8(b).expect("canonical JSON is UTF-8"))?;
    let digest = receipt.digest()?;
    Ok(VerifiedReceipt {
        receipt,
        canonical_envelope,
        executor_signing_payload,
        digest,
        executor_public_key,
        witness_checks,
    })
}

/// Verify every witness signature, returning per-witness outcomes.
pub fn verify_witness_signatures(
    receipt: &ReceiptEnvelope,
    keys: &impl KeyLookup,
) -> Result<Vec<WitnessCheck>, ContractError> {
    if receipt.witnesses.is_empty() {
        return Ok(Vec::new());
    }
    let payload = receipt.witness_signing_bytes()?;
    let mut checks = Vec::with_capacity(receipt.witnesses.len());
    for witness in &receipt.witnesses {
        match keys.ed25519_public_key(&witness.key_id) {
            None => checks.push(WitnessCheck {
                key_id: witness.key_id.clone(),
                verified: false,
                error: Some(ContractError::new(
                    ErrorCode::SignatureKeyUnknown,
                    format!("unknown witness key `{}`", witness.key_id),
                )),
            }),
            Some(public_key) => {
                let result = verify_ed25519(&public_key, &payload, &witness.value);
                checks.push(WitnessCheck {
                    key_id: witness.key_id.clone(),
                    verified: result.is_ok(),
                    error: result.err(),
                });
            }
        }
    }
    Ok(checks)
}

/// Sign the receipt as the executing device, in place.
pub fn sign_receipt_executor(
    receipt: &mut ReceiptEnvelope,
    signing_key: &SigningKey,
) -> Result<(), ContractError> {
    receipt.signature.algorithm = "Ed25519".to_owned();
    receipt.signature.value = String::new();
    let payload = receipt.executor_signing_bytes()?;
    let signature = signing_key.sign(&payload);
    receipt.signature.value = encode_ed25519_signature(&signature.to_bytes());
    Ok(())
}

/// Sign the receipt as witness at `witness_index`, in place.
///
/// Witnesses are expected to sign before the executor; the executor signature
/// then covers the witness values. Signing a witness after the executor
/// signature invalidates the executor signature by design.
pub fn sign_receipt_witness(
    receipt: &mut ReceiptEnvelope,
    witness_index: usize,
    signing_key: &SigningKey,
) -> Result<(), ContractError> {
    let len = receipt.witnesses.len();
    if witness_index >= len {
        return Err(ContractError::schema(format!(
            "witness index {witness_index} out of range (len {len})"
        )));
    }
    // The witness payload excludes all signature values, so it can be computed
    // before the placeholder value is written and is identical for all
    // witnesses.
    let payload = receipt.witness_signing_bytes()?;
    let signature = signing_key.sign(&payload);
    let encoded = encode_ed25519_signature(&signature.to_bytes());
    let witness = &mut receipt.witnesses[witness_index];
    witness.algorithm = "Ed25519".to_owned();
    witness.value = encoded;
    Ok(())
}

/// Convenience: complete canonical digest of a receipt without verification.
pub fn receipt_digest(receipt: &ReceiptEnvelope) -> Result<Digest, ContractError> {
    receipt.digest()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{ResourceClass, Unit};
    use crate::keys::KeyRing;
    use crate::util::new_uuid_v4;
    use serde_json::json;

    struct Fixture {
        receipt: ReceiptEnvelope,
        executor: SigningKey,
        witness1: SigningKey,
        witness2: SigningKey,
        ring: KeyRing,
    }

    fn build() -> Fixture {
        let executor = SigningKey::from_bytes(&[6u8; 32]);
        let witness1 = SigningKey::from_bytes(&[7u8; 32]);
        let witness2 = SigningKey::from_bytes(&[8u8; 32]);
        let mut receipt = ReceiptEnvelope {
            protocol: RECEIPT_PROTOCOL.to_owned(),
            version: "0.1.0".to_owned(),
            receipt_id: new_uuid_v4(),
            source_capability_digest: Digest::of_bytes(b"capability-bytes"),
            operation_id: new_uuid_v4(),
            resource: ReceiptResource {
                resource_class: ResourceClass::Food,
                quantity: 2,
                unit: Unit::Ration,
            },
            execution: ExecutionRecord {
                status: ExecutionStatus::LocallyCompleted,
                evidence_digest: Digest::of_bytes(b"evidence"),
                evidence_kind: EvidenceKind::DeliveryAttestation,
                time_confidence: TimeConfidence::Degraded,
                executed_at: Timestamp::parse("2026-11-08T12:00:00Z").unwrap(),
            },
            privacy: Some(PrivacyRecord {
                disclosure_policy: DisclosurePolicy::Minimal,
                nullifier_scope: None,
                nullifier_hash: None,
            }),
            causality: Causality {
                parent_event_digests: vec![
                    Digest::of_bytes(b"event-1"),
                    Digest::of_bytes(b"event-2"),
                ],
            },
            witnesses: vec![
                WitnessSignature::placeholder("witness-1"),
                WitnessSignature::placeholder("witness-2"),
            ],
            signature: ReceiptSignature {
                key_id: "device-1".to_owned(),
                algorithm: "Ed25519".to_owned(),
                value: String::new(),
            },
        };
        sign_receipt_witness(&mut receipt, 0, &witness1).unwrap();
        sign_receipt_witness(&mut receipt, 1, &witness2).unwrap();
        sign_receipt_executor(&mut receipt, &executor).unwrap();

        let mut ring = KeyRing::new();
        ring.insert("device-1", executor.verifying_key().to_bytes())
            .unwrap();
        ring.insert("witness-1", witness1.verifying_key().to_bytes())
            .unwrap();
        ring.insert("witness-2", witness2.verifying_key().to_bytes())
            .unwrap();
        Fixture {
            receipt,
            executor,
            witness1,
            witness2,
            ring,
        }
    }

    #[test]
    fn full_roundtrip_with_witnesses() {
        let f = build();
        f.receipt.validate_offline().unwrap();
        let verified = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap();
        assert!(verified.all_witnesses_verified());
        assert_eq!(verified.verified_witness_count(), 2);
        assert_eq!(verified.witness_count(), 2);
        assert_eq!(verified.quantity(), 2);
        assert_eq!(verified.digest, f.receipt.digest().unwrap());
        assert!(verified.canonical_envelope.contains("kw-execution-receipt"));
        // Canonical storage bytes re-verify identically.
        let again = parse_receipt(verified.canonical_envelope.as_bytes(), &f.ring).unwrap();
        assert_eq!(again.digest, verified.digest);
        let _ = (&f.executor, &f.witness1, &f.witness2);
    }

    #[test]
    fn receipts_without_witnesses_are_valid() {
        let mut f = build();
        f.ring = KeyRing::new();
        f.ring
            .insert("device-1", f.executor.verifying_key().to_bytes())
            .unwrap();
        f.receipt.witnesses.clear();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let verified = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap();
        assert!(verified.witness_checks.is_empty());
        assert!(verified.all_witnesses_verified());
    }

    #[test]
    fn tampered_executor_signature_fails() {
        let mut f = build();
        f.receipt.resource.quantity = 3;
        let err = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SignatureInvalid);
    }

    #[test]
    fn tampered_witness_is_reported_not_fatal() {
        let mut f = build();
        // Flip a character inside the first witness's base64 value.
        let value = f.receipt.witnesses[0].value.clone();
        let mut chars: Vec<char> = value.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        f.receipt.witnesses[0].value = tampered;
        // Re-signing the executor is not needed for this test because we only
        // check witness reporting; but the executor signature now covers the
        // tampered value, so sign again.
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let verified = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap();
        assert!(!verified.all_witnesses_verified());
        assert_eq!(verified.verified_witness_count(), 1);
        assert_eq!(
            verified.first_witness_error().map(ContractError::code),
            Some(ErrorCode::SignatureInvalid)
        );
    }

    #[test]
    fn unknown_witness_key_is_reported() {
        let mut f = build();
        f.receipt.witnesses[1].key_id = "unknown-witness".to_owned();
        f.receipt.witnesses[1].value = String::new();
        // Witness 2 signs under the new key id.
        sign_receipt_witness(&mut f.receipt, 1, &f.witness2).unwrap();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let verified = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap();
        assert!(!verified.all_witnesses_verified());
        assert_eq!(
            verified.witness_checks[1]
                .error
                .as_ref()
                .map(ContractError::code),
            Some(ErrorCode::SignatureKeyUnknown)
        );
        // Same receipt is valid if the executor key is known, proving witness
        // keys are not an ingestion gate.
    }

    #[test]
    fn duplicate_witness_key_is_kw1011() {
        let mut f = build();
        f.receipt.witnesses[1].key_id = f.receipt.witnesses[0].key_id.clone();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let err = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::DuplicateWitnessKey);
    }

    #[test]
    fn duplicate_parent_digest_is_schema_error() {
        let mut f = build();
        f.receipt
            .causality
            .parent_event_digests
            .push(f.receipt.causality.parent_event_digests[0]);
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let err = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SchemaInvalid);
    }

    #[test]
    fn protocol_version_algorithm_codes() {
        let mut f = build();
        f.receipt.protocol = "kw-capability".to_owned();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let err = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedProtocol);

        let mut f = build();
        f.receipt.version = "0.2.0".to_owned();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let err = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedVersion);

        let mut f = build();
        f.receipt.signature.algorithm = "Rsa2048".to_owned();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        f.receipt.signature.algorithm = "Rsa2048".to_owned();
        let err = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedSignatureAlgorithm);
    }

    #[test]
    fn nonexistent_witness_index_is_rejected() {
        let mut f = build();
        let err = sign_receipt_witness(&mut f.receipt, 9, &f.witness1).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SchemaInvalid);
    }

    #[test]
    fn signing_layers_are_stable() {
        let f = build();
        let witness_payload_a = f.receipt.witness_signing_bytes().unwrap();
        let executor_payload_a = f.receipt.executor_signing_bytes().unwrap();

        let mut changed = f.receipt.clone();
        changed.witnesses[0].value = encode_ed25519_signature(&[1u8; 64]);
        assert_eq!(witness_payload_a, changed.witness_signing_bytes().unwrap());
        assert_ne!(
            executor_payload_a,
            changed.executor_signing_bytes().unwrap()
        );
    }

    #[test]
    fn extra_fields_rejected() {
        let f = build();
        let mut value = serde_json::to_value(&f.receipt).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(1));
        let err = parse_receipt(&serde_json::to_vec(&value).unwrap(), &f.ring).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SchemaInvalid);
    }

    #[test]
    fn privacy_fields_roundtrip() {
        let mut f = build();
        f.receipt.privacy = Some(PrivacyRecord {
            disclosure_policy: DisclosurePolicy::None,
            nullifier_scope: Some("event-2026-11-07".to_owned()),
            nullifier_hash: Some(Digest::of_bytes(b"nullifier")),
        });
        // Privacy fields are covered by witness signatures: re-sign witnesses
        // and then the executor.
        sign_receipt_witness(&mut f.receipt, 0, &f.witness1).unwrap();
        sign_receipt_witness(&mut f.receipt, 1, &f.witness2).unwrap();
        sign_receipt_executor(&mut f.receipt, &f.executor).unwrap();
        let verified = parse_receipt(&serde_json::to_vec(&f.receipt).unwrap(), &f.ring).unwrap();
        assert!(verified.all_witnesses_verified());
        let privacy = verified.receipt.privacy.unwrap();
        assert_eq!(privacy.disclosure_policy, DisclosurePolicy::None);
        assert!(privacy.nullifier_hash.is_some());
    }

    #[test]
    fn witness_payload_strips_all_values_but_keeps_key_ids() {
        let f = build();
        let payload = String::from_utf8(f.receipt.witness_signing_bytes().unwrap()).unwrap();
        assert!(payload.contains("witness-1"));
        assert!(payload.contains("witness-2"));
        assert!(!payload.contains(&f.receipt.signature.value));
        for witness in &f.receipt.witnesses {
            assert!(!payload.contains(&witness.value));
        }
        // The executor payload keeps witness values.
        let executor_payload =
            String::from_utf8(f.receipt.executor_signing_bytes().unwrap()).unwrap();
        assert!(executor_payload.contains(&f.receipt.witnesses[0].value));
        assert!(!executor_payload.contains(&f.receipt.signature.value));
    }
}
