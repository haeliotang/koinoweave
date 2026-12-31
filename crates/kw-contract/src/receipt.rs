// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-002 execution receipt 0.2.0: draft, layered signatures, validation, verification.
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
//! finally settled. See `docs/protocols/kw-002-receipt-0.2.md`.
//!
//! The signing order is fixed by the types: a [`ReceiptDraft`] names every signer, witnesses sign
//! the draft, and [`ReceiptDraft::complete`] adds their values and the executor's signature.

use crate::canonical::Digest;
use crate::error::{ContractError, ErrorCode};
use crate::keys::{
    IdentityId, KeyRef, RegisteredKey, SignatureBlock, VerifyContext, check_signature_value,
    sign_as,
};
use crate::strict;
use crate::time::{TimeConfidence, Timestamp};
use crate::util::{
    MAX_ARTIFACT_BYTES, MAX_PARENT_EVENT_DIGESTS, MAX_QUANTITY, MAX_WITNESSES_TOPOUT,
    canonical_text, canonical_without, chars_between, check_header, check_typed_header, is_uuid_v4,
    require, typed,
};
use kw_crypto::{Policy, Purpose, SecretKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Protocol identifier for execution receipts.
pub const RECEIPT_PROTOCOL: &str = "kw-execution-receipt";

const CONTENT_DOMAIN: &str = "koinoweave/2/receipt";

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
/// the kernel: anonymous qualification proofs are Gate G3 work.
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
    /// The evidence itself is not transported by the receipt.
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

/// The executor's signature block; `signed_at` is the time of commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorSignature {
    #[serde(flatten)]
    pub signer: KeyRef,
    pub signed_at: Timestamp,
    pub value: String,
}

/// A receipt without `signature.signed_at` and without any signature value.
///
/// Its KW-CJ encoding is the message of every witness. The executor and each witness are named
/// with their key, so a witness signature is valid for one executor key only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptDraft {
    pub protocol: String,
    pub version: String,
    pub receipt_id: String,
    /// Content digest of the KW-001 capability this receipt was executed under.
    pub source_capability_digest: Digest,
    pub operation_id: String,
    pub resource: ReceiptResource,
    pub execution: ExecutionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<PrivacyRecord>,
    pub causality: Causality,
    pub witnesses: Vec<KeyRef>,
    /// The executor.
    pub signature: KeyRef,
}

impl ReceiptDraft {
    /// Read a draft back from its stored KW-CJ text, with the checks of P1 to P6.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_ARTIFACT_BYTES)?;
        check_header(&document, RECEIPT_PROTOCOL)?;
        let draft: Self = typed(&document)?;
        draft.check()?;
        Ok(draft)
    }

    /// Header (P2, P3), structure (P4), suites (P5) and distinct signers (P6).
    pub fn check(&self) -> Result<(), ContractError> {
        self.check_structure()?;
        self.check_signers()
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        check_typed_header(&self.protocol, &self.version, RECEIPT_PROTOCOL)?;
        require(is_uuid_v4(&self.receipt_id), "receipt_id")?;
        require(is_uuid_v4(&self.operation_id), "operation_id")?;
        require(
            (1..=MAX_QUANTITY).contains(&self.resource.quantity),
            "resource.quantity",
        )?;
        let scope = self
            .privacy
            .as_ref()
            .and_then(|p| p.nullifier_scope.as_ref());
        require(
            scope.is_none_or(|scope| chars_between(scope, 1, 128)),
            "privacy.nullifier_scope",
        )?;
        let parents = &self.causality.parent_event_digests;
        require(
            parents.len() <= MAX_PARENT_EVENT_DIGESTS
                && parents.iter().collect::<BTreeSet<_>>().len() == parents.len(),
            "causality.parent_event_digests",
        )?;
        require(self.witnesses.len() <= MAX_WITNESSES_TOPOUT, "witnesses")?;
        self.signers().try_for_each(KeyRef::check_structure)
    }

    fn check_signers(&self) -> Result<(), ContractError> {
        for signer in self.signers() {
            signer.suite()?;
        }
        let mut seen = BTreeSet::new();
        for signer in self.signers() {
            if !seen.insert(&signer.identity_id) {
                return Err(ContractError::new(
                    ErrorCode::DuplicateWitnessKey,
                    format!("{} signs more than once", signer.identity_id),
                ));
            }
        }
        Ok(())
    }

    /// The executor, then the witnesses.
    fn signers(&self) -> impl Iterator<Item = &KeyRef> {
        std::iter::once(&self.signature).chain(&self.witnesses)
    }

    /// The message of every witness.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[])
    }

    /// Plain SHA-256 of [`Self::signing_bytes`]. Local only; compared at commit.
    pub fn digest(&self) -> Result<Digest, ContractError> {
        Ok(Digest::of_bytes(&self.signing_bytes()?))
    }

    /// Sign as the witness with this key: returns the base64 value for that witness' slot.
    /// `KW-8004` if the draft names no such witness key. The draft is checked first.
    pub fn sign_witness(
        &self,
        identity_id: &IdentityId,
        key: &SecretKey,
        policy: &Policy,
    ) -> Result<String, ContractError> {
        self.check()?;
        let slot = self
            .witnesses
            .iter()
            .find(|w| w.identity_id == *identity_id)
            .ok_or_else(|| {
                ContractError::new(
                    ErrorCode::KeyMismatch,
                    format!("{identity_id} is not a witness of this draft"),
                )
            })?;
        sign_as(
            slot,
            key,
            Purpose::ReceiptWitness,
            &self.signing_bytes()?,
            policy,
        )
    }

    /// Verify one witness value against the slot at `index` (`KW-1001` if there is none). The
    /// draft is checked first.
    pub fn verify_witness(
        &self,
        index: usize,
        value: &str,
        context: &VerifyContext,
    ) -> Result<RegisteredKey, ContractError> {
        let slot = self
            .witnesses
            .get(index)
            .ok_or_else(|| ContractError::schema(format!("the draft has no witness {index}")))?;
        self.check()?;
        check_signature_value(value)?;
        context.verify(slot, value, Purpose::ReceiptWitness, &self.signing_bytes()?)
    }

    /// Add the witness values, in slot order and one for each slot, and sign as the executor.
    ///
    /// The caller must have verified each value with [`Self::verify_witness`]: this function has
    /// no registry. `KW-8004` if `key` is not the executor key of the draft.
    pub fn complete(
        &self,
        witness_values: &[String],
        signed_at: Timestamp,
        key: &SecretKey,
        policy: &Policy,
    ) -> Result<ReceiptEnvelope, ContractError> {
        require(
            witness_values.len() == self.witnesses.len(),
            "number of witness signatures",
        )?;
        let draft = self.clone();
        let mut receipt = ReceiptEnvelope {
            protocol: draft.protocol,
            version: draft.version,
            receipt_id: draft.receipt_id,
            source_capability_digest: draft.source_capability_digest,
            operation_id: draft.operation_id,
            resource: draft.resource,
            execution: draft.execution,
            privacy: draft.privacy,
            causality: draft.causality,
            witnesses: draft
                .witnesses
                .into_iter()
                .zip(witness_values.iter().cloned())
                .map(|(signer, value)| SignatureBlock { signer, value })
                .collect(),
            signature: ExecutorSignature {
                signer: draft.signature,
                signed_at,
                value: String::new(),
            },
        };
        receipt.signature.value = sign_as(
            &receipt.signature.signer,
            key,
            Purpose::ReceiptExecute,
            &receipt.executor_signing_bytes()?,
            policy,
        )?;
        ReceiptEnvelope::parse(canonical_text(&receipt)?.as_bytes())
    }
}

/// A KW-002 execution receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelope {
    pub protocol: String,
    pub version: String,
    pub receipt_id: String,
    /// Content digest of the KW-001 capability this receipt was executed under.
    pub source_capability_digest: Digest,
    pub operation_id: String,
    pub resource: ReceiptResource,
    pub execution: ExecutionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy: Option<PrivacyRecord>,
    pub causality: Causality,
    pub witnesses: Vec<SignatureBlock>,
    pub signature: ExecutorSignature,
}

impl ReceiptEnvelope {
    /// Pipeline steps P1 to P6: everything that needs no registry.
    pub fn parse(bytes: &[u8]) -> Result<Self, ContractError> {
        let document = strict::parse_object(bytes, MAX_ARTIFACT_BYTES)?;
        check_header(&document, RECEIPT_PROTOCOL)?;
        let receipt: Self = typed(&document)?;
        receipt.check()?;
        Ok(receipt)
    }

    /// Steps P2 to P6 on the typed value.
    fn check(&self) -> Result<(), ContractError> {
        let draft = self.draft();
        draft.check_structure()?;
        for value in self.witnesses.iter().map(|w| &w.value) {
            check_signature_value(value)?;
        }
        check_signature_value(&self.signature.value)?;
        draft.check_signers()
    }

    /// The draft this receipt was completed from.
    pub fn draft(&self) -> ReceiptDraft {
        let receipt = self.clone();
        ReceiptDraft {
            protocol: receipt.protocol,
            version: receipt.version,
            receipt_id: receipt.receipt_id,
            source_capability_digest: receipt.source_capability_digest,
            operation_id: receipt.operation_id,
            resource: receipt.resource,
            execution: receipt.execution,
            privacy: receipt.privacy,
            causality: receipt.causality,
            witnesses: receipt.witnesses.into_iter().map(|w| w.signer).collect(),
            signature: receipt.signature.signer,
        }
    }

    /// The executor's message: KW-CJ of the receipt without `signature.value`. It covers
    /// `signed_at` and the witness values.
    pub fn executor_signing_bytes(&self) -> Result<Vec<u8>, ContractError> {
        canonical_without(self, &[&["signature", "value"]])
    }

    /// The content digest, which identifies the receipt. It covers `signed_at` but no signature
    /// value.
    pub fn content_digest(&self) -> Result<Digest, ContractError> {
        let content = canonical_without(self, &[&["signature", "value"], &["witnesses", "value"]])?;
        Ok(Digest::with_domain(CONTENT_DOMAIN, &content))
    }

    /// Check every witness signature. The outer error is only for a registry that cannot be
    /// read and for P2 to P6, which run again because a value need not come from
    /// [`Self::parse`]; what is wrong with a witness is in its [`WitnessCheck`].
    pub fn check_witnesses(
        &self,
        context: &VerifyContext,
    ) -> Result<Vec<WitnessCheck>, ContractError> {
        self.check()?;
        let message = self.draft().signing_bytes()?;
        let check = |witness: &SignatureBlock| {
            let result = context.verify(
                &witness.signer,
                &witness.value,
                Purpose::ReceiptWitness,
                &message,
            );
            let error = match result {
                Ok(_) => None,
                Err(error) if is_signature_finding(error.code()) => Some(error),
                Err(error) => return Err(error),
            };
            Ok(WitnessCheck {
                signer: witness.signer.clone(),
                error,
            })
        };
        self.witnesses.iter().map(check).collect()
    }

    /// Steps P8 and P9 for the executor, and the outcome of each witness. A witness failure is
    /// not an error here: see [`VerifiedReceipt::require_importable`] and
    /// [`VerifiedReceipt::require_all_witnesses`].
    pub fn verify(self, context: &VerifyContext) -> Result<VerifiedReceipt, ContractError> {
        self.check()?;
        let executor = context.verify(
            &self.signature.signer,
            &self.signature.value,
            Purpose::ReceiptExecute,
            &self.executor_signing_bytes()?,
        )?;
        Ok(VerifiedReceipt {
            canonical_envelope: canonical_text(&self)?,
            content_digest: self.content_digest()?,
            executor,
            witness_checks: self.check_witnesses(context)?,
            receipt: self,
        })
    }
}

/// The results of pipeline step P9.
fn is_signature_finding(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::SignatureKeyUnknown
            | ErrorCode::KeyMismatch
            | ErrorCode::KeyPurposeNotAllowed
            | ErrorCode::CryptoPolicyRefused
            | ErrorCode::SignatureInvalid
    )
}

/// Result of checking one witness signature.
#[derive(Clone, Debug)]
pub struct WitnessCheck {
    pub signer: KeyRef,
    /// `None` if the signature verified.
    pub error: Option<ContractError>,
}

impl WitnessCheck {
    pub fn verified(&self) -> bool {
        self.error.is_none()
    }

    /// The registry has no key for this identity and epoch, so nothing can be said (`KW-1006`).
    pub fn is_unknown(&self) -> bool {
        self.error
            .as_ref()
            .is_some_and(|e| e.code() == ErrorCode::SignatureKeyUnknown)
    }
}

/// A receipt whose executor signature verified. Trust, roles and key states are not judged.
#[derive(Clone, Debug)]
pub struct VerifiedReceipt {
    pub receipt: ReceiptEnvelope,
    /// Complete KW-CJ text, signatures included: the form to store and export.
    pub canonical_envelope: String,
    pub content_digest: Digest,
    /// The registered key that verified the executor signature.
    pub executor: RegisteredKey,
    /// One entry for each witness, in array order.
    pub witness_checks: Vec<WitnessCheck>,
}

impl VerifiedReceipt {
    /// All witnesses verified (vacuously true with no witnesses).
    pub fn all_witnesses_verified(&self) -> bool {
        self.witness_checks.iter().all(WitnessCheck::verified)
    }

    /// The import rule: a witness that is not in the registry is tolerated as unverified, any
    /// other witness failure refuses the whole receipt with `KW-3004`.
    pub fn require_importable(self) -> Result<Self, ContractError> {
        let failed = self
            .witness_checks
            .iter()
            .find(|c| !c.verified() && !c.is_unknown());
        match failed.and_then(|check| check.error.as_ref()) {
            Some(error) => Err(ContractError::new(
                ErrorCode::ReceiptSignatureInvalid,
                format!("witness signature refused: {error}"),
            )),
            None => Ok(self),
        }
    }

    /// The strict rule: the first witness failure is the result, with its own code.
    pub fn require_all_witnesses(self) -> Result<Self, ContractError> {
        match self.witness_checks.iter().find_map(|c| c.error.as_ref()) {
            Some(error) => Err(error.clone()),
            None => Ok(self),
        }
    }

    /// Witnesses whose signature verified. Roles and key states may lower the number that counts.
    pub fn verified_witness_count(&self) -> u32 {
        self.witness_checks.iter().filter(|c| c.verified()).count() as u32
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

    /// Identity, epoch, key id and suite of the executor.
    pub fn executor_ref(&self) -> &KeyRef {
        &self.receipt.signature.signer
    }
}

/// The whole pipeline with the kernel's import rule for witnesses
/// ([`VerifiedReceipt::require_importable`]).
pub fn parse_receipt(
    bytes: &[u8],
    context: &VerifyContext,
) -> Result<VerifiedReceipt, ContractError> {
    ReceiptEnvelope::parse(bytes)?
        .verify(context)?
        .require_importable()
}

/// The whole pipeline P1 to P9 as a strict validator runs it: every witness must verify.
pub fn parse_receipt_strict(
    bytes: &[u8],
    context: &VerifyContext,
) -> Result<VerifiedReceipt, ContractError> {
    ReceiptEnvelope::parse(bytes)?
        .verify(context)?
        .require_all_witnesses()
}
