// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! # kw-contract
//!
//! Protocol surface of Koinoweave, generation 0.2:
//!
//! - [`capability`] — KW-001 capability envelope (offline authorization artifact)
//! - [`receipt`] — KW-002 execution receipt (provisional delivery claim)
//! - [`identity`], [`chain`], [`registry`] — KW-004 logical identity: records, the state of a
//!   set of records, and an in-memory registry of pinned identities
//! - [`checkpoint`] — KW-005 ledger checkpoint
//! - [`interop`] — binding of a `weave-record/1` key to an identity
//! - [`carrier`] — `kw-identity-records/1` files
//! - [`recovery`] — `kw-recovery-key/1` files
//! - [`keys`] — signature blocks, key registry boundary, signature checks
//! - [`strict`], [`canonical`] — strict JSON input, KW-CJ v1 output, SHA-256 digests
//! - [`time`] — RFC 3339 timestamps and time-confidence vocabulary
//! - [`error`] — stable `KW-*` error codes
//!
//! This crate validates *structure, canonical form, signatures and identity ancestry*. It does
//! not decide trust, roles, revocation of trust, replay, time confidence, inventory or
//! settlement; those belong to the kernel and are recorded as separate decisions. It reads no
//! clock and no file.
//!
//! The protocol is a candidate interface: it is not an Axioweave AW-001 ticket
//! format, and successful verification here does not mean Axioweave has granted
//! a real-world authorization.
//!
//! Artifacts of generation 0.1 are refused with `KW-1003`; there is no code path for them.
//!
//! ## Determinism
//!
//! Signed messages are canonical JSON (KW-CJ v1). Two independent implementations are required
//! to produce byte-identical messages and the same result code for every input; the shared
//! fixtures are the cross-check. Signatures are hedged and never reproducible.

pub mod canonical;
pub mod capability;
pub mod carrier;
pub mod chain;
pub mod checkpoint;
pub mod error;
pub mod identity;
pub mod interop;
pub mod keys;
pub mod receipt;
pub mod recovery;
pub mod registry;
pub mod strict;
pub mod time;
pub mod util;

pub use canonical::{
    CanonicalError, Digest, DigestError, canonicalize, canonicalize_bytes, canonicalize_json_bytes,
    parse_sha256_prefixed, sha256_bytes, sha256_prefixed,
};
pub use capability::{
    Action, CAPABILITY_PROTOCOL, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope,
    CapabilityGrant, CapabilitySource, ResourceClass, SourceAssurance, SourceSystem, TimePolicy,
    Unit, VerifiedCapability, WEAVE_CONTRACT_VERSION, parse_capability, sign_capability,
};
pub use carrier::{IDENTITY_RECORDS_FORMAT, IdentityRecordsFile, MAX_CARRIER_ITEMS};
pub use chain::{
    FirstAcceptance, ForeignKeyCheck, IdentityChain, IdentityState, IdentityStatus, ImportReport,
    KeyEntry, KeyState, MAX_RECOVERS, MAX_ROTATES_IN_A_ROW, RECOVER_EPOCH_STEP, RecordIssue,
    RecoverPlan, no_other_identities,
};
pub use checkpoint::{CHECKPOINT_PROTOCOL, CheckpointOutcome, LedgerCheckpoint};
pub use error::{ContractError, ErrorCode};
pub use identity::{
    CheckedRecord, IDENTITY_PROTOCOL, IdentityRecord, OPERATIONAL_PURPOSES, RecordBody,
    RecordSignature, RecoverReason, RevokeAuthority, RevokeReason, WireKey, key_fingerprints,
};
pub use interop::{
    BINDING_PROTOCOL, BindingRole, BindingSidecar, InteropKeyBinding, VerifiedBinding,
};
pub use keys::{IdentityId, KeyRef, KeyRegistry, RegisteredKey, SignatureBlock, VerifyContext};
pub use receipt::{
    Causality, DisclosurePolicy, EvidenceKind, ExecutionRecord, ExecutionStatus, ExecutorSignature,
    PrivacyRecord, RECEIPT_PROTOCOL, ReceiptDraft, ReceiptEnvelope, ReceiptResource,
    VerifiedReceipt, WitnessCheck, parse_receipt, parse_receipt_strict,
};
pub use recovery::{
    MIN_PASSPHRASE_CHARS, OpenedRecovery, RECOVERY_FILE_FORMAT, open_recovery_file,
    seal_recovery_file,
};
pub use registry::IdentityRegistry;
pub use time::{TimeConfidence, Timestamp, TimestampError};
pub use util::{
    MAX_ARTIFACT_BYTES, MAX_CARRIER_BYTES, MAX_IDENTITY_RECORD_BYTES, MAX_LARGE_FILE_BYTES,
    MAX_MINIMUM_WITNESSES, MAX_OFFLINE_USES, MAX_PARENT_EVENT_DIGESTS, MAX_QUANTITY,
    MAX_WITNESSES_TOPOUT, PROTOCOL_VERSION, is_uuid_v4, new_uuid_v4,
};
