// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! # kw-contract
//!
//! Frozen v0.1 protocol surface for Koinoweave:
//!
//! - [`capability`] — KW-001 capability envelope (offline authorization artifact)
//! - [`receipt`] — KW-002 execution receipt (provisional delivery claim)
//! - [`canonical`] — KW-CJ v1 canonical JSON, SHA-256 digests
//! - [`time`] — RFC 3339 timestamps and time-confidence vocabulary
//! - [`keys`] — key lookup boundary and Ed25519 verification
//! - [`error`] — stable `KW-*` error codes
//!
//! This crate validates *structure, canonical form and signatures*. It does not
//! decide trust, revocation, replay, time confidence, inventory or settlement;
//! those belong to the kernel and are recorded as separate decisions.
//!
//! The protocol is a candidate interface: it is not an Axioweave AW-001 ticket
//! format, and successful verification here does not mean Axioweave has granted
//! a real-world authorization.
//!
//! ## Determinism
//!
//! Signing payloads are canonical JSON (KW-CJ v1). Two independent
//! implementations are required to produce byte-identical payloads; the fixture
//! suite in `fixtures/contract/` is the cross-check (Gate G0 evidence).

pub mod canonical;
pub mod capability;
pub mod error;
pub mod keys;
pub mod receipt;
pub mod time;
pub mod util;

pub use canonical::{
    CanonicalError, Digest, DigestError, canonicalize, canonicalize_bytes, canonicalize_json_bytes,
    parse_sha256_prefixed, sha256_bytes, sha256_prefixed,
};
pub use capability::{
    Action, CAPABILITY_PROTOCOL, CAPABILITY_VERSION_GENERATION, CapabilityAuthority,
    CapabilityConstraints, CapabilityEnvelope, CapabilityGrant, CapabilitySignature,
    CapabilitySource, ResourceClass, SourceSystem, TimePolicy, Unit, VerifiedCapability,
    parse_capability, public_key_hex, sign_capability, signing_key_from_seed, time_policy_of,
};
pub use error::{ContractError, ErrorCode};
pub use keys::{KeyLookup, KeyRing, verify_ed25519};
pub use receipt::{
    Causality, DisclosurePolicy, EvidenceKind, ExecutionRecord, ExecutionStatus, PrivacyRecord,
    RECEIPT_PROTOCOL, RECEIPT_VERSION_GENERATION, ReceiptEnvelope, ReceiptResource,
    ReceiptSignature, VerifiedReceipt, WitnessCheck, WitnessSignature, parse_receipt,
    receipt_digest, sign_receipt_executor, sign_receipt_witness, verify_witness_signatures,
};
pub use time::{TimeConfidence, Timestamp, TimestampError};
pub use util::{
    MAX_MINIMUM_WITNESSES, MAX_OFFLINE_USES, MAX_PARENT_EVENT_DIGESTS, MAX_QUANTITY,
    MAX_WITNESSES_TOPOUT, decode_ed25519_signature, encode_ed25519_signature,
    is_supported_version_0_1, is_uuid_v4, new_uuid_v4,
};
