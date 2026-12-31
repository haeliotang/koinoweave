// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! # kw-kernel
//!
//! Offline-first device kernel for Koinoweave.
//!
//! A [`Device`] owns:
//! - a logical identity with a sealed signing key, and a local SQLite database
//!   ([`kw_storage`]);
//! - a hash-chained event log ([`kw_ledger`]) that records every state change;
//! - the replacement of its own keys by rotation or recovery, and signed checkpoints of
//!   the event log;
//! - pinned identities, and the local decisions about them: issuer trust, peer roles
//!   and the crypto policy;
//! - a bounded time-confidence model (anchors plus drift) used for
//!   authorization-window decisions;
//! - physical stock/reservation accounting ([`kw_allocation`]);
//! - capability admission and the two-phase delivery workflow;
//! - receipt ingestion, reconciliation ([`kw_settlement`]) and deterministic
//!   replay verification.
//!
//! The kernel never contacts the network. Offline bundle exchange is explicit;
//! the durable outbox records receipts awaiting a future sync adapter.
//!
//! ## What the kernel does not do
//!
//! - No anonymous ZK qualification proofs, no nullifiers (Gate G3).
//! - No electronic cash / bearer tokens; settlement is provisional receipt
//!   reconciliation only (Gate G4 research).
//! - No BLE/Wi-Fi/Nostr transports (Gate G2); transport framing is a separate
//!   crate composed outside the kernel.
//! - No final settlement decision: only an authorized external process can settle.
//! - No duress PIN or silent-wipe claim; local database encryption is field-level
//!   for secret material, not SQLCipher-grade full-database encryption.

#![forbid(unsafe_code)]

mod authorize;
mod bundle;
mod capability;
mod checkpoint;
mod clock;
mod context;
mod delivery;
mod device;
mod error;
mod events;
mod exchange;
mod identity;
mod model;
mod reconcile;
mod recorded;
mod rekey;
mod replay;
mod rotation;
mod trust;

pub use bundle::{BUNDLE_FORMAT, ReceiptBundle};
pub use checkpoint::CheckpointReport;
pub use clock::{
    Clock, FixedClock, SystemClock, TimeAssessment, TimeDecision, WindowCheck, check_window,
    decide_time,
};
pub use device::Device;
pub use error::KernelError;
pub use exchange::{COMPROMISED_RECEIPTS_WARNING, ExportedBundle};
pub use identity::{DeviceOptions, RecoveryFile, RecoverySink};
pub use model::{
    AdmissionOutcome, AuditSnapshot, CapabilityReport, CapabilityStatus, CapabilityView,
    DeliveryProposalView, DeliveryRequest, DeviceStatus, IdentityImportReport, ImportIssue,
    ImportReport, PeerView, ReceiptView, ReconciliationSummary, StockView, TrustIssuerView,
    parse_action, parse_resource_class, parse_unit,
};
pub use rekey::{
    Held, KeyChange, OUTDATED_RECOVERY_WARNING, RecoverOptions, RotateOptions, UNKNOWN_USE_WARNING,
    new_identity, recover_identity, revoke_identity, rotate_identity,
};
pub use replay::ReplayReport;
pub use rotation::{KeyChangeReport, KeyStep};
pub use trust::{IssuerTerms, identity_files};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use kw_contract::{
    Digest, OpenedRecovery, RecoverReason, RevokeReason, SignatureBlock, TimeConfidence,
};
pub use kw_settlement::{
    CapabilityQuota, CapabilityReconciliation, Conflict, ConflictKind, ObservedSetStatus,
    ReceiptObservation, ReceiptSource, ReconciliationReport, Severity, UnacceptedReceipt,
    conflict_code, unaccepted_digest,
};
pub use kw_storage::PeerRole;
