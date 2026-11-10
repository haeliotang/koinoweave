// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! # kw-kernel
//!
//! Offline-first device kernel for Koinoweave.
//!
//! A [`Device`] owns:
//! - a sealed device signing key and a local SQLite database ([`kw-storage`]);
//! - a hash-chained event log ([`kw-ledger`]) that records every state change;
//! - local trust material for capability issuers and peer/witness keys;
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
//! ## What the kernel does not do (v0.1)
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

mod bundle;
mod clock;
mod delivery;
mod device;
mod error;
mod events;
mod model;
mod replay;

pub use bundle::{BUNDLE_FORMAT, ReceiptBundle};
pub use clock::{
    Clock, FixedClock, SystemClock, TimeAssessment, TimeDecision, WindowCheck, check_window,
    decide_time,
};
pub use device::Device;
pub use error::KernelError;
pub use model::{
    AdmissionOutcome, AuditSnapshot, BundleHeader, CapabilityReport, CapabilityStatus,
    CapabilityView, DeliveryProposalView, DeliveryRequest, DeviceStatus, ImportIssue, ImportReport,
    ReceiptView, ReconciliationSummary, StockView, parse_action, parse_resource_class, parse_unit,
};
pub use replay::ReplayReport;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use kw_contract::{Digest, TimeConfidence};
pub use kw_settlement::{
    CapabilityQuota, CapabilityReconciliation, Conflict, ConflictKind, ObservedSetStatus,
    ReceiptObservation, ReceiptSource, ReconciliationReport, Severity, conflict_code,
};
