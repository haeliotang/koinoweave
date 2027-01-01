// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `weave-record/1` export adapter for Koinoweave (J1a).
//!
//! This crate is a portable, signed export over the existing Koinoweave
//! receipts, referenced capabilities and hash-chained ledger events. It does
//! not replace `kw-traceweave-export/1` and does not write to another project's
//! database; the recipient verifies the produced container independently.
//!
//! The adapter emits L0 containers (manifest signature at export time). The
//! Koinoweave event log is exported as opaque ledger-event records with the
//! exact `payload_json` string, so a recipient can recompute the local chain
//! without trusting the adapter's interpretation.
//!
//! ## Keys
//!
//! `weave-record/1` knows only Ed25519. So a device has a sealed WR key for it, which signs
//! nothing else, and a [`sidecar`] beside each container binds that key to the Koinoweave
//! identity of the device by a post-quantum signature (ADR 0011).
//!
//! For `weave-record/1` the WR key needs an owner co-signature: `owner init` creates an
//! organization-class owner key outside the Koinoweave database and
//! `owner cosign` stores the signed `weave.key.declared` device declaration in
//! `data_dir/weave/device-declaration.json`. The owner key never enters the
//! kernel, its database or the export. A new WR key, after a recovery, needs a new
//! co-signature (`owner cosign --replace`); until then exports are refused.
//!
//! Kind names are in the project namespace and are not registered with the
//! Hyphaweave specification: `koinoweave.receipt`, `koinoweave.capability` and
//! `koinoweave.ledger-event`. A conforming `weave-record/1` verifier treats
//! them as opaque kinds (`N_KIND_UNKNOWN_OPAQUE`) while still checking envelope,
//! signatures, references and labels.

pub mod container;
pub mod error;
pub mod export;
pub mod owner;
pub mod record;
pub mod sidecar;
#[cfg(feature = "retired-weave-1-writer")]
pub mod v1;
pub mod v2;
pub mod wr;

pub use error::WeaveError;
pub use export::{ExportOptions, ExportSummary};
#[cfg(feature = "retired-weave-1-writer")]
pub use v1::export_container;

/// Project slug used in `origin.project`.
pub const PROJECT: &str = "koinoweave";
/// Receipt kind name.
pub const KIND_RECEIPT: &str = "koinoweave.receipt";
/// Capability kind name.
pub const KIND_CAPABILITY: &str = "koinoweave.capability";
/// Ledger-event kind name.
pub const KIND_LEDGER_EVENT: &str = "koinoweave.ledger-event";
/// Device key declaration kind.
pub const KIND_KEY_DECLARED: &str = "weave.key.declared";
/// Owner key declaration id.
pub const OWNER_DECLARATION_ID: &str = "koinoweave-owner-key-declared";
/// Device key declaration id.
pub const DEVICE_DECLARATION_ID: &str = "koinoweave-device-key-declared";
/// Relative path of the co-signed device declaration inside a data directory.
pub const DEVICE_DECLARATION_PATH: &str = "weave/device-declaration.json";
/// Relative path of the export-chain state inside a data directory.
pub const EXPORT_STATE_PATH: &str = "weave/export-state.json";
/// Relative path of the public owner declaration copied by `owner cosign`.
pub const OWNER_DECLARATION_COPY_PATH: &str = "weave/owner-declaration.json";
