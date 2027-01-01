// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Writing `weave-record/2` (ADR 0015): records, identity events and containers. Whoever calls
//! this has what it writes judged by the external verifier before anyone relies on it.
//!
//! Section numbers in this module are those of the specification of the format, release 2.0.0.

pub mod export;
pub mod record;

pub use export::{Publisher, export_container};

/// `format` of every record and manifest.
pub const FORMAT: &str = "weave-record/2";
