// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `weave-record/2` on the receiving side, and the operator's own weave identities (ADR 0015).
//!
//! Nothing here tries the retired version, and nothing of the retired version comes here. Every
//! verdict is the external verifier's, asked for when it is needed and never stored; trust comes
//! only from the policy file that the operator names in each command.

pub mod carry;
pub mod derive;
pub mod identity;
pub mod import;
pub mod judge;
pub mod recovery;

pub use identity::{IdentityDir, Use};
pub use judge::Policy;

use serde_json::Value;

/// The member at `pointer`, if it is a string.
fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}
