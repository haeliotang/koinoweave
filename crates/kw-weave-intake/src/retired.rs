// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `weave-record/1` is retired. Taking in a container and deriving a capability from a grant are
//! off unless the operator accepts the retired format for that one call (ADR 0014).

use crate::error::{IntakeError, Result, codes};

/// Proof that the operator accepted the retired format. `import`, `promote` and `derive` need it,
/// so no caller can leave the question out.
#[derive(Debug, Clone, Copy)]
pub struct RetiredV1Accepted(());

/// The option of `kw` that gives the acceptance.
pub const OPTION: &str = "--accept-retired-weave-1";

/// `accepted` is what the operator said for this call; there is no stored setting.
pub fn check(accepted: bool) -> Result<RetiredV1Accepted> {
    if accepted {
        return Ok(RetiredV1Accepted(()));
    }
    Err(IntakeError::new(
        codes::WEAVE_V1_RETIRED,
        format!(
            "weave-record/1 is retired; import and derivation are off, nothing was read or \
             changed. {OPTION} allows it for this one command, for containers of senders you know"
        ),
    ))
}
