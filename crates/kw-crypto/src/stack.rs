// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! argon2 and slh-dsa leave copies of secrets in stack frames that they have left: an output
//! buffer that is not wiped, and key parts that are moved by value. Overwriting that part of the
//! stack afterwards is best effort; `tests/stack_residue.rs` checks the result.

use std::hint::black_box;
use zeroize::Zeroize as _;

/// More than the calls below use, and far less than the stack of any thread.
const DEPTH: usize = 64 * 1024;

/// Run `operation` and then overwrite the stack below this frame. It should return secrets on the
/// heap only.
pub(crate) fn wiped_after<T>(operation: impl FnOnce() -> T) -> T {
    let result = separate_frame(operation);
    overwrite();
    result
}

#[inline(never)]
fn separate_frame<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

#[inline(never)]
fn overwrite() {
    let mut area = [0_u8; DEPTH];
    black_box(&mut area).zeroize();
    black_box(&area);
}
