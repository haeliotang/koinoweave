// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Randomness from the operating system. Failure is `KW-8005`: no panic, no fallback.

use crate::error::{CryptoError, Result};
use zeroize::Zeroizing;

/// Fill `buffer` with random bytes.
pub fn fill(buffer: &mut [u8]) -> Result<()> {
    getrandom::fill(buffer).map_err(|_| CryptoError::RandomFailure)
}

/// A random array that is zeroized on drop. It lives on the heap, so that moving it leaves no
/// copy behind.
pub fn array<const N: usize>() -> Result<Box<Zeroizing<[u8; N]>>> {
    let mut bytes = Box::new(Zeroizing::new([0; N]));
    fill(bytes.as_mut_slice())?;
    Ok(bytes)
}

/// Copy a secret of exactly `N` bytes to the heap, without an intermediate copy on the stack.
pub(crate) fn boxed_copy<const N: usize>(secret: &[u8]) -> Option<Box<Zeroizing<[u8; N]>>> {
    if secret.len() != N {
        return None;
    }
    let mut bytes = Box::new(Zeroizing::new([0; N]));
    bytes.copy_from_slice(secret);
    Some(bytes)
}

/// A random (version 4) UUID in lower-case hyphenated form. Replaces `Uuid::new_v4()`.
pub fn uuid_v4() -> Result<String> {
    let mut bytes = **array::<16>()?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let text = hex::encode(bytes);
    Ok([
        &text[..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..],
    ]
    .join("-"))
}
