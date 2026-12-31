// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Byte-level encoding rules that the backends do not enforce themselves.

/// y coordinates (little endian, sign bit cleared) of the eight small-order points.
const ED25519_SMALL_ORDER_Y: [[u8; 32]; 5] = [
    [0; 32],
    {
        let mut y = [0; 32];
        y[0] = 1;
        y
    },
    {
        let mut y = [0xff; 32];
        y[0] = 0xec;
        y[31] = 0x7f;
        y
    },
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

/// The order L of the Ed25519 base point, little endian.
const ED25519_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// Canonical (y < 2^255 - 19) and not of small order. Applied to the public key and to R.
/// Passing does not prove that y belongs to a point; a non-point verifies no signature.
pub(crate) fn ed25519_point_ok(encoded: &[u8]) -> bool {
    let Ok(mut y) = <[u8; 32]>::try_from(encoded) else {
        return false;
    };
    y[31] &= 0x7f;
    let not_reduced = y[31] == 0x7f && y[1..31].iter().all(|byte| *byte == 0xff) && y[0] >= 0xed;
    !not_reduced && !ED25519_SMALL_ORDER_Y.contains(&y)
}

/// 64 bytes, R passes the point rule and S < L.
pub(crate) fn ed25519_signature_ok(signature: &[u8]) -> bool {
    signature.len() == 64
        && ed25519_point_ok(&signature[..32])
        && signature[32..].iter().rev().lt(ED25519_ORDER.iter().rev())
}

/// `SEQUENCE { INTEGER r, INTEGER s }` in the unique DER form, r and s positive and at most 48
/// bytes. The backend checks r, s < n.
pub(crate) fn ecdsa_p384_der_ok(signature: &[u8]) -> bool {
    fn integer(input: &[u8]) -> Option<&[u8]> {
        let (&[0x02, length], rest) = input.split_first_chunk::<2>()? else {
            return None;
        };
        let (value, rest) = rest.split_at_checked(length.into())?;
        let magnitude = match value {
            [0, tail @ ..] if tail.first().is_some_and(|byte| *byte >= 0x80) => tail,
            [first, ..] if (1..0x80).contains(first) => value,
            _ => return None,
        };
        (magnitude.len() <= 48).then_some(rest)
    }
    // The body is at most 102 bytes, so the length is always in short form.
    match signature {
        [0x30, length, body @ ..] if *length < 0x80 && body.len() == usize::from(*length) => {
            integer(body)
                .and_then(integer)
                .is_some_and(<[u8]>::is_empty)
        }
        _ => false,
    }
}
