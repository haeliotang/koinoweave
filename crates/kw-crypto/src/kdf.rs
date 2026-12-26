// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Argon2id version 1.3, from a passphrase to a sealing key.

use crate::aead::{AeadKey, KEY_LEN};
use crate::stack;
use argon2::{Algorithm, Argon2, Block, Version};
use std::ops::RangeInclusive;
use zeroize::Zeroizing;

/// The algorithm name for file formats.
pub const ALGORITHM: &str = "argon2id";
pub const SALT_LEN: usize = 16;

/// Accepted when reading a file. The upper bounds limit what a hostile file can cost.
pub const M_KIB: RangeInclusive<u32> = 64 * 1024..=512 * 1024;
pub const T: RangeInclusive<u32> = 3..=8;
pub const P: RangeInclusive<u32> = 1..=4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KdfError {
    #[error("key derivation parameters are out of range")]
    Parameters,
    #[error("not enough memory for key derivation")]
    Memory,
    #[error("passphrase is too long")]
    Passphrase,
}

/// Checked Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl Default for KdfParams {
    /// 64 MiB, three passes, four lanes.
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t: 3,
            p: 4,
        }
    }
}

impl KdfParams {
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, KdfError> {
        if M_KIB.contains(&m_kib) && T.contains(&t) && P.contains(&p) {
            Ok(Self { m_kib, t, p })
        } else {
            Err(KdfError::Parameters)
        }
    }

    pub const fn m_kib(self) -> u32 {
        self.m_kib
    }

    pub const fn t(self) -> u32 {
        self.t
    }

    pub const fn p(self) -> u32 {
        self.p
    }
}

/// Derive a sealing key. The working memory is allocated fallibly and zeroized. A minimum
/// passphrase length is the caller's rule.
pub fn derive(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<AeadKey, KdfError> {
    let params = argon2::Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|_| KdfError::Parameters)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let count = argon2.params().block_count();
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(count)
        .map_err(|_| KdfError::Memory)?;
    memory.resize(count, Block::default());
    let mut key = Box::new(Zeroizing::new([0; KEY_LEN]));
    stack::wiped_after(|| {
        argon2.hash_password_into_with_memory(
            passphrase,
            salt,
            key.as_mut_slice(),
            memory.as_mut_slice(),
        )
    })
    .map_err(|_| KdfError::Passphrase)?;
    Ok(AeadKey::from_array(key))
}
