// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Tests that need crate internals: the second backend, official vectors and forged halves.

mod composites;
mod encodings;
mod keys;
mod rustcrypto;
mod slh;
mod symmetric;
mod vectors;
mod weave;
mod weave2;

use crate::backend::{EC384_HEAD, EC384_TAIL};
use crate::composite::Composite;
use sha2::{Digest as _, Sha256};

pub(super) const COMPOSITES: [Composite; 2] =
    [Composite::MlDsa87EcdsaP384, Composite::MlDsa65Ed25519];

/// A reproducible byte source, so that a failure can be repeated.
pub(super) struct Prng(u64, &'static str);

impl Prng {
    pub(super) fn new(label: &'static str) -> Self {
        Self(0, label)
    }

    pub(super) fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length + 32);
        while out.len() < length {
            self.0 += 1;
            out.extend(
                Sha256::new()
                    .chain_update(self.1)
                    .chain_update(self.0.to_le_bytes())
                    .finalize(),
            );
        }
        out.truncate(length);
        out
    }

    pub(super) fn array<const N: usize>(&mut self) -> [u8; N] {
        self.bytes(N).try_into().unwrap()
    }

    /// A composite secret key in its RFC 10073 encoding, written out by hand.
    pub(super) fn composite_secret(&mut self, suite: Composite) -> Vec<u8> {
        let seed = self.bytes(32);
        match suite {
            Composite::MlDsa65Ed25519 => [seed, self.bytes(32)].concat(),
            Composite::MlDsa87EcdsaP384 => {
                let mut scalar = self.bytes(48);
                scalar[0] = 0x7f; // below n
                [&seed[..], &EC384_HEAD, &scalar, &EC384_TAIL].concat()
            }
        }
    }
}
