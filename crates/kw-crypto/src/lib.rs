// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! # kw-crypto
//!
//! The only Koinoweave crate that touches cryptographic primitives. It implements section 2 of
//! `security/DESIGN.md`: a closed set of signature suites, purposes with fixed domain
//! separation, one policy, and small sealed wrappers for randomness, AEAD and key derivation.
//!
//! No primitive is implemented here. The composite construction is RFC 10073, byte for byte.
//!
//! | module | content |
//! |---|---|
//! | [`suite`], [`purpose`], [`policy`] | what may be used for what |
//! | [`key`], [`sign`](mod@sign) | keys, signing and verification |
//! | [`weave`] | plain Ed25519 for the external `weave-record/1` format, with its own types |
//! | [`weave2`] | signing for the external `weave-record/2` format, with its own types |
//! | [`rng`], [`aead`], [`kdf`] | operating-system randomness, XChaCha20-Poly1305, Argon2id |
//! | [`error`] | stable `KW-*` codes |
//!
//! A successful [`verify`] proves only that the key holder signed these bytes for this purpose.
//! It says nothing about trust, revocation, epochs or time; the kernel decides those.
//!
//! How to replace an algorithm, add a suite or retire one: `README.md` of this crate.

#![forbid(unsafe_code)]

mod backend;
mod composite;
mod encoding;
mod slh;
mod stack;

pub mod aead;
pub mod error;
pub mod kdf;
pub mod key;
pub mod policy;
pub mod purpose;
pub mod rng;
pub mod sign;
pub mod suite;
pub mod weave;
pub mod weave2;

pub use error::{CryptoError, Result};
pub use key::{KeyId, PublicKey, SecretKey};
pub use policy::{Policy, Status, Tightening, Usage};
pub use purpose::Purpose;
pub use sign::{sign, verify};
pub use suite::Suite;

#[cfg(test)]
mod tests;
