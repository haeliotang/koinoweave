// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! # kw-ffi — read-only C ABI boundary for the Koinoweave kernel
//!
//! Gate G2A-T02: a minimal, **read-only** FFI surface over the existing
//! `kw-kernel` state machine. This crate adds no business logic, no second state
//! machine and no state-changing commands. It exists so a minimal Android shell
//! can display kernel state before the state-changing surface (T04) is reviewed.
//!
//! ## Frozen interface (T02)
//!
//! - [`commands`] defines the JSON command protocol and the read-only command set.
//! - [`abi`] defines the C ABI, ownership rules and panic containment.
//! - `include/koinoweave_ffi.h` is the C header for the same surface.
//!
//! ## Ownership and safety model
//!
//! - `kw_ffi_open` returns an opaque handle and never creates a device; it
//!   refuses data directories without `kw.db` + `keystore-*.key` (`KW-6004`). It
//!   reads no key file and holds no secret key.
//! - A handle is **not thread-safe**. The caller must serialize access on one
//!   thread (or external mutex). Kotlin will dispatch on a single executor.
//! - `kw_ffi_command` allocates the response and writes its length; the caller
//!   must free it exactly once with `kw_ffi_free(ptr, len)`. The allocator is the
//!   Rust global allocator used by this library.
//! - `kw_ffi_open` returns NULL on failure; `kw_ffi_last_error` returns an
//!   allocated JSON error buffer describing the reason.
//! - All FFI entry points contain Rust panics with `catch_unwind`; a panic is
//!   converted to a JSON error (`KW-6001`) and never unwinds across the C ABI.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod abi;
pub mod commands;
#[cfg(test)]
mod tests;

pub use abi::{
    KwFfiDevice, kw_ffi_close, kw_ffi_command, kw_ffi_free, kw_ffi_last_error, kw_ffi_open,
    kw_ffi_version,
};
pub use commands::{
    API_NAME, API_VERSION, ERROR_UNSUPPORTED_STATE_COMMAND, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    READ_ONLY_COMMANDS, dispatch_read_only, error_json, success_json,
};

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
