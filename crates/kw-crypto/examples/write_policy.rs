// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Writes `security/crypto-policy.json` from the built-in policy.
//!
//! Usage: `cargo run -p kw-crypto --example write_policy`

fn main() -> std::io::Result<()> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../security/crypto-policy.json"
    );
    std::fs::write(path, kw_crypto::Policy::builtin().to_json())
}
