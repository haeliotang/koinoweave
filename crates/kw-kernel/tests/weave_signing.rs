// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use common::*;
use kw_crypto::weave::{WrPublicKey, parse_digest};
use kw_kernel::Device;

#[test]
fn weave_signing_only_accepts_digest_strings() {
    let dir = device_dir(0);
    let device = Device::open(dir.path()).unwrap();
    for invalid in ["", "{}", "sha256:abc", "sha256:XYZ", "ed25519:abc"] {
        assert!(
            device.sign_weave_record_digest(invalid).is_err(),
            "record signer accepted {invalid:?}"
        );
        assert!(
            device.sign_weave_manifest_digest(invalid).is_err(),
            "manifest signer accepted {invalid:?}"
        );
    }
    let digest = format!("sha256:{}", "a".repeat(64));
    let key = WrPublicKey::from_bytes(&device.wr_public_key_bytes()).unwrap();
    assert_eq!(key.key_id().as_str(), device.wr_key_id());
    let signature = device.sign_weave_record_digest(&digest).unwrap();
    let digest = parse_digest(&digest).unwrap();
    key.verify_record("ed25519", &digest, &signature).unwrap();
    // The signature is bound to the record domain.
    assert!(key.verify_manifest("ed25519", &digest, &signature).is_err());
}

#[test]
fn weave_manifest_signing_uses_manifest_domain() {
    let dir = device_dir(0);
    let device = Device::open(dir.path()).unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    let signature = device.sign_weave_manifest_digest(&digest).unwrap();
    let key = WrPublicKey::from_bytes(&device.wr_public_key_bytes()).unwrap();
    let digest = parse_digest(&digest).unwrap();
    key.verify_manifest("ed25519", &digest, &signature).unwrap();
    assert!(key.verify_record("ed25519", &digest, &signature).is_err());
}

#[test]
fn public_device_api_has_no_sql_handle_or_transaction() {
    // Every file with an `impl Device`.
    let sources = [
        include_str!("../src/device.rs"),
        include_str!("../src/capability.rs"),
        include_str!("../src/delivery.rs"),
        include_str!("../src/exchange.rs"),
        include_str!("../src/reconcile.rs"),
        include_str!("../src/checkpoint.rs"),
        include_str!("../src/rotation.rs"),
        include_str!("../src/trust.rs"),
    ];
    for source in sources {
        assert!(source.contains("impl Device {"));
        for signature in source.split("pub fn ").skip(1) {
            let head = signature.split('{').next().unwrap_or(signature);
            let name = head
                .split(['(', '<', ' '])
                .next()
                .unwrap_or("<unknown>")
                .trim();
            // `storage()` returns &Storage; its `connection()` is the documented
            // pre-existing read/write risk and is intentionally whitelisted here.
            if name == "storage" {
                continue;
            }
            assert!(
                !head.contains("Connection"),
                "public method {name} exposes a SQL connection"
            );
            assert!(
                !head.contains("Transaction"),
                "public method {name} exposes a SQL transaction"
            );
            assert!(
                !head.contains("FnOnce") && !head.contains("FnMut") && !head.contains("Fn("),
                "public method {name} accepts a SQL closure"
            );
        }
    }
    assert!(sources[0].contains("pub fn storage("));
}
