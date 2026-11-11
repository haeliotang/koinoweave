// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use ed25519_dalek::Verifier as _;
use kw_kernel::Device;

#[test]
fn weave_signing_only_accepts_digest_strings() {
    let dir = tempfile::tempdir().unwrap();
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
    let key = ed25519_dalek::VerifyingKey::from_bytes(&device.local_public_key_bytes()).unwrap();
    let signature = device.sign_weave_record_digest(&digest).unwrap();
    let mut message = b"weave-record/1/sig\n".to_vec();
    message.extend_from_slice(digest.as_bytes());
    key.verify(&message, &ed25519_dalek::Signature::from_bytes(&signature))
        .unwrap();
    // The same signature is not valid over the unprefixed digest.
    assert!(
        key.verify(
            digest.as_bytes(),
            &ed25519_dalek::Signature::from_bytes(&signature)
        )
        .is_err()
    );
}

#[test]
fn weave_manifest_signing_uses_manifest_domain() {
    let dir = tempfile::tempdir().unwrap();
    let device = Device::open(dir.path()).unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    let signature = device.sign_weave_manifest_digest(&digest).unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&device.local_public_key_bytes()).unwrap();
    let mut message = b"weave-record/1/manifest\n".to_vec();
    message.extend_from_slice(digest.as_bytes());
    key.verify(&message, &ed25519_dalek::Signature::from_bytes(&signature))
        .unwrap();
    let mut wrong = b"weave-record/1/sig\n".to_vec();
    wrong.extend_from_slice(digest.as_bytes());
    assert!(
        key.verify(&wrong, &ed25519_dalek::Signature::from_bytes(&signature))
            .is_err()
    );
}

#[test]
fn no_generic_public_sql_transaction_hook() {
    let source = include_str!("../src/device.rs");
    assert!(
        !source.contains("pub fn with_storage_tx"),
        "generic public SQL write hook must not return"
    );
    // `storage().connection()` is a pre-existing main-branch risk; J1a only
    // promises not to add another generic write hook.
    assert!(source.contains("pub fn storage("));
}
