// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A derivation signs once, whatever happens to it (ADR 0011).

mod common;
mod support;

use common::*;
use kw_contract::{CapabilityEnvelope, RecoverReason};
use kw_crypto::{SecretKey, Suite};
use kw_kernel::{AdmissionOutcome, Device, RecoverOptions};
use kw_weave_intake::error::codes;
use kw_weave_intake::issuer::{self, Registration};
use kw_weave_intake::{Result, derive};
use std::fs;
use std::path::{Path, PathBuf};
use support::*;

fn out(root: &Path) -> PathBuf {
    root.join("kw001.json")
}

fn derive_to(device: &mut Device, root: &Path, out: &Path) -> Result<derive::Derived> {
    derive::derive(
        device,
        GRANT2,
        &issuer_dir(root),
        out,
        NOW,
        support::accepted(),
    )
}

/// The capability in the device's store, if there is one.
fn stored(device: &Device, root: &Path) -> Option<CapabilityEnvelope> {
    let issuer = issuer_dir(root);
    let id = derive::envelope_id(GRANT2, issuer.identity_id());
    let conn = device.storage().connection();
    let row =
        kw_storage::get_capability_by_envelope_id(conn, issuer.identity_id(), &id).unwrap()?;
    Some(CapabilityEnvelope::parse(row.canonical_json.as_bytes()).unwrap())
}

fn count(device: &Device, table: &str) -> i64 {
    let conn = device.storage().connection();
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn read(path: &Path) -> CapabilityEnvelope {
    CapabilityEnvelope::parse(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn a_file_at_out_refuses_before_the_first_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let out = out(root);
    fs::write(&out, b"").unwrap();
    assert_eq!(
        code_of(derive_to(&mut device, root, &out)),
        codes::DERIVE_ADMISSION
    );
    fs::remove_file(&out).unwrap();
    std::os::unix::fs::symlink(root.join("nowhere"), &out).unwrap();
    assert_eq!(
        code_of(derive_to(&mut device, root, &out)),
        codes::DERIVE_ADMISSION
    );
    assert!(stored(&device, root).is_none());
    assert_eq!(count(&device, "weave_grant_derivations"), 0);
}

/// Admitted, but the output cannot be written: a repetition with another path finishes with the
/// same capability.
#[test]
fn an_unwritable_out_is_finished_with_another_one() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let error = derive_to(&mut device, root, &root.join("missing/kw001.json")).unwrap_err();
    assert_eq!(error.code, codes::INTAKE_STORAGE, "{error}");
    assert!(error.message.contains("already admitted"), "{error}");
    let first = stored(&device, root).unwrap();
    assert_eq!(count(&device, "weave_grant_derivations"), 0);

    let out = out(root);
    fs::write(&out, b"something else").unwrap();
    assert_eq!(
        code_of(derive_to(&mut device, root, &out)),
        codes::DERIVE_ADMISSION
    );
    fs::remove_file(&out).unwrap();
    let derived = derive_to(&mut device, root, &out).unwrap();
    assert_eq!(derived.outcome, AdmissionOutcome::AlreadyIngested);
    // The device has no time anchor.
    assert_eq!(derived.authority_state.as_str(), "SUSPENDED");
    assert_eq!(read(&out), first);
    assert_eq!(
        derived.capability_digest,
        first.content_digest().unwrap().to_prefixed_hex()
    );
    assert_eq!(count(&device, "capabilities"), 1);
    // It is recorded now, so check 10 refuses.
    assert_eq!(
        code_of(derive_to(&mut device, root, &out)),
        codes::DERIVE_ALREADY_DERIVED
    );
}

/// The issuer was recovered between the interruption and the repetition. The capability in the
/// store is worth nothing any more: the derivation is not reported as finished.
#[test]
fn a_repetition_does_not_finish_with_a_revoked_capability() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    // Admitted and not recorded, as after a crash.
    derive_to(&mut device, root, &root.join("missing/kw001.json")).unwrap_err();
    let first = stored(&device, root).unwrap();
    let options = RecoverOptions {
        reason: RecoverReason::AlgorithmFailure,
        suite: Some(Suite::MlDsa87EcdsaP384),
        compromised_epochs: vec![],
        new_recovery_key: false,
        newer_records: vec![],
    };
    issuer::recover(
        &mut device,
        &root.join("issuer"),
        &issuer_recovery(),
        &options,
        &MemoryRecovery::default(),
        None,
        NOW,
    )
    .unwrap();
    let error = derive_to(&mut device, root, &out(root)).unwrap_err();
    assert_eq!(error.code, codes::DERIVE_ADMISSION, "{error}");
    assert!(error.message.contains("A new grant is needed"), "{error}");
    assert!(!out(root).exists());
    assert_eq!(stored(&device, root).unwrap(), first);
    assert_eq!(count(&device, "weave_grant_derivations"), 0);
    let views = kw_weave_intake::grants::list(&device, NOW).unwrap();
    let view = views.iter().find(|view| view.digest == GRANT2).unwrap();
    assert_eq!(view.refusal.as_deref(), Some(error.to_string().as_str()));
}

/// Another capability under the envelope id of this derivation, signed by the same issuer: it is
/// not passed off as the derived one, and no second one is signed.
#[test]
fn a_different_stored_capability_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("scratch");
    let root = &tmp.path().join("root");
    let (mut elsewhere, _) = derive_device(&scratch);
    let derived = derive_to(&mut elsewhere, &scratch, &out(&scratch)).unwrap();

    type Change = fn(&mut CapabilityEnvelope);
    let changes: [(&str, Change); 2] = [
        ("quantity", |c| c.capability.maximum_quantity += 1),
        ("grant", |c| {
            c.source.record_digest = kw_contract::Digest::of_bytes(b"another grant");
        }),
    ];
    let (_, dir) = derive_device(root);
    let secret = fs::read(dir.path().join("current/kw.key")).unwrap();
    let key = SecretKey::from_secret_bytes(SUITE, &secret).unwrap();
    for (name, change) in changes {
        let place = &tmp.path().join(name);
        let (mut device, _) = derive_device(place);
        let mut other = read(&derived.out);
        change(&mut other);
        let policy = device.crypto_policy().unwrap();
        kw_contract::sign_capability(&mut other, &key, &policy).unwrap();
        let bytes = serde_json::to_vec(&other).unwrap();
        device.import_capability(&bytes).unwrap();
        let error = derive_to(&mut device, place, &out(place)).unwrap_err();
        assert_eq!(error.code, codes::DERIVE_ADMISSION, "{name}: {error}");
        assert!(!out(place).exists(), "{name}");
        assert_eq!(stored(&device, place).unwrap(), other, "{name}");
        assert_eq!(count(&device, "weave_grant_derivations"), 0, "{name}");
    }
}

/// The window of the trust record, which only the operator sets, cuts the capability's.
#[test]
fn the_end_of_the_trust_record_cuts_the_window() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (ready, dir) = derive_device(root);
    drop(ready);
    // Another device of the operator, with the same received originals.
    let id = dir.identity_id().to_owned();
    let mut device = device(&root.join("second"));
    kw_weave_intake::store::Layout::new(device.data_dir())
        .ensure()
        .unwrap();
    let layout = kw_weave_intake::store::Layout::new(device.data_dir());
    kw_weave_intake::keyset::add(&layout, &aw_org()).unwrap();
    for name in ["container-1", "container-2"] {
        assert_eq!(
            import_at(&device, &received().join(name)).decision,
            "accepted"
        );
    }
    let ts = kw_bridge_weave::wr::ts_from_unix(NOW).unwrap();
    let owner = root.join("owner");
    kw_bridge_weave::owner::cosign_device(&owner, device.data_dir(), &device, &ts, false).unwrap();
    let declaration = root.join("second.declaration.json");
    let end = NOW + 3600;
    let terms = Registration {
        valid_until: Some(end),
        ..registration(&declaration)
    };
    issuer::adopt(&mut device, &root.join("issuer"), &terms, NOW).unwrap();
    ingest(&device, root, &declaration);
    let derived = derive_to(&mut device, root, &out(root)).unwrap();
    let window = read(&derived.out).constraints;
    assert_eq!(window.expires_at.unix_seconds(), end);
    assert_eq!(window.not_before.as_str(), "2026-11-20T00:00:00.000Z");
    assert_eq!(
        code_of(derive::check(&device, GRANT2, ISSUER_KEY_ID, end + 1)),
        codes::DERIVE_WINDOW
    );
    // Revoked: check 6.
    device.revoke_trusted_issuer(&id, "test").unwrap();
    assert_eq!(
        code_of(derive::check(&device, GRANT2, ISSUER_KEY_ID, NOW)),
        codes::DERIVE_GRANTEE
    );
}

#[cfg(feature = "test-hooks")]
mod crash {
    use super::*;
    use kw_kernel::RotateOptions;

    /// Runs in a process of its own; see `support::crash`.
    #[test]
    fn child() {
        let Some(root) = std::env::var_os("KW_CHILD_ROOT") else {
            return;
        };
        let root = Path::new(&root);
        derive_to(&mut open(&root.join("dev")), root, &out(root)).unwrap();
    }

    /// At every point, also if the issuer's key is rotated before the repetition: the first
    /// capability that reached the store is the only one, and the output is that one.
    #[test]
    fn a_repetition_never_signs_twice() {
        for rotation in [false, true] {
            for (point, admitted) in [
                ("D-after-sign", false),
                ("D-after-admission", true),
                ("D-after-write", true),
                ("D-before-record", true),
            ] {
                let what = format!("{point}, rotation {rotation}");
                let tmp = tempfile::tempdir().unwrap();
                let root = tmp.path();
                drop(derive_device(root));
                crash(root, "derive", point);
                let mut device = open(&root.join("dev"));
                let first = stored(&device, root);
                assert_eq!(first.is_some(), admitted, "{what}");
                assert_eq!(count(&device, "weave_grant_derivations"), 0, "{what}");
                let written = ["D-after-write", "D-before-record"].contains(&point);
                assert_eq!(out(root).exists(), written, "{what}");
                if rotation {
                    let options = RotateOptions {
                        suite: None,
                        accept_until_unix: NOW + 86_400,
                        newer_records: vec![],
                    };
                    issuer::rotate(&mut device, &root.join("issuer"), &options, NOW).unwrap();
                }
                let derived = derive_to(&mut device, root, &out(root)).unwrap();
                let capability = stored(&device, root).unwrap();
                assert_eq!(read(&out(root)), capability, "{what}");
                assert_eq!(count(&device, "capabilities"), 1, "{what}");
                assert_eq!(count(&device, "weave_grant_derivations"), 1, "{what}");
                let epoch = capability.signature.signer.key_epoch;
                if let Some(first) = first {
                    assert_eq!(capability, first, "{what}");
                    assert_eq!(derived.outcome, AdmissionOutcome::AlreadyIngested);
                    assert_eq!(epoch, 0, "{what}");
                } else {
                    assert_eq!(epoch, u32::from(rotation), "{what}");
                }
                assert_eq!(
                    code_of(derive_to(&mut device, root, &out(root))),
                    codes::DERIVE_ALREADY_DERIVED
                );
            }
        }
    }
}
