// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Revocations that arrive in another container than the grant (ADR 0011): of the key that signed
//! it (check 14) and of the grant itself (check 4), also when they cannot be verified any more.

mod common;
mod support;

use common::*;
use kw_kernel::Device;
use kw_weave_intake::error::codes;
use kw_weave_intake::{derive, grants, store::Layout};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use support::*;

/// After every sample; no revocation may take effect later than it was recorded.
const RECORDED: &str = "2026-11-24T12:00:00.000Z";

/// A revocation of the key `revoked`, signed by the AW organization.
fn key_revocation(revoked: &str, reason: &str, effective_at: &str) -> Value {
    let mut value = sample_value(ORG_DECLARATION);
    value["kind"] = json!("weave.key.revoked");
    value["id"] = json!(format!("key-revoked-{}", &revoked["ed25519:".len()..]));
    value["recorded_at"] = json!(RECORDED);
    value["body"] = json!({"effective_at": effective_at, "key": revoked, "reason": reason});
    resign(&mut value, &[&key(AW_ORG_LABEL)]);
    value
}

/// Import a container with only the organization, the node and `record`: a declaration of a
/// compromised key would be invalid beside its revocation. Returns the stored original.
fn import_alone(device: &Device, root: &Path, record: &Value) -> PathBuf {
    let mut files: Vec<(String, Vec<u8>)> = [ORG_DECLARATION, NODE_DECLARATION]
        .iter()
        .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
        .collect();
    files.push((digest_of(record), aw_bytes(record)));
    files.sort();
    let dir = root.join("revocation");
    write_container(&dir, &files, None, "2026-11-24T13:00:00.000Z");
    let outcome = import_at(device, &dir);
    assert_eq!(outcome.decision, "accepted", "{}", outcome.message);
    Layout::new(device.data_dir()).store(&outcome.import_id.unwrap())
}

fn derive_it(
    device: &mut Device,
    root: &Path,
    digest: &str,
) -> kw_weave_intake::Result<derive::Derived> {
    derive::derive(
        device,
        digest,
        &issuer_dir(root),
        &root.join("kw001.json"),
        NOW,
        support::accepted(),
    )
}

/// Derivation and the grant view both refuse with `code`; nothing is written.
fn refused(device: &mut Device, root: &Path, digest: &str, code: &str) -> String {
    let error = derive_it(device, root, digest).unwrap_err();
    assert_eq!(error.code, code, "{error}");
    let views = grants::list(device, NOW).unwrap();
    let view = views.iter().find(|view| view.digest == digest).unwrap();
    assert!(!view.derivable);
    assert_eq!(view.refusal.as_deref(), Some(error.to_string().as_str()));
    assert!(!root.join("kw001.json").exists());
    error.message
}

fn recorded_at() -> String {
    sample_value(&GRANT2[7..])["recorded_at"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_compromised_granter_key_refuses_whenever_it_was_revoked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let revocation = key_revocation(AW_ADMIN1_KEY_ID, "key-compromise", RECORDED);
    let stored = import_alone(&device, root, &revocation);
    let message = refused(&mut device, root, GRANT2, codes::DERIVE_KEY_REVOKED);
    assert!(message.contains("key-compromise"), "{message}");
    let import = stored.file_name().unwrap().to_str().unwrap();
    assert!(message.contains(import), "{message}");
    // Indexed for queries; the decision reads the record.
    let row: (String, String, String) = device
        .storage()
        .connection()
        .query_row(
            "SELECT revoked_key_id, revoked_key_reason, effective_at FROM weave_import_records \
             WHERE kind = 'weave.key.revoked'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (
            AW_ADMIN1_KEY_ID.to_owned(),
            "key-compromise".to_owned(),
            RECORDED.to_owned()
        )
    );
}

#[test]
fn a_retired_granter_key_refuses_grants_from_its_end_on() {
    let recorded = recorded_at();
    // One millisecond after the grant.
    let later = recorded.replace(".000Z", ".001Z");
    assert_ne!(later, recorded);
    for reason in ["retired", "other"] {
        for (effective, refuses) in [(&recorded, true), (&later, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let (mut device, _) = derive_device(root);
            let revocation = key_revocation(AW_ADMIN1_KEY_ID, reason, effective);
            import_alone(&device, root, &revocation);
            if refuses {
                let message = refused(&mut device, root, GRANT2, codes::DERIVE_KEY_REVOKED);
                assert!(message.contains(reason), "{message}");
            } else {
                derive_it(&mut device, root, GRANT2).unwrap();
            }
        }
    }
}

#[test]
fn a_revocation_of_another_key_has_no_effect_while_it_can_be_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let other = key_id(&key(AW_ADMIN2_LABEL));
    let revocation = key_revocation(&other, "key-compromise", RECORDED);
    let stored = import_alone(&device, root, &revocation);
    let record = stored
        .join("records")
        .join(format!("{}.json", &digest_of(&revocation)[7..]));

    // Gone or changed, it could be about any key.
    let bytes = fs::read(&record).unwrap();
    let import = stored.file_name().unwrap().to_str().unwrap();
    fs::remove_file(&record).unwrap();
    let message = refused(&mut device, root, GRANT2, codes::DERIVE_KEY_REVOKED);
    assert!(
        message.contains("any key") && message.contains(import),
        "{message}"
    );
    let text = String::from_utf8(bytes.clone()).unwrap();
    fs::write(&record, text.replace("key-compromise", "retired")).unwrap();
    refused(&mut device, root, GRANT2, codes::DERIVE_KEY_REVOKED);

    // Readable but in a container that no longer verifies: it still names another key.
    fs::write(&record, bytes).unwrap();
    fs::write(stored.join("manifest.json"), b"{}").unwrap();
    derive_it(&mut device, root, GRANT2).unwrap();
}

/// Not even a `retired` one that would not reach the grant is trusted unverified.
#[test]
fn a_key_revocation_that_cannot_be_verified_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let revocation = key_revocation(AW_ADMIN1_KEY_ID, "retired", RECORDED);
    let stored = import_alone(&device, root, &revocation);
    fs::write(stored.join("manifest.json"), b"{}").unwrap();
    let message = refused(&mut device, root, GRANT2, codes::DERIVE_KEY_REVOKED);
    assert!(message.contains("cannot be verified now"), "{message}");
    let import = stored.file_name().unwrap().to_str().unwrap();
    assert!(message.contains(import), "{message}");
}

/// Check 14 comes before check 2 and 4, after check 13.
#[test]
fn a_revoked_grant_of_a_revoked_key_names_the_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    refused(&mut device, root, GRANT1, codes::DERIVE_REVOKED);
    let revocation = key_revocation(AW_ADMIN1_KEY_ID, "key-compromise", RECORDED);
    import_alone(&device, root, &revocation);
    refused(&mut device, root, GRANT1, codes::DERIVE_KEY_REVOKED);
}

/// Check 4: a revocation of the grant that cannot be verified any more still counts.
#[test]
fn a_grant_revocation_that_cannot_be_verified_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let target = grant("g-revoked", "t-revoked", "7");
    import_crafted(&device, root, "grant", std::slice::from_ref(&target));
    let mut revoke =
        sample_value("a9ed6665d08bd3a7923bc8fc0988a27d90a8361ac7a21b29061d7610467f4dad");
    revoke["id"] = json!("revocation-elsewhere");
    revoke["body"]["revoke"]["revokes"] = json!({
        "origin": target["origin"], "id": target["id"],
        "kind": "weave.grant", "digest": digest_of(&target),
    });
    resign(&mut revoke, &[&key(AW_ADMIN1_LABEL)]);
    import_crafted_at(
        &device,
        root,
        "revocation",
        &[target.clone(), revoke.clone()],
        RECORDED,
    );
    let digest = digest_of(&target);
    let message = refused(&mut device, root, &digest, codes::DERIVE_REVOKED);
    assert!(message.contains("is revoked by"), "{message}");

    let import: String = device
        .storage()
        .connection()
        .query_row(
            "SELECT import_id FROM weave_import_records WHERE digest = ?1",
            [digest_of(&revoke)],
            |r| r.get(0),
        )
        .unwrap();
    // The other original of the grant is the one that check 1 reads: this one no longer verifies.
    device
        .storage()
        .connection()
        .execute(
            "UPDATE weave_imports SET imported_at_unix = imported_at_unix - 60 WHERE import_id = ?1",
            [&import],
        )
        .unwrap();
    let stored = Layout::new(device.data_dir()).store(&import);
    let manifest = fs::read(stored.join("manifest.json")).unwrap();
    fs::write(stored.join("manifest.json"), b"{}").unwrap();
    let message = refused(&mut device, root, &digest, codes::DERIVE_REVOKED);
    assert!(
        message.contains("cannot be verified now") && message.contains(&import),
        "{message}"
    );
    fs::write(stored.join("manifest.json"), manifest).unwrap();
    let message = refused(&mut device, root, &digest, codes::DERIVE_REVOKED);
    assert!(message.contains("is revoked by"), "{message}");
}
