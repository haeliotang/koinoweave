// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Revocations that arrive in another container than the grant (ADR 0011): of the key that signed
//! it (check 14) and of the grant itself (check 4), also when they cannot be verified any more.

mod common;
mod support;

use common::*;
use hyphaweave_verify::{Verdict, operator, verify_container};
use kw_kernel::Device;
use kw_weave_intake::error::codes;
use kw_weave_intake::{derive, grants, keyset, store::Layout};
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
    let dir = root.join("revocation");
    write_alone(&dir, &[record]);
    let outcome = import_at(device, &dir);
    assert_eq!(outcome.decision, "accepted", "{}", outcome.message);
    Layout::new(device.data_dir()).store(&outcome.import_id.unwrap())
}

/// A container with only the organization, the node and `records`.
fn write_alone(dir: &Path, records: &[&Value]) {
    let mut files: Vec<(String, Vec<u8>)> = [ORG_DECLARATION, NODE_DECLARATION]
        .iter()
        .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
        .collect();
    files.extend(records.iter().map(|r| (digest_of(r), aw_bytes(r))));
    files.sort();
    write_container(dir, &files, None, "2026-11-24T13:00:00.000Z");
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

// S-19 of the external review: H1 puts revocations in the order of the times that they claim, and
// ignores one whose signer an earlier one revoked. So a thief can undo a revocation by revoking
// the key that signed it, or the stolen key itself, at an earlier claimed time.

/// Before every revocation here, and after every sample.
const EARLIER: &str = "2026-11-24T11:00:00.000Z";

/// The end of the key `revoked` at [`EARLIER`], signed by the human key of `label`.
fn earlier_end(label: &str, revoked: &str) -> Value {
    let signer = key(label);
    let mut value = key_revocation(revoked, "retired", EARLIER);
    value["actor"] = json!({"key": key_id(&signer), "type": "human"});
    value["origin"]["instance"] = json!(key_id(&signer));
    value["recorded_at"] = json!(EARLIER);
    resign(&mut value, &[&signer]);
    value
}

/// The owner's revocation of admin-1, and what the thief of that key sets against it.
fn attacks() -> [(&'static str, Value, Value); 2] {
    let org = key(AW_ORG_LABEL);
    let by_org = key_revocation(AW_ADMIN1_KEY_ID, "key-compromise", RECORDED);
    let mut by_both = by_org.clone();
    resign(&mut by_both, &[&org, &key(AW_ADMIN1_LABEL)]);
    [
        (
            "the revoker is revoked",
            by_org,
            earlier_end(AW_ADMIN1_LABEL, &key_id(&org)),
        ),
        (
            "the stolen key is retired",
            by_both,
            earlier_end(AW_ADMIN1_LABEL, AW_ADMIN1_KEY_ID),
        ),
    ]
}

fn h1(device: &Device, dir: &Path, more: Option<&Value>) -> Verdict {
    let mut keys = keyset::current(&Layout::new(device.data_dir())).unwrap();
    keys.extend(more.map(|value| ("z-revocation.json".to_owned(), aw_bytes(value))));
    let input = operator::open_container(dir).unwrap();
    verify_container(input, &keyset::options(&keys, None))
        .unwrap()
        .verdict
}

/// The attack works against H1 when its keyset has the owner's revocation. This keyset takes none.
#[test]
fn the_keyset_takes_no_revocation_that_a_thief_could_undo() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (device, _) = derive_device(root);
    let layout = Layout::new(device.data_dir());
    let before = keyset::current(&layout).unwrap();
    for (name, owner, thief) in attacks() {
        let grant = grant("g-stolen", "t-stolen", "7");
        let (plain, undone) = (root.join("plain"), root.join(name));
        aw_container(&plain, std::slice::from_ref(&grant), None, RECORDED);
        aw_container(&undone, &[grant, thief], None, RECORDED);
        assert_eq!(
            h1(&device, &plain, Some(&owner)),
            Verdict::Invalid,
            "{name}"
        );
        assert_eq!(h1(&device, &undone, Some(&owner)), Verdict::Valid, "{name}");

        let refused = keyset::add(&layout, &aw_bytes(&owner));
        assert_eq!(code_of(refused), codes::KEYSET_REFUSED, "{name}");
        assert_eq!(keyset::current(&layout).unwrap(), before, "{name}");
    }
}

/// In one container the undone revocation is an invalid record, and the whole is refused.
#[test]
fn a_revocation_undone_in_its_own_container_is_refused_with_it() {
    for (name, owner, thief) in attacks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (mut device, _) = derive_device(root);
        let grant = grant("g-stolen", "t-stolen", "7");
        let dir = root.join("undone");
        aw_container(&dir, &[grant.clone(), owner, thief], None, RECORDED);
        let outcome = import_at(&device, &dir);
        assert_eq!(outcome.decision, "rejected", "{name}: {}", outcome.message);
        assert_eq!(outcome.code, Some(codes::IMPORT_INVALID), "{name}");
        let unknown = derive_it(&mut device, root, &digest_of(&grant));
        assert_eq!(code_of(unknown), codes::DERIVE_GRANT_UNKNOWN, "{name}");
    }
}

/// Check 14: a revocation is judged in the container that it came with, so what a thief sends in
/// another one does not undo it, whichever came first.
#[test]
fn a_key_revocation_is_not_undone_from_another_container() {
    for (name, owner, thief) in attacks() {
        for thief_first in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let (mut device, _) = derive_device(root);
            // Otherwise nobody here knows the second signer of a revocation by both.
            let layout = Layout::new(device.data_dir());
            keyset::add(&layout, &sample_record(ADMIN1_DECLARATION)).unwrap();
            let send_thief = || {
                let extra = std::slice::from_ref(&thief);
                import_crafted_at(&device, root, "thief", extra, RECORDED);
            };
            if thief_first {
                send_thief();
            }
            import_alone(&device, root, &owner);
            if !thief_first {
                send_thief();
            }
            let message = refused(&mut device, root, GRANT2, codes::DERIVE_KEY_REVOKED);
            assert!(message.contains("key-compromise"), "{name}: {message}");
        }
    }
}

/// Check 4: the granter's key ends between the grant and its revocation, as somebody else says. H1
/// then takes the grant and not the revocation.
#[test]
fn a_grant_revocation_is_not_undone_by_an_end_of_the_granter_key() {
    let target = grant("g-revoked", "t-revoked", "7");
    let mut revoke =
        sample_value("a9ed6665d08bd3a7923bc8fc0988a27d90a8361ac7a21b29061d7610467f4dad");
    revoke["id"] = json!("revocation-elsewhere");
    revoke["recorded_at"] = json!(RECORDED);
    revoke["body"]["revoke"]["revokes"] = json!({
        "origin": target["origin"], "id": target["id"],
        "kind": "weave.grant", "digest": digest_of(&target),
    });
    resign(&mut revoke, &[&key(AW_ADMIN1_LABEL)]);
    let end = {
        let mut end = key_revocation(AW_ADMIN1_KEY_ID, "retired", EARLIER);
        end["recorded_at"] = json!(EARLIER);
        resign(&mut end, &[&key(AW_ORG_LABEL)]);
        end
    };
    for ended in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (mut device, _) = derive_device(root);
        import_crafted(&device, root, "grant", std::slice::from_ref(&target));
        if ended {
            import_alone(&device, root, &end);
        }
        // The end alone leaves the grant as it is: only check 4 refuses below.
        let views = grants::list(&device, NOW).unwrap();
        let digest = digest_of(&target);
        let view = views.iter().find(|view| view.digest == digest).unwrap();
        assert!(view.derivable, "{:?}", view.refusal);

        let together = root.join("together");
        let all = [target.clone(), revoke.clone(), end.clone()];
        aw_container(&together, &all, None, RECORDED);
        assert_eq!(h1(&device, &together, None), Verdict::Invalid);

        let both = [target.clone(), revoke.clone()];
        import_crafted_at(&device, root, "revoked", &both, RECORDED);
        let message = refused(&mut device, root, &digest, codes::DERIVE_REVOKED);
        assert!(message.contains("is revoked by"), "{message}");
    }
}
