// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! ADR 0013: a container is accepted only if every signer leads back to a declared key. Without
//! that rule a rotation between two fresh keys is enough to stop the grants of others.

mod common;
mod support;

use common::*;
use kw_bridge_weave::wr;
use kw_crypto::weave::WrSecretKey;
use kw_kernel::Device;
use kw_weave_intake::error::codes;
use kw_weave_intake::{derive, import, keyset, store::Layout};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use support::*;

const OLD: &str = "koinoweave stranger key 1 - public, test only";
const NEW: &str = "koinoweave stranger key 2 - public, test only";
const RECORDED: &str = "2026-11-24T12:00:00.000Z";
const CREATED: &str = "2026-11-24T13:00:00.000Z";

fn record(signer: &WrSecretKey, class: &str, kind: &str, id: &str, body: Value) -> Value {
    let key = key_id(signer);
    let mut value = json!({
        "actor": {"key": key, "type": class}, "body": body, "format": "weave-record/1", "id": id,
        "kind": kind, "origin": {"instance": key, "project": "stranger"},
        "recorded_at": RECORDED, "stage": "accepted",
    });
    resign(&mut value, &[signer]);
    value
}

fn rotation(old: &WrSecretKey, new: &WrSecretKey, class: &str) -> Value {
    let body = json!({
        "old_key": key_id(old), "old_public_key": public_key(old),
        "new_key": key_id(new), "new_public_key": public_key(new),
    });
    let id = format!("rotated-{}", &key_id(new)["ed25519:".len()..]);
    let mut value = record(old, class, "weave.key.rotated", &id, body);
    resign(&mut value, &[old, new]);
    value
}

/// The erasure of `target` and its placeholder.
fn erasure(signer: &WrSecretKey, target: &Value) -> Vec<Value> {
    let erased = json!({"digest": digest_of(target), "id": target["id"], "kind": target["kind"],
        "origin": target["origin"]});
    let body = json!({"basis": null, "erased": erased, "reason": "data-subject-request",
        "reason_note": null});
    let attestation = record(signer, "human", "weave.erasure", "erasure", body);
    let placeholder = json!({
        "attestation": {"digest": digest_of(&attestation), "id": "erasure",
            "kind": "weave.erasure", "origin": attestation["origin"]},
        "digest": digest_of(target), "format": "weave-record/1", "id": target["id"],
        "kind": "weave.erased", "origin": target["origin"],
    });
    vec![attestation, placeholder]
}

/// A container of `records`; `signer` signs the manifest instead of the AW node if there is one.
fn container(dir: &Path, records: &[Value], samples: &[&str], signer: Option<&WrSecretKey>) {
    let mut files: Vec<(String, Vec<u8>)> = samples
        .iter()
        .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
        .collect();
    files.extend(records.iter().map(|value| {
        let bytes = aw_bytes(value);
        (derive::record_digest_of(&bytes).unwrap(), bytes)
    }));
    files.sort();
    let manifest = write_container(dir, &files, None, CREATED);
    if let Some(signer) = signer {
        let digest = wr::manifest_digest(&manifest);
        let raw = hex::decode(&digest["sha256:".len()..]).unwrap();
        let value = signer.sign_manifest(&raw.try_into().unwrap()).unwrap();
        let file = json!({"digest": digest, "format": "weave-record/1", "timestamps": [],
            "signatures": [{"alg": "ed25519", "key": key_id(signer), "value": wr::b64_encode(&value)}]});
        fs::write(dir.join("signatures/manifest.sig.json"), aw_bytes(&file)).unwrap();
    }
}

fn derives(device: &mut Device, root: &Path) {
    let out = root.join("kw001.json");
    derive::derive(
        device,
        GRANT2,
        &issuer_dir(root),
        &out,
        NOW,
        support::accepted(),
    )
    .unwrap();
}

/// H1 alone says `valid`: the refusal is ours.
fn h1_valid(device: &Device, dir: &Path) {
    let keys = keyset::current(&Layout::new(device.data_dir())).unwrap();
    let input = hyphaweave_verify::operator::open_container(dir).unwrap();
    let report = hyphaweave_verify::verify_container(input, &keyset::options(&keys, None)).unwrap();
    assert_eq!(report.verdict, hyphaweave_verify::Verdict::Valid);
}

fn refused(device: &Device, dir: &Path) -> String {
    let outcome = import_at(device, dir);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
    assert_eq!(outcome.code, Some(codes::IMPORT_SIGNER_UNROOTED));
    outcome.message
}

/// Each of these containers stopped the derivation of a grant of somebody else, for good.
#[test]
fn keys_known_only_from_their_own_rotation_stop_no_grant() {
    let (old, new) = (key(OLD), key(NEW));
    let victim = sample_value(&GRANT2["sha256:".len()..]);
    let mut same_id = victim.clone();
    same_id["actor"]["key"] = json!(key_id(&new));
    resign(&mut same_id, &[&new]);
    let mut same_ticket = same_id.clone();
    same_ticket["id"] = json!("grant-of-a-stranger");
    resign(&mut same_ticket, &[&new]);
    let cases = [
        (
            "declaration",
            erasure(&new, &sample_value(ADMIN1_DECLARATION)),
        ),
        ("grant", erasure(&new, &victim)),
        ("evidence", erasure(&new, &sample_value(EVIDENCE2))),
        ("same id", vec![same_id]),
        ("same ticket", vec![same_ticket]),
    ];
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    for (name, records) in cases {
        let mut records = records;
        records.push(rotation(&old, &new, "human"));
        // Everything by the stranger, and handed on by a node that is declared.
        let node: &[&str] = &[ORG_DECLARATION, NODE_DECLARATION];
        for (by, samples, signer) in [("stranger", &[][..], Some(&new)), ("node", node, None)] {
            let dir = root.join(format!("{name}, {by}"));
            container(&dir, &records, samples, signer);
            h1_valid(&device, &dir);
            let message = refused(&device, &dir);
            assert!(message.contains("no declaration covers"), "{message}");
        }
    }
    derives(&mut device, root);
}

/// Nothing but the signature of the manifest is by the stranger.
#[test]
fn the_manifest_signer_has_to_be_covered_too() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (device, _) = derive_device(root);
    let dir = root.join("c");
    let (old, new) = (key(OLD), key(NEW));
    container(&dir, &[rotation(&old, &new, "human")], &[], Some(&new));
    h1_valid(&device, &dir);
    refused(&device, &dir);

    // Declared signers everywhere, a report that says so, and a manifest signed by nobody known.
    let keys = keyset::current(&Layout::new(device.data_dir())).unwrap();
    let dir = root.join("d");
    container(&dir, &[], &[ORG_DECLARATION, NODE_DECLARATION], None);
    let input = hyphaweave_verify::operator::open_container(&dir).unwrap();
    let report = hyphaweave_verify::verify_container(input, &keyset::options(&keys, None)).unwrap();
    let read = |digest: &str| fs::read(dir.join(format!("records/{}.json", &digest[7..]))).ok();
    let sigs = fs::read_to_string(dir.join("signatures/manifest.sig.json")).unwrap();
    let check = |sigs: Option<&[u8]>| kw_weave_intake::rooted::check(&report, &keys, sigs, &read);
    check(Some(sigs.as_bytes())).unwrap();
    let other = sigs.replace(AW_NODE_KEY_ID, &key_id(&new));
    assert!(
        check(Some(other.as_bytes()))
            .unwrap_err()
            .contains("the manifest is signed by")
    );
    for unreadable in [None, Some(&b"{}"[..])] {
        assert!(check(unreadable).unwrap_err().contains("cannot be read"));
    }
}

/// A declared key vouches for the key it is rotated to or from, over several steps.
#[test]
fn rotations_of_a_declared_key_are_accepted() {
    let (admin, second, third) = (key(AW_ADMIN1_LABEL), key(OLD), key(NEW));
    let samples = &[ORG_DECLARATION, NODE_DECLARATION, ADMIN1_DECLARATION];
    let own = record(&third, "human", "example.note", "note", json!({}));
    let forward = vec![
        rotation(&admin, &second, "human"),
        rotation(&second, &third, "human"),
        own,
    ];
    let backward = vec![rotation(&third, &admin, "human")];
    for records in [forward, backward] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (mut device, _) = derive_device(root);
        let dir = root.join("c");
        container(&dir, &records, samples, None);
        let outcome = import_at(&device, &dir);
        assert_eq!(outcome.decision, "accepted", "{}", outcome.message);
        derives(&mut device, root);
    }
}

/// A node may not become a human by rotation.
#[test]
fn a_successor_keeps_the_class_of_the_declared_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let (node, new) = (key(AW_NODE_LABEL), key(NEW));
    let node_declaration = sample_value(NODE_DECLARATION);
    let class = node_declaration["body"]["key_type"].as_str().unwrap();
    let mut records = erasure(&new, &sample_value(ADMIN1_DECLARATION));
    records.push(rotation(&node, &new, class));
    let dir = root.join("c");
    container(&dir, &records, &[ORG_DECLARATION, NODE_DECLARATION], None);
    h1_valid(&device, &dir);
    let message = refused(&device, &dir);
    assert!(message.contains("acts as `human`"), "{message}");
    derives(&mut device, root);
}

/// Not held for trust either: trusting its root would not make it acceptable.
#[test]
fn such_a_container_does_not_become_pending() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let device = device(&root.join("dev"));
    Layout::new(device.data_dir()).ensure().unwrap();
    let samples = &[ORG_DECLARATION, NODE_DECLARATION];
    let good = root.join("good");
    container(&good, &[], samples, None);
    assert_eq!(import_at(&device, &good).decision, "pending");
    let bad = root.join("bad");
    let records = [rotation(&key(OLD), &key(NEW), "human")];
    container(&bad, &records, samples, None);
    refused(&device, &bad);
    let pending = import::pending_list(device.storage().connection()).unwrap();
    assert_eq!(pending.len(), 1);
}
