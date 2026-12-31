// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! J2b intake through the library on file databases: the J2a samples, pending trust, refusals,
//! chains, and grant derivation (ADR 0007).

mod common;
mod support;

use common::*;
use kw_bridge_weave::sidecar::{self, BindingStatus};
use kw_kernel::Device;
use kw_weave_intake::error::codes;
use kw_weave_intake::{derive, import, issuer, keyset, store::Layout};
use serde_json::{Value, json};
use std::path::Path;
use support::*;

fn add_key(device: &Device, bytes: &[u8]) {
    let layout = Layout::new(device.data_dir());
    layout.ensure().unwrap();
    keyset::add(&layout, bytes).unwrap();
}

#[test]
fn samples_are_accepted_stored_verbatim_and_reproduced() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    add_key(&device, &aw_org());
    let mut ids = Vec::new();
    for c in ["container-1", "container-2", "container-3"] {
        let outcome = import_at(&device, &received().join(c));
        assert_eq!(
            (outcome.decision, outcome.exit),
            ("accepted", 0),
            "{c}: {}",
            outcome.message
        );
        let id = outcome.import_id.unwrap();
        let layout = Layout::new(device.data_dir());
        assert_eq!(
            tree(&layout.store(&id)),
            tree(&received().join(c)),
            "{c} stored verbatim"
        );
        let reproduction =
            import::verify(device.storage().connection(), device.data_dir(), &id).unwrap();
        assert!(reproduction.reproduced(), "{c} reproduced");
        ids.push(id);
    }
    // Importing the same bytes again is a duplicate, not a second copy.
    let again = import_at(&device, &received().join("container-2"));
    assert_eq!(again.decision, "duplicate");
    // A changed stored byte is reported as not reproduced.
    let layout = Layout::new(device.data_dir());
    let file = layout
        .store(&ids[0])
        .join("records")
        .join(format!("{EVIDENCE1}.json"));
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[10] ^= 1;
    std::fs::write(&file, bytes).unwrap();
    let reproduction =
        import::verify(device.storage().connection(), device.data_dir(), &ids[0]).unwrap();
    assert!(!reproduction.reproduced() && !reproduction.content_matches);
}

/// Anyone can write the origin of another device and copy its sidecar. `ESTABLISHED` is about the
/// key that signed the container, whether the container is accepted or waits for a trusted key.
#[test]
fn a_copied_sidecar_does_not_establish_a_foreign_origin() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut victim = new_device(&root.join("victim"));
    owner_ready(&mut victim, root);
    let real = root.join("real");
    kw_bridge_weave::export_container(&mut victim, &real, &Default::default()).unwrap();

    let device = device(&root.join("dev"));
    let status = |input: &Path, decision: &str| {
        let outcome = import_at(&device, input);
        assert_eq!(outcome.decision, decision, "{}", outcome.message);
        let conn = device.storage().connection();
        let id = outcome.import_id.unwrap();
        import::binding(conn, device.data_dir(), input, &id)
            .unwrap()
            .unwrap()
    };
    match status(&real, "pending") {
        BindingStatus::Established { identity_id, .. } => {
            assert_eq!(identity_id, victim.identity_id());
        }
        other => panic!("{other:?}"),
    }

    let fake = root.join("fake");
    let mut files: Vec<_> = [ORG_DECLARATION, NODE_DECLARATION]
        .iter()
        .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
        .collect();
    files.sort();
    let origin = json!({"instance": victim.wr_key_id(), "project": "koinoweave"});
    write_container_of(origin, &fake, &files, None, "2026-11-24T13:00:00.000Z");
    std::fs::copy(sidecar::path_of(&real), sidecar::path_of(&fake)).unwrap();
    for decision in ["pending", "accepted"] {
        if decision == "accepted" {
            // The owner of the key that really signed it.
            add_key(&device, &aw_org());
        }
        match status(&fake, decision) {
            BindingStatus::NotEstablished { reason } => {
                assert!(reason.contains("not signed by that key"), "{reason}");
            }
            other => panic!("{decision}: {other:?}"),
        }
    }
}

#[test]
fn empty_keyset_container_1_is_pending_then_promoted() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    let outcome = import_at(&device, &received().join("container-1"));
    assert_eq!(
        (outcome.decision, outcome.exit),
        ("pending", 3),
        "{}",
        outcome.message
    );
    let mut keys: Vec<(String, String)> = outcome
        .simulated
        .iter()
        .map(|k| (k.key_id.clone(), k.key_type.clone()))
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            (AW_ADMIN1_KEY_ID.to_owned(), "human".to_owned()),
            (AW_ORG_KEY_ID.to_owned(), "organization".to_owned())
        ]
    );
    let pending_id = outcome.import_id.unwrap();
    // container-2 while container-1 is only pending: refused; never re-judged without previous.
    let refused = import_at(&device, &received().join("container-2"));
    assert_eq!(refused.decision, "rejected");
    assert_eq!(
        refused.code,
        Some(codes::IMPORT_PREDECESSOR_MISSING),
        "{}",
        refused.message
    );
    // Promotion with an unchanged keyset stays pending.
    let still = import::promote(
        device.storage().connection(),
        device.data_dir(),
        &pending_id,
        NOW,
        support::accepted(),
    );
    assert_eq!(code_of(still), codes::PENDING_NOT_VALID);
    add_key(&device, &aw_org());
    let promoted = import::promote(
        device.storage().connection(),
        device.data_dir(),
        &pending_id,
        NOW,
        support::accepted(),
    )
    .unwrap();
    assert_eq!(promoted.decision, "accepted", "{}", promoted.message);
    for c in ["container-2", "container-3"] {
        assert_eq!(
            import_at(&device, &received().join(c)).decision,
            "accepted",
            "{c}"
        );
    }
    assert!(
        import::pending_list(device.storage().connection())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn human_declaration_without_owner_cosign_is_pending_until_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    add_key(&device, &aw_org());
    // J2a expected.md variant e: admin-1's declaration self-signed only.
    let mut human = sample_value(ADMIN1_DECLARATION);
    resign(&mut human, &[&key(AW_ADMIN1_LABEL)]);
    let mut files = Vec::new();
    for hex in [
        ORG_DECLARATION,
        NODE_DECLARATION,
        EVIDENCE1,
        &GRANT1["sha256:".len()..],
    ] {
        files.push((format!("sha256:{hex}"), sample_record(hex)));
    }
    files.push((digest_of(&human), aw_bytes(&human)));
    files.sort();
    let input = tmp.path().join("variant-e");
    write_container(&input, &files, None, "2026-11-20T12:00:00.000Z");
    let outcome = import_at(&device, &input);
    assert_eq!(outcome.decision, "pending", "{}", outcome.message);
    let keys: Vec<&str> = outcome
        .simulated
        .iter()
        .map(|k| k.key_id.as_str())
        .collect();
    assert_eq!(keys, vec![AW_ADMIN1_KEY_ID]);
    add_key(&device, &aw_bytes(&human));
    let promoted = import::promote(
        device.storage().connection(),
        device.data_dir(),
        outcome.import_id.as_deref().unwrap(),
        NOW,
        support::accepted(),
    )
    .unwrap();
    assert_eq!(promoted.decision, "accepted", "{}", promoted.message);
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    out.push(path);
                }
            }
        }
    }
    out
}

#[test]
fn damaged_inputs_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    add_key(&device, &aw_org());
    // One byte of the grant.
    let grant = tmp.path().join("grant-byte");
    copy_dir(&received().join("container-1"), &grant);
    let file = grant
        .join("records")
        .join(format!("{}.json", &GRANT1["sha256:".len()..]));
    let mut bytes = std::fs::read(&file).unwrap();
    let at = bytes.windows(3).position(|w| w == b"120").unwrap();
    bytes[at] = b'9';
    std::fs::write(&file, bytes).unwrap();
    let outcome = import_at(&device, &grant);
    assert_eq!(
        (outcome.decision, outcome.code),
        ("rejected", Some(codes::IMPORT_INVALID)),
        "{}",
        outcome.message
    );
    // One byte of the manifest.
    let manifest = tmp.path().join("manifest-byte");
    copy_dir(&received().join("container-1"), &manifest);
    let mut bytes = std::fs::read(manifest.join("manifest.json")).unwrap();
    let at = bytes.windows(4).position(|w| w == b"2026").unwrap();
    bytes[at + 3] = b'7';
    std::fs::write(manifest.join("manifest.json"), bytes).unwrap();
    let outcome = import_at(&device, &manifest);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
    assert_eq!(outcome.exit, 1);
    // Predecessor missing: container-2 before container-1, then both in order.
    let outcome = import_at(&device, &received().join("container-2"));
    assert_eq!(outcome.code, Some(codes::IMPORT_PREDECESSOR_MISSING));
    assert_eq!(
        import_at(&device, &received().join("container-1")).decision,
        "accepted"
    );
    assert_eq!(
        import_at(&device, &received().join("container-2")).decision,
        "accepted"
    );
    // Nothing of a refused input is stored.
    let layout = Layout::new(device.data_dir());
    let stored = std::fs::read_dir(layout.store("x").parent().unwrap())
        .unwrap()
        .count();
    assert_eq!(stored, 2);
}

#[test]
fn zip_form_is_stored_as_the_zip_and_trailing_bytes_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    add_key(&device, &aw_org());
    let zip = tmp.path().join("c1.zip");
    zip_of(&received().join("container-1"), &zip);
    let mut trailing = std::fs::read(&zip).unwrap();
    trailing.extend_from_slice(b"trailing");
    let bad = tmp.path().join("c1-trailing.zip");
    std::fs::write(&bad, trailing).unwrap();
    let outcome = import_at(&device, &bad);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
    let outcome = import_at(&device, &zip);
    assert_eq!(outcome.decision, "accepted", "{}", outcome.message);
    let layout = Layout::new(device.data_dir());
    let stored = layout
        .store(outcome.import_id.as_deref().unwrap())
        .join("container.zip");
    assert_eq!(std::fs::read(stored).unwrap(), std::fs::read(&zip).unwrap());
}

#[test]
fn readable_entries_are_not_read_and_fifos_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    add_key(&device, &aw_org());
    let with_file = tmp.path().join("readable-file");
    copy_dir(&received().join("container-1"), &with_file);
    std::fs::write(
        with_file.join("readable"),
        b"personal text that must not be stored",
    )
    .unwrap();
    // A root `readable` that is a file: its content is neither read nor stored; the embedded
    // verifier then judges the container (here: invalid, E_CONTAINER_ENTRY) and it is refused.
    let outcome = import_at(&device, &with_file);
    assert_eq!(
        (outcome.decision, outcome.code),
        ("rejected", Some(codes::IMPORT_INVALID)),
        "{}",
        outcome.message
    );
    let layout = Layout::new(device.data_dir());
    let needle = b"personal text that must not be stored";
    for path in walk(device.data_dir()) {
        let bytes = std::fs::read(&path).unwrap_or_default();
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "{} holds readable content",
            path.display()
        );
    }
    assert_eq!(
        std::fs::read_dir(layout.store("x").parent().unwrap())
            .unwrap()
            .count(),
        0
    );
    let with_fifo = tmp.path().join("readable-fifo");
    copy_dir(&received().join("container-1"), &with_fifo);
    let path =
        std::ffi::CString::new(with_fifo.join("readable").as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let outcome = import_at(&device, &with_fifo);
    assert_eq!(
        (outcome.decision, outcome.code),
        ("rejected", Some(codes::IMPORT_INPUT_REFUSED)),
        "{}",
        outcome.message
    );
}

#[test]
fn oversized_input_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    let big = tmp.path().join("big.zip");
    let file = std::fs::File::create(&big).unwrap();
    file.set_len(kw_weave_intake::DEVICE_MAX_CONTAINER_BYTES + 1)
        .unwrap();
    let outcome = import_at(&device, &big);
    assert_eq!(
        (outcome.decision, outcome.code),
        ("rejected", Some(codes::IMPORT_TOO_LARGE)),
        "{}",
        outcome.message
    );
}

#[test]
fn new_chain_head_and_fork_are_accepted_and_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    add_key(&device, &aw_org());
    assert_eq!(
        import_at(&device, &received().join("container-1")).decision,
        "accepted"
    );
    assert_eq!(
        import_at(&device, &received().join("container-2")).decision,
        "accepted"
    );
    // Same origin, no previous: a new chain head.
    let head = tmp.path().join("new-head");
    aw_container(
        &head,
        &[grant("grant-new-head", "ticket-new-head", "5")],
        None,
        "2026-11-23T12:00:00.000Z",
    );
    let outcome = import_at(&device, &head);
    assert_eq!(
        (outcome.decision, outcome.exit),
        ("accepted", 0),
        "{}",
        outcome.message
    );
    assert_eq!(outcome.chain.as_deref(), Some("new chain head"));
    // A second successor of container-1: a fork, accepted with exit 4.
    let c1 = std::fs::read(received().join("container-1/manifest.json")).unwrap();
    let fork = tmp.path().join("fork");
    aw_container(
        &fork,
        &[grant("grant-fork", "ticket-fork", "5")],
        Some(&c1),
        "2026-11-23T13:00:00.000Z",
    );
    let outcome = import_at(&device, &fork);
    assert_eq!(
        (outcome.decision, outcome.exit),
        ("accepted", 4),
        "{}",
        outcome.message
    );
    assert_eq!(outcome.code, Some(codes::IMPORT_FORK));
    assert!(
        outcome.chain.as_deref().unwrap().starts_with("fork of "),
        "{:?}",
        outcome.chain
    );
}

fn try_derive(
    device: &mut Device,
    root: &Path,
    digest: &str,
) -> kw_weave_intake::Result<derive::Derived> {
    let out = root.join(format!("kw001-{}.json", &digest[7..19]));
    derive::derive(
        device,
        digest,
        &issuer_dir(root),
        &out,
        NOW,
        support::accepted(),
    )
}

#[test]
fn derive_grant_2_and_refuse_grant_1() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut device, _) = derive_device(tmp.path());
    let derived = try_derive(&mut device, tmp.path(), GRANT2).unwrap();
    assert_eq!(derived.issuer_wr_key_id, ISSUER_KEY_ID);
    let envelope: Value = serde_json::from_slice(&std::fs::read(&derived.out).unwrap()).unwrap();
    assert_eq!(
        envelope["capability"],
        json!({"ticket_ref": "ticket-c1bd0b619e5b697df66a28ee971362bc", "action": "RELEASE_RESOURCE",
               "resource_class": "FOOD", "unit": "RATION", "maximum_quantity": 80})
    );
    assert_eq!(envelope["source"]["system"], "axioweave");
    assert_eq!(envelope["source"]["record_digest"], GRANT2);
    assert_eq!(envelope["authority"]["authorization_digest"], GRANT2);
    assert_eq!(
        envelope["constraints"]["not_before"],
        "2026-11-20T00:00:00.000Z"
    );
    assert_eq!(
        envelope["constraints"]["expires_at"],
        "2026-12-20T00:00:00.000Z"
    );
    assert_eq!(
        envelope["envelope_id"],
        derive::envelope_id(GRANT2, issuer_dir(tmp.path()).identity_id())
    );
    assert_eq!(envelope["version"], "0.2.0");
    assert_eq!(envelope["source"]["assurance"], "CLASSICAL_ONLY");
    assert_eq!(
        envelope["authority"]["issuer_id"],
        derived.issuer_identity_id
    );
    assert_eq!(
        code_of(try_derive(&mut device, tmp.path(), GRANT2)),
        codes::DERIVE_ALREADY_DERIVED
    );
    assert_eq!(
        code_of(try_derive(&mut device, tmp.path(), GRANT1)),
        codes::DERIVE_REVOKED
    );
}

fn mutate(
    id: &str,
    ticket: &str,
    f: impl FnOnce(&mut Value),
    keys: &[&kw_crypto::weave::WrSecretKey],
) -> Value {
    let mut value = grant(id, ticket, "7");
    f(&mut value);
    resign(&mut value, keys);
    value
}

#[test]
fn derive_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let admin = key(AW_ADMIN1_LABEL);
    let org = key(AW_ORG_LABEL);
    let mut cases: Vec<(&str, Value, &str)> = Vec::new();
    // 2: organization-signed root grant; human + organization; human signed by another key.
    cases.push((
        "org-root",
        mutate(
            "g-org",
            "t-org",
            |v| v["actor"] = json!({"type": "organization", "key": AW_ORG_KEY_ID}),
            &[&org],
        ),
        codes::DERIVE_NOT_HUMAN_ROOT,
    ));
    cases.push((
        "two-sigs",
        mutate("g-two", "t-two", |_| {}, &[&admin, &org]),
        codes::DERIVE_NOT_HUMAN_ROOT,
    ));
    // 3: evidence kind claim against its valid target. Since Hyphaweave v1.0.1 (CHANGELOG "The
    // kind claims of the other reference members (section 6.3)", vector
    // `grant/evidence-kind-claim-mismatch`) H1 judges such a grant invalid with
    // `E_REF_KIND_MISMATCH`, so the container is refused at import and derivation check 3 is
    // never reached for it; the kind check itself is reached below (`evidence-other-kind`).
    let evidence_kind = mutate(
        "g-ek",
        "t-ek",
        |v| v["body"]["grant"]["evidence"]["kind"] = json!("axioweave.ticket-note"),
        &[&admin],
    );
    let dir = root.join("evidence-kind");
    aw_container(
        &dir,
        std::slice::from_ref(&evidence_kind),
        None,
        "2026-11-23T12:00:00.000Z",
    );
    let outcome = import_at(&device, &dir);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
    assert_eq!(
        outcome.code,
        Some(codes::IMPORT_INVALID),
        "{}",
        outcome.message
    );
    assert!(
        outcome.message.contains("E_REF_KIND_MISMATCH"),
        "{}",
        outcome.message
    );
    // 3: unresolved id, wrong digest.
    cases.push((
        "evidence-id",
        mutate(
            "g-ei",
            "t-ei",
            |v| v["body"]["grant"]["evidence"]["id"] = json!("evidence-unknown"),
            &[&admin],
        ),
        codes::DERIVE_EVIDENCE,
    ));
    cases.push((
        "evidence-digest",
        mutate(
            "g-ed",
            "t-ed",
            |v| {
                v["body"]["grant"]["evidence"]["digest"] =
                    json!(format!("sha256:{}", "0".repeat(64)))
            },
            &[&admin],
        ),
        codes::DERIVE_EVIDENCE,
    ));
    // 5: not yet valid, expired.
    cases.push((
        "not-yet",
        mutate(
            "g-ny",
            "t-ny",
            |v| v["body"]["grant"]["valid_from"] = json!("2026-11-26T00:00:00.000Z"),
            &[&admin],
        ),
        codes::DERIVE_WINDOW,
    ));
    cases.push((
        "expired",
        mutate(
            "g-ex",
            "t-ex",
            |v| v["body"]["grant"]["valid_until"] = json!("2026-11-24T00:00:00.000Z"),
            &[&admin],
        ),
        codes::DERIVE_WINDOW,
    ));
    cases.push((
        "open-ended",
        mutate(
            "g-oe",
            "t-oe",
            |v| v["body"]["grant"]["valid_until"] = Value::Null,
            &[&admin],
        ),
        codes::DERIVE_WINDOW,
    ));
    // 6: grantee is not the issuer key.
    cases.push((
        "grantee",
        mutate(
            "g-ge",
            "t-ge",
            |v| v["body"]["grant"]["grantee"]["key"] = json!(AW_NODE_KEY_ID),
            &[&admin],
        ),
        codes::DERIVE_GRANTEE,
    ));
    // 7: kinds, actions.
    cases.push((
        "kinds",
        mutate(
            "g-k",
            "t-k",
            |v| v["body"]["grant"]["kinds"] = json!(["koinoweave.receipt"]),
            &[&admin],
        ),
        codes::DERIVE_KINDS_ACTIONS,
    ));
    cases.push((
        "actions",
        mutate(
            "g-a",
            "t-a",
            |v| v["body"]["grant"]["actions"] = json!(["accept"]),
            &[&admin],
        ),
        codes::DERIVE_KINDS_ACTIONS,
    ));
    // 8: scope.
    for (name, scope) in [
        (
            "scope-missing",
            json!([
                "koinoweave.ticket_ref=t-sm",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION"
            ]),
        ),
        (
            "scope-unknown",
            json!([
                "koinoweave.ticket_ref=t-su",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=1",
                "koinoweave.price=1"
            ]),
        ),
        (
            "scope-zero",
            json!([
                "koinoweave.ticket_ref=t-sz",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=0"
            ]),
        ),
        (
            "scope-leading-zero",
            json!([
                "koinoweave.ticket_ref=t-sl",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=07"
            ]),
        ),
        (
            "scope-negative",
            json!([
                "koinoweave.ticket_ref=t-sn",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=-7"
            ]),
        ),
        (
            "scope-plus",
            json!([
                "koinoweave.ticket_ref=t-sp",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=+7"
            ]),
        ),
        (
            "scope-huge",
            json!([
                "koinoweave.ticket_ref=t-sh",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=1000000001"
            ]),
        ),
        (
            "scope-pattern",
            json!([
                "koinoweave.ticket_ref=t s",
                "koinoweave.resource_class=FOOD",
                "koinoweave.unit=RATION",
                "koinoweave.maximum_quantity=7"
            ]),
        ),
    ] {
        cases.push((
            name,
            mutate(
                &format!("g-{name}"),
                "unused",
                |v| v["body"]["grant"]["scope"] = scope,
                &[&admin],
            ),
            codes::DERIVE_SCOPE,
        ));
    }
    for (name, value, _) in &cases {
        import_crafted(&device, root, name, std::slice::from_ref(value));
    }
    for (name, value, want) in &cases {
        let result = try_derive(&mut device, root, &digest_of(value));
        let message = format!("{result:?}");
        assert_eq!(code_of(result), *want, "{name}: {message}");
    }
    // 3: the evidence reference resolves to a valid record in the same original, but of another
    // kind; only the kind check refuses it.
    let mut note = sample_value(EVIDENCE2);
    note["kind"] = json!("axioweave.ticket-note");
    note["id"] = json!("evidence-note");
    resign(&mut note, &[&key(AW_NODE_LABEL)]);
    let reference = json!({"origin": note["origin"], "id": "evidence-note",
                           "kind": "axioweave.ticket-note", "digest": digest_of(&note)});
    let other_kind = mutate(
        "g-eo",
        "t-eo",
        |v| v["body"]["grant"]["evidence"] = reference,
        &[&admin],
    );
    import_crafted(
        &device,
        root,
        "evidence-other-kind",
        &[note, other_kind.clone()],
    );
    let result = try_derive(&mut device, root, &digest_of(&other_kind));
    let message = format!("{result:?}");
    assert_eq!(code_of(result), codes::DERIVE_EVIDENCE, "{message}");
    assert!(message.contains("evidence kind must be"), "{message}");
    // 1: unknown digest, malformed digest.
    assert_eq!(
        code_of(try_derive(
            &mut device,
            root,
            &format!("sha256:{}", "1".repeat(64))
        )),
        codes::DERIVE_GRANT_UNKNOWN
    );
    assert_eq!(
        code_of(try_derive(
            &mut device,
            root,
            "grant-bf47e223436c2b5bfac6ed108e71dab3"
        )),
        codes::DERIVE_GRANT_UNKNOWN
    );
    // 4: a valid revocation with a future effective_at still refuses.
    let target = grant("g-future-revoked", "t-fr", "7");
    let mut revoke =
        sample_value("a9ed6665d08bd3a7923bc8fc0988a27d90a8361ac7a21b29061d7610467f4dad");
    revoke["id"] = json!("revocation-future");
    revoke["body"]["revoke"]["effective_at"] = json!("2026-12-10T00:00:00.000Z");
    revoke["body"]["revoke"]["revokes"] = json!({"origin": target["origin"], "id": target["id"], "kind": "weave.grant", "digest": digest_of(&target)});
    resign(&mut revoke, &[&admin]);
    import_crafted(
        &device,
        root,
        "future-revocation",
        &[target.clone(), revoke],
    );
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&target))),
        codes::DERIVE_REVOKED
    );
    // 11: two grant ids with one ticket.
    let a = grant("g-ticket-a", "t-shared", "7");
    let b = grant("g-ticket-b", "t-shared", "8");
    import_crafted(&device, root, "ticket-shared", &[a.clone(), b.clone()]);
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&a))),
        codes::DERIVE_TICKET_REUSED
    );
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&b))),
        codes::DERIVE_TICKET_REUSED
    );
    // 12: one id, two digests (in two originals).
    let x = grant("g-same-id", "t-same-1", "7");
    let y = grant("g-same-id", "t-same-2", "8");
    import_crafted(&device, root, "same-id-1", std::slice::from_ref(&x));
    import_crafted(&device, root, "same-id-2", std::slice::from_ref(&y));
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&x))),
        codes::DERIVE_ID_BYTES_DIFFER
    );
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&y))),
        codes::DERIVE_ID_BYTES_DIFFER
    );
    // The good control derives.
    let good = grant("g-good", "t-good", "9");
    import_crafted(&device, root, "good", std::slice::from_ref(&good));
    try_derive(&mut device, root, &digest_of(&good)).unwrap();
    // 10 / 11 after a derivation: a second derivation of the same grant.
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&good))),
        codes::DERIVE_ALREADY_DERIVED
    );
}

/// Check 2 for a delegated grant: an agent holding a transferable grant from admin-1 issues a
/// sub-grant to the issuer key. The original is valid under H1, but the sub-grant is not a human
/// root grant, so it is not derivable.
#[test]
fn delegated_sub_grant_is_not_a_human_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let admin = key(AW_ADMIN1_LABEL);
    let agent = key("axioweave j2 test agent key - public, test only");
    let agent_id = key_id(&agent);
    let mut declaration = sample_value(ADMIN1_DECLARATION);
    declaration["id"] = json!(format!("key-declared-{}", &agent_id["ed25519:".len()..]));
    declaration["actor"] = json!({"key": agent_id, "type": "agent"});
    declaration["body"]["key"] = json!(agent_id);
    declaration["body"]["key_type"] = json!("agent");
    declaration["body"]["owner"] = json!(AW_ADMIN1_KEY_ID);
    declaration["body"]["public_key"] = json!(public_key(&agent));
    resign(&mut declaration, &[&admin, &agent]);
    let mut parent = grant("g-parent", "t-sub", "7");
    parent["body"]["grant"]["grantee"]["key"] = json!(agent_id);
    parent["body"]["grant"]["kinds"] = json!(["weave.grant", "koinoweave.capability"]);
    parent["body"]["grant"]["actions"] = json!(["grant", "propose"]);
    parent["body"]["grant"]["transferable"] = json!(true);
    resign(&mut parent, &[&admin]);
    let mut sub = grant("g-sub", "t-sub", "7");
    sub["actor"] = json!({
        "type": "agent",
        "key": agent_id,
        "grant": {"digest": digest_of(&parent), "id": parent["id"], "kind": "weave.grant", "origin": parent["origin"]},
        "on_behalf_of": AW_ADMIN1_KEY_ID,
        "model": "example/model@1.2.3",
        "idempotency_key": "idem-sub-grant",
    });
    resign(&mut sub, &[&agent]);
    import_crafted(
        &device,
        root,
        "sub-grant",
        &[declaration, parent, sub.clone()],
    );
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&sub))),
        codes::DERIVE_NOT_HUMAN_ROOT
    );
}

#[test]
fn derive_refuses_tampered_originals_and_unregistered_issuers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // No issuer registered: the grantee check refuses.
    let mut bare = device(&root.join("bare"));
    add_key(&bare, &aw_org());
    for c in ["container-1", "container-2"] {
        assert_eq!(import_at(&bare, &received().join(c)).decision, "accepted");
    }
    copy_issuer(root);
    assert_eq!(
        code_of(try_derive(&mut bare, root, GRANT2)),
        codes::DERIVE_GRANTEE
    );
    // A stored original changed after import: re-verification now fails.
    let sub = root.join("tampered");
    std::fs::create_dir_all(&sub).unwrap();
    let (mut device, _) = derive_device(&sub);
    let layout = Layout::new(device.data_dir());
    let conn = device.storage().connection();
    let ids: Vec<String> = derive::accepted_imports_with(conn, GRANT2)
        .unwrap()
        .into_iter()
        .map(|r| r.import_id)
        .collect();
    for id in &ids {
        let file = layout
            .store(id)
            .join("records")
            .join(format!("{}.json", &GRANT2[7..]));
        let mut bytes = std::fs::read(&file).unwrap();
        let at = bytes.windows(2).position(|w| w == b"80").unwrap();
        bytes[at] = b'9';
        std::fs::write(&file, bytes).unwrap();
    }
    assert_eq!(
        code_of(try_derive(&mut device, &sub, GRANT2)),
        codes::DERIVE_NOT_VALID_NOW
    );
}

#[test]
fn removing_the_keyset_makes_derivation_unverifiable_now() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut device, _) = derive_device(tmp.path());
    let layout = Layout::new(device.data_dir());
    keyset::remove(&layout, AW_ORG_KEY_ID).unwrap();
    assert_eq!(
        code_of(try_derive(&mut device, tmp.path(), GRANT2)),
        codes::DERIVE_NOT_VALID_NOW
    );
}

/// `issuer init` in `root` with the WR key of the samples.
fn init_at(
    device: &mut Device,
    root: &Path,
    declaration: &str,
) -> kw_weave_intake::Result<issuer::IssuerReport> {
    issuer::init(
        device,
        &root.join("issuer"),
        SUITE,
        Some(&root.join("issuer.key")),
        &MemoryRecovery::default(),
        &registration(&root.join(declaration)),
        NOW,
    )
}

#[test]
fn issuer_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    // No owner yet.
    write_issuer_key(&root.join("issuer.key"));
    assert_eq!(
        code_of(init_at(&mut device, root, "d.json")),
        codes::ISSUER_REFUSED
    );
    let owner = owner_ready(&mut device, root);
    // A key file readable by others is refused.
    let loose = root.join("loose.key");
    std::fs::write(&loose, seed(KW_ISSUER_LABEL)).unwrap();
    std::fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert_eq!(code_of(issuer::load_key(&loose)), codes::ISSUER_KEY_FILE);
    // Nothing that exists is replaced.
    std::fs::write(root.join("issuer"), b"something else").unwrap();
    assert_eq!(
        code_of(init_at(&mut device, root, "d.json")),
        codes::ISSUER_REFUSED
    );
    std::fs::remove_file(root.join("issuer")).unwrap();
    std::fs::write(root.join("d.json"), b"something else").unwrap();
    assert_eq!(
        code_of(init_at(&mut device, root, "d.json")),
        codes::ISSUER_REFUSED
    );
    assert!(!root.join("issuer").exists());
    let init = init_at(&mut device, root, "issuer.declaration.json").unwrap();
    let declaration = root.join("issuer.declaration.json");
    assert_eq!(init.wr_key_id, ISSUER_KEY_ID);
    // Self-signed only: refused.
    let self_signed = std::fs::read(&declaration).unwrap();
    assert_eq!(
        code_of(issuer::ingest(&device, &self_signed, NOW)),
        codes::ISSUER_REFUSED
    );
    // cosign_program refuses device / human / organization declarations.
    let device_declaration = std::fs::read(
        device
            .data_dir()
            .join(kw_bridge_weave::DEVICE_DECLARATION_PATH),
    )
    .unwrap();
    assert!(kw_bridge_weave::owner::cosign_program(&owner, &device_declaration).is_err());
    assert!(
        kw_bridge_weave::owner::cosign_program(&owner, &sample_record(ADMIN1_DECLARATION)).is_err()
    );
    assert!(kw_bridge_weave::owner::cosign_program(&owner, &aw_org()).is_err());
    // The issuer declaration turned into a `human` one, self-signed by the declared key and owned
    // by this owner: everything but the class matches, so only the class check refuses it.
    let mut human: Value = serde_json::from_slice(&self_signed).unwrap();
    human["body"]["key_type"] = json!("human");
    human["actor"]["type"] = json!("human");
    resign(&mut human, &[&key(KW_ISSUER_LABEL)]);
    let mut human_bytes = aw_bytes(&human);
    human_bytes.push(b'\n');
    let Err(refused) = kw_bridge_weave::owner::cosign_program(&owner, &human_bytes) else {
        panic!("a human declaration is refused");
    };
    assert_eq!(refused.code(), codes::ISSUER_COSIGN_NOT_PROGRAM);
    assert!(
        refused.to_string().contains("must both be `program`"),
        "{refused}"
    );
    let cosigned = kw_bridge_weave::owner::cosign_program(&owner, &self_signed).unwrap();
    issuer::ingest(&device, &cosigned.bytes, NOW).unwrap();
    // Idempotent for the same bytes; a different declaration for the same key is refused.
    issuer::ingest(&device, &cosigned.bytes, NOW).unwrap();
    let other = issuer::declaration(
        &key(KW_ISSUER_LABEL),
        &key_id(&key(KW_OWNER_LABEL)),
        "2026-11-26T00:00:00.000Z",
    )
    .unwrap();
    let other = kw_bridge_weave::owner::cosign_program(&owner, &other).unwrap();
    assert_eq!(
        code_of(issuer::ingest(&device, &other.bytes, NOW)),
        codes::ISSUER_REFUSED
    );
    // The registration went through the KW-001 trust registry.
    assert!(
        device
            .list_trusted_issuers()
            .unwrap()
            .iter()
            .any(|t| t.identity_id == init.identity_id)
    );
}

#[test]
fn keyset_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    let layout = Layout::new(device.data_dir());
    layout.ensure().unwrap();
    assert!(matches!(
        keyset::add(&layout, &aw_org()).unwrap(),
        keyset::Added::Added { .. }
    ));
    assert!(matches!(
        keyset::add(&layout, &aw_org()).unwrap(),
        keyset::Added::AlreadyPresent { .. }
    ));
    // Same key id, different bytes.
    let mut other = serde_json::from_slice::<Value>(&aw_org()).unwrap();
    other["recorded_at"] = json!("2026-11-21T00:00:00.000Z");
    resign(&mut other, &[&key(AW_ORG_LABEL)]);
    assert_eq!(
        code_of(keyset::add(&layout, &aw_bytes(&other))),
        codes::KEYSET_CONFLICT
    );
    // Device class (node-1) refused.
    assert_eq!(
        code_of(keyset::add(&layout, &sample_record(NODE_DECLARATION))),
        codes::KEYSET_REFUSED
    );
    // Not a declaration.
    assert_eq!(
        code_of(keyset::add(&layout, &sample_record(EVIDENCE1))),
        codes::KEYSET_REFUSED
    );
    assert_eq!(
        code_of(keyset::remove(
            &layout,
            "ed25519:00000000000000000000000000000000"
        )),
        codes::KEYSET_UNKNOWN_KEY
    );
    assert_eq!(keyset::list(&layout).unwrap().len(), 1);
}

/// The KW-DALEK requirement: start from an empty database, export for the first time so that
/// the random source is reached (SysRng salts and opaque ids, a random owner key), and check
/// the product with the embedded verifier at the pinned commit (`HYPHAWEAVE_REV`).
#[test]
fn empty_db_first_export_reaches_the_random_source_and_verifies() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("empty"));
    add_key(&device, &aw_org());
    for c in ["container-1", "container-2", "container-3"] {
        assert_eq!(import_at(&device, &received().join(c)).decision, "accepted");
    }
    let ts = kw_bridge_weave::wr::ts_from_unix(NOW).unwrap();
    let init =
        kw_bridge_weave::owner::init_owner(&root.join("owner"), &root.join("owner.keyset"), &ts)
            .unwrap();
    kw_bridge_weave::owner::cosign_device(
        &root.join("owner"),
        device.data_dir(),
        &device,
        &ts,
        false,
    )
    .unwrap();
    write_issuer_key(&root.join("issuer.key"));
    init_at(&mut device, root, "d.json").unwrap();
    let cosigned = kw_bridge_weave::owner::cosign_program(
        &root.join("owner"),
        &std::fs::read(root.join("d.json")).unwrap(),
    )
    .unwrap();
    issuer::ingest(&device, &cosigned.bytes, NOW).unwrap();
    device.record_time_anchor("test", NOW, 0).unwrap();
    try_derive(&mut device, root, GRANT2).unwrap();
    let salts_before: i64 = device.storage().connection().query_row("SELECT (SELECT COUNT(*) FROM weave_record_salts) + (SELECT COUNT(*) FROM weave_record_opaque_ids)", [], |r| r.get(0)).unwrap_or(-1);
    let carried = kw_weave_intake::carry::carried(&device).unwrap();
    let out = root.join("first-export");
    kw_bridge_weave::export_container(
        &mut device,
        &out,
        &kw_bridge_weave::ExportOptions {
            carry_received: carried,
            ..Default::default()
        },
    )
    .unwrap();
    let salts_after: i64 = device.storage().connection().query_row("SELECT (SELECT COUNT(*) FROM weave_record_salts) + (SELECT COUNT(*) FROM weave_record_opaque_ids)", [], |r| r.get(0)).unwrap_or(-1);
    assert!(
        salts_after > salts_before.max(0),
        "the first export drew fresh salts ({salts_before} -> {salts_after})"
    );
    let mut keyset = vec![
        ("aw.json".to_owned(), aw_org()),
        (
            "kw.json".to_owned(),
            std::fs::read(init.keyset_path.join("owner-declaration.json")).unwrap(),
        ),
    ];
    keyset.sort();
    let report = hyphaweave_verify::verify_container(
        hyphaweave_verify::ContainerInput::Directory(out.clone()),
        &kw_weave_intake::keyset::options(&keyset, None),
    )
    .unwrap();
    assert_eq!(report.verdict, hyphaweave_verify::Verdict::Valid);
    let found = report
        .records
        .iter()
        .flat_map(|r| r.refs.iter())
        .filter(|r| r.rel == "derived_from")
        .map(|r| r.state.clone())
        .collect::<Vec<_>>();
    assert_eq!(found, vec!["found".to_owned()]);
}

// ---------------------------------------------------------------------------------------------
// FIX1 (J2b review): carrying, check 12 by file bytes, audit rows, issuer init.

fn export_with(
    device: &mut Device,
    out: &Path,
    carried: Vec<kw_bridge_weave::export::CarriedRecord>,
) -> Result<kw_bridge_weave::ExportSummary, kw_bridge_weave::WeaveError> {
    kw_bridge_weave::export_container(
        device,
        out,
        &kw_bridge_weave::ExportOptions {
            carry_received: carried,
            ..Default::default()
        },
    )
}

/// jia medium 1 (c4), library level: the carry list itself refuses two declarations of one
/// human key (KWW-1006, both digests named) before the exporter is reached.
#[test]
fn carry_list_refuses_two_declarations_of_one_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let d1 = human_declaration(AW_ADMIN2_LABEL, "2026-11-25T09:02:00.000Z");
    let d2 = human_declaration(AW_ADMIN2_LABEL, "2026-11-26T09:02:00.000Z");
    let g1 = grant_by(AW_ADMIN2_LABEL, "g-c4-1", "t-c4-1", "7");
    let g2 = grant_by(AW_ADMIN2_LABEL, "g-c4-2", "t-c4-2", "7");
    import_crafted_at(
        &device,
        root,
        "c4-1",
        &[d1.clone(), g1.clone()],
        "2026-11-25T12:00:00.000Z",
    );
    import_crafted_at(
        &device,
        root,
        "c4-2",
        &[d2.clone(), g2.clone()],
        "2026-11-26T12:00:00.000Z",
    );
    try_derive(&mut device, root, &digest_of(&g1)).unwrap();
    try_derive(&mut device, root, &digest_of(&g2)).unwrap();
    let error = kw_weave_intake::carry::carried(&device).unwrap_err();
    assert_eq!(error.code, codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(
        error.message.contains(&digest_of(&d1)) && error.message.contains(&digest_of(&d2)),
        "{error}"
    );
    eprintln!("carry list: {error}");
}

/// Narrow review medium 1, library level: the same human key declared twice under two
/// different record ids (so `(origin, id)` differs and only the `/body/key` lookup can see it)
/// is refused by the carry list with the one-key-one-declaration reason.
#[test]
fn carry_list_refuses_two_declarations_of_one_key_under_two_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let d1 = human_declaration(AW_ADMIN2_LABEL, "2026-11-25T09:02:00.000Z");
    let d2 = human_declaration_with_id(
        AW_ADMIN2_LABEL,
        "2026-11-26T09:02:00.000Z",
        "key-declared-second-copy",
    );
    let g1 = grant_by(AW_ADMIN2_LABEL, "g-c4-1", "t-c4-1", "7");
    let g2 = grant_by(AW_ADMIN2_LABEL, "g-c4-2", "t-c4-2", "7");
    import_crafted_at(
        &device,
        root,
        "c4-1",
        &[d1.clone(), g1.clone()],
        "2026-11-25T12:00:00.000Z",
    );
    import_crafted_at(
        &device,
        root,
        "c4-2",
        &[d2.clone(), g2.clone()],
        "2026-11-26T12:00:00.000Z",
    );
    try_derive(&mut device, root, &digest_of(&g1)).unwrap();
    try_derive(&mut device, root, &digest_of(&g2)).unwrap();
    let error = kw_weave_intake::carry::carried(&device).unwrap_err();
    assert_eq!(error.code, codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(
        error.message.contains("one key id, one declaration"),
        "{error}"
    );
    assert!(
        error.message.contains(&digest_of(&d1)) && error.message.contains(&digest_of(&d2)),
        "{error}"
    );
}

/// Narrow review medium 1, exporter level: two declarations of one key under two record ids,
/// handed to the exporter directly, are refused by the `/body/key` lookup (not the id lookup)
/// and nothing is written.
#[test]
fn exporter_refuses_two_declarations_of_one_key_under_two_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    device.record_time_anchor("test", NOW, 0).unwrap();
    let derived = try_derive(&mut device, root, GRANT2).unwrap();
    let carried = |value: &Value| kw_bridge_weave::export::CarriedRecord {
        digest: digest_of(value),
        bytes: aw_bytes(value),
        capability_digests: vec![derived.capability_digest.clone()],
    };
    let grant2 = sample_value(&GRANT2["sha256:".len()..]);
    let admin1 = sample_value(ADMIN1_DECLARATION);
    let other = human_declaration_with_id(
        AW_ADMIN1_LABEL,
        "2026-11-25T09:02:00.000Z",
        "key-declared-second-copy",
    );
    let out = root.join("x-two-ids");
    let error = export_with(
        &mut device,
        &out,
        vec![carried(&grant2), carried(&admin1), carried(&other)],
    )
    .unwrap_err();
    assert_eq!(error.code(), codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(
        error.to_string().contains("one key id, one declaration"),
        "{error}"
    );
    assert!(!out.exists());
}

/// jia medium 1, exporter level: handed two declarations of one key directly (bypassing the
/// carry list), the exporter refuses with KWW-1006 and writes nothing; the same record twice
/// with identical bytes is carried once.
#[test]
fn exporter_refuses_two_declarations_of_one_key_and_keeps_one_identical_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    device.record_time_anchor("test", NOW, 0).unwrap();
    let derived = try_derive(&mut device, root, GRANT2).unwrap();
    let carried = |value: &Value| kw_bridge_weave::export::CarriedRecord {
        digest: digest_of(value),
        bytes: aw_bytes(value),
        capability_digests: vec![derived.capability_digest.clone()],
    };
    let grant2 = sample_value(&GRANT2["sha256:".len()..]);
    let d1 = human_declaration(AW_ADMIN1_LABEL, "2026-11-25T09:02:00.000Z");
    let admin1 = sample_value(ADMIN1_DECLARATION);
    // Two declarations of admin-1 (the sample and one with another `recorded_at`).
    let out = root.join("x-two");
    let error = export_with(
        &mut device,
        &out,
        vec![carried(&grant2), carried(&admin1), carried(&d1)],
    )
    .unwrap_err();
    assert_eq!(error.code(), codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(
        error.to_string().contains(&digest_of(&d1))
            && error.to_string().contains(&digest_of(&admin1)),
        "{error}"
    );
    assert!(!out.exists());
    eprintln!("exporter: {error}");
    // The same declaration twice, identical bytes: carried once.
    let out = root.join("x-same");
    export_with(
        &mut device,
        &out,
        vec![carried(&grant2), carried(&admin1), carried(&admin1)],
    )
    .unwrap();
    let declared: Vec<String> = std::fs::read_dir(out.join("records"))
        .unwrap()
        .map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .filter_map(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(|v| v["kind"] == "weave.key.declared" && v["body"]["key"] == AW_ADMIN1_KEY_ID)
        .map(|v| v["recorded_at"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(declared, vec!["2026-11-20T09:02:00.000Z".to_owned()]);
}

/// jia medium (M2), exporter level: a carried record of any kind other than `weave.grant` or
/// `weave.key.declared` is refused (KWW-1006), as is a non-public one.
#[test]
fn exporter_refuses_other_kinds_and_non_public_records() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    device.record_time_anchor("test", NOW, 0).unwrap();
    let derived = try_derive(&mut device, root, GRANT2).unwrap();
    let carried = |bytes: Vec<u8>| {
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        kw_bridge_weave::export::CarriedRecord {
            digest: digest_of(&value),
            bytes,
            capability_digests: vec![derived.capability_digest.clone()],
        }
    };
    // The evidence record: kind `axioweave.ticket-handoff`.
    let out = root.join("x-kind");
    let error =
        export_with(&mut device, &out, vec![carried(sample_record(EVIDENCE2))]).unwrap_err();
    assert_eq!(error.code(), codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(error.to_string().contains("is never carried"), "{error}");
    assert!(!out.exists());
    // A personal grant.
    let mut personal = grant("g-personal", "t-personal", "7");
    personal["labels"] = json!({"sensitivity": "personal"});
    personal["salt"] = json!(kw_bridge_weave::wr::b64_encode(&[7u8; 16]));
    resign(&mut personal, &[&key(AW_ADMIN1_LABEL)]);
    let out = root.join("x-personal");
    let error = export_with(&mut device, &out, vec![carried(aw_bytes(&personal))]).unwrap_err();
    assert_eq!(error.code(), codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(error.to_string().contains("is not public"), "{error}");
    assert!(!out.exists());
}

/// jia medium 2 (c7x / c7y), library level: one grant id stored as a human single-signed and a
/// human + organization double-signed copy (same WR digest, other file bytes). Whatever the
/// order of arrival, the grant view flags it, derivation and carrying refuse with KWW-3013 /
/// KWW-1006, and the view is the same.
#[test]
fn check_12_compares_file_bytes_in_either_order() {
    let single = grant("g-c7", "t-c7", "7");
    let mut double = single.clone();
    resign(&mut double, &[&key(AW_ADMIN1_LABEL), &key(AW_ORG_LABEL)]);
    assert_eq!(digest_of(&single), digest_of(&double));
    assert_ne!(file_sha(&single), file_sha(&double));
    let mut seen = Vec::new();
    for (order, first, second) in [("c7x", &single, &double), ("c7y", &double, &single)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (mut device, _) = derive_device(root);
        import_crafted_at(
            &device,
            root,
            "first",
            std::slice::from_ref(first),
            "2026-11-23T12:00:00.000Z",
        );
        import_crafted_at(
            &device,
            root,
            "second",
            std::slice::from_ref(second),
            "2026-11-24T12:00:00.000Z",
        );
        let views = kw_weave_intake::grants::list(&device, NOW).unwrap();
        let view = views.iter().find(|v| v.id == "g-c7").unwrap();
        assert!(view.same_id_different_bytes, "{order}");
        assert!(!view.derivable, "{order}");
        let refusal = view.refusal.clone().unwrap();
        assert!(refusal.starts_with("[KWW-3013]"), "{order}: {refusal}");
        assert_eq!(
            code_of(try_derive(&mut device, root, &digest_of(&single))),
            codes::DERIVE_ID_BYTES_DIFFER,
            "{order}"
        );
        seen.push((view.same_id_different_bytes, view.derivable, refusal));
        eprintln!("{order}: flagged, refused");
    }
    assert_eq!(
        seen[0], seen[1],
        "the view does not depend on the order of arrival"
    );
}

/// jia medium 2, carry side: a grant derived before a second copy of its id arrived with other
/// bytes is no longer carried (KWW-1006).
#[test]
fn carry_refuses_a_grant_whose_id_has_other_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let single = grant("g-c7c", "t-c7c", "7");
    let mut double = single.clone();
    resign(&mut double, &[&key(AW_ADMIN1_LABEL), &key(AW_ORG_LABEL)]);
    import_crafted_at(
        &device,
        root,
        "first",
        std::slice::from_ref(&single),
        "2026-11-23T12:00:00.000Z",
    );
    try_derive(&mut device, root, &digest_of(&single)).unwrap();
    assert!(kw_weave_intake::carry::carried(&device).is_ok());
    import_crafted_at(
        &device,
        root,
        "second",
        &[double],
        "2026-11-24T12:00:00.000Z",
    );
    let error = kw_weave_intake::carry::carried(&device).unwrap_err();
    assert_eq!(error.code, codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(error.message.contains("different byte strings"), "{error}");
}

/// yi low 13: a refused import's audit row carries the report sha256 in its column, and the
/// report is stored under it.
#[test]
fn refused_import_audit_row_carries_the_report_sha256() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let device = device(&root.join("dev"));
    add_key(&device, &aw_org());
    let bad = root.join("bad");
    copy_dir(&received().join("container-1"), &bad);
    let record = bad.join("records").join(format!("{ORG_DECLARATION}.json"));
    let mut bytes = std::fs::read(&record).unwrap();
    let at = bytes.iter().position(|&b| b == b'Z').unwrap();
    bytes[at] = b'X';
    std::fs::write(&record, bytes).unwrap();
    let outcome = import_at(&device, &bad);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
    let sha = outcome
        .report_sha256
        .clone()
        .expect("refusal report sha256");
    let (decision, column): (String, Option<String>) = device
        .storage()
        .connection()
        .query_row(
            "SELECT decision, report_sha256 FROM weave_intake_audit WHERE action = 'import' \
             ORDER BY rowid DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(decision, "rejected");
    assert_eq!(column.as_deref(), Some(sha.as_str()));
    let layout = Layout::new(device.data_dir());
    assert!(layout.report(&sha["sha256:".len()..]).is_file());
}

/// yi low 4: keyset add and remove write audit rows carrying the declaration's fingerprint,
/// refusals included.
#[test]
fn keyset_changes_are_audited_with_their_fingerprint() {
    let tmp = tempfile::tempdir().unwrap();
    let device = device(&tmp.path().join("dev"));
    let layout = Layout::new(device.data_dir());
    layout.ensure().unwrap();
    let conn = device.storage().connection();
    let org = aw_org();
    let print = keyset::fingerprint(&org);
    keyset::add_audited(conn, &layout, &org, NOW).unwrap();
    keyset::add_audited(conn, &layout, &org, NOW).unwrap();
    assert_eq!(
        keyset::add_audited(
            conn,
            &layout,
            &sample_record(&GRANT2["sha256:".len()..]),
            NOW
        )
        .unwrap_err()
        .code,
        codes::KEYSET_REFUSED
    );
    let (file, removed) = keyset::remove_audited(conn, &layout, AW_ORG_KEY_ID, NOW).unwrap();
    assert_eq!(removed, print);
    assert!(file.ends_with(".json"));
    assert_eq!(
        keyset::remove_audited(conn, &layout, AW_ORG_KEY_ID, NOW)
            .unwrap_err()
            .code,
        codes::KEYSET_UNKNOWN_KEY
    );
    let mut statement = conn
        .prepare(
            "SELECT action, subject, decision, code, detail FROM weave_intake_audit \
             WHERE action LIKE 'keyset-%' ORDER BY rowid",
        )
        .unwrap();
    let rows: Vec<(String, String, String, Option<String>, String)> = statement
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let summary: Vec<(&str, &str, Option<&str>)> = rows
        .iter()
        .map(|(a, _, d, c, _)| (a.as_str(), d.as_str(), c.as_deref()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("keyset-add", "added", None),
            ("keyset-add", "already-present", None),
            ("keyset-add", "refused", Some(codes::KEYSET_REFUSED)),
            ("keyset-remove", "removed", None),
            ("keyset-remove", "refused", Some(codes::KEYSET_UNKNOWN_KEY)),
        ]
    );
    assert!(rows[0].4.starts_with(&print), "{:?}", rows[0]);
    assert_eq!(rows[1].4, print);
    assert!(rows[3].4.starts_with(&print), "{:?}", rows[3]);
    for at in [0, 1, 3, 4] {
        assert_eq!(rows[at].1, AW_ORG_KEY_ID, "{:?}", rows[at]);
    }
    assert!(rows[2].4.starts_with(&keyset::fingerprint(&sample_record(
        &GRANT2["sha256:".len()..]
    ))));
}

fn issuer_rows(device: &Device) -> i64 {
    device
        .storage()
        .connection()
        .query_row("SELECT count(*) FROM weave_issuer_keys", [], |r| r.get(0))
        .unwrap()
}

/// yi low 9: a registration that fails (here: a label the kernel refuses) leaves neither a row
/// nor a trust record nor a declaration, and `--adopt` finishes with a corrected label.
#[test]
fn issuer_init_leaves_no_row_when_registration_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    owner_ready(&mut device, root);
    let declaration = root.join("issuer.declaration.json");
    let long = "x".repeat(129);
    let error = issuer::init(
        &mut device,
        &root.join("issuer"),
        SUITE,
        None,
        &MemoryRecovery::default(),
        &issuer::Registration {
            label: &long,
            ..registration(&declaration)
        },
        NOW,
    )
    .unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED, "{error}");
    assert_eq!(issuer_rows(&device), 0);
    assert!(!declaration.exists());
    assert!(device.list_trusted_issuers().unwrap().is_empty());
    let report = issuer::adopt(
        &mut device,
        &root.join("issuer"),
        &registration(&declaration),
        NOW,
    )
    .unwrap();
    assert_eq!(report.declaration_path.as_deref(), Some(&*declaration));
    assert_eq!(issuer_rows(&device), 1);
}

/// yi low 9: an init that stopped before writing its declaration is finished by `--adopt`: the
/// declaration is byte-identical (the row's own time is reused, not the rerun's). A
/// registration revoked since is never re-created by such a rerun.
#[test]
fn issuer_adopt_finishes_but_never_re_registers_a_revoked_issuer() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    owner_ready(&mut device, root);
    write_issuer_key(&root.join("issuer.key"));
    init_at(&mut device, root, "issuer.declaration.json").unwrap();
    let declaration = root.join("issuer.declaration.json");
    let adopt = |device: &mut Device, now: i64| {
        issuer::adopt(
            device,
            &root.join("issuer"),
            &registration(&declaration),
            now,
        )
    };
    let first = std::fs::read(&declaration).unwrap();
    let files = tree(&root.join("issuer"));
    std::fs::remove_file(&declaration).unwrap();
    adopt(&mut device, NOW + 3600).unwrap();
    assert_eq!(std::fs::read(&declaration).unwrap(), first);
    assert_eq!(tree(&root.join("issuer")), files);
    assert_eq!(issuer_rows(&device), 1);
    assert_eq!(device.list_trusted_issuers().unwrap().len(), 1);
    std::fs::remove_file(&declaration).unwrap();
    let id = issuer_dir(root).identity_id().to_owned();
    device.revoke_trusted_issuer(&id, "test").unwrap();
    let error = adopt(&mut device, NOW + 7200).unwrap_err();
    assert_eq!(error.code, codes::ISSUER_REFUSED, "{error}");
    assert!(error.message.contains("KW-1210"), "{error}");
    let trusted = device.list_trusted_issuers().unwrap();
    assert_eq!(
        trusted[0].revoked_at_unix,
        Some(NOW),
        "the revocation stands"
    );
    assert!(!declaration.exists());
}

/// jia medium 1, exporter level: the same record handed over twice with identical bytes is
/// written once and listed once in the manifest.
#[test]
fn exporter_lists_an_identical_carried_copy_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    device.record_time_anchor("test", NOW, 0).unwrap();
    let derived = try_derive(&mut device, root, GRANT2).unwrap();
    let carried = |value: &Value| kw_bridge_weave::export::CarriedRecord {
        digest: digest_of(value),
        bytes: aw_bytes(value),
        capability_digests: vec![derived.capability_digest.clone()],
    };
    let grant2 = sample_value(&GRANT2["sha256:".len()..]);
    let admin1 = sample_value(ADMIN1_DECLARATION);
    let out = root.join("x-twice");
    let summary = export_with(
        &mut device,
        &out,
        vec![carried(&grant2), carried(&admin1), carried(&admin1)],
    )
    .unwrap();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let listed = manifest["records"].as_array().unwrap();
    let admin1_digest = digest_of(&admin1);
    assert_eq!(
        listed
            .iter()
            .filter(|r| r["digest"] == admin1_digest.as_str())
            .count(),
        1,
        "listed once in the manifest"
    );
    let files = std::fs::read_dir(out.join("records")).unwrap().count();
    assert_eq!(listed.len(), files, "one manifest entry per record file");
    assert_eq!(
        summary.records, files,
        "the summary counts each record once"
    );
}

/// jia medium 1 / carry 1006 list: one declaration digest stored in two originals with other
/// file bytes (the same human declaration, once with one more signature) is never carried; the
/// carry list refuses the whole export (KWW-1006).
#[test]
fn carry_refuses_a_declaration_stored_with_other_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let single = human_declaration(AW_ADMIN2_LABEL, "2026-11-25T09:02:00.000Z");
    let mut double = single.clone();
    // One more signature (admin-1, declared in the same container): same record digest, other
    // file bytes.
    resign(
        &mut double,
        &[
            &key(AW_ADMIN2_LABEL),
            &key(AW_ORG_LABEL),
            &key(AW_ADMIN1_LABEL),
        ],
    );
    assert_eq!(digest_of(&single), digest_of(&double));
    assert_ne!(aw_bytes(&single), aw_bytes(&double));
    let g1 = grant_by(AW_ADMIN2_LABEL, "g-db-1", "t-db-1", "7");
    let g2 = grant_by(AW_ADMIN2_LABEL, "g-db-2", "t-db-2", "7");
    import_crafted_at(
        &device,
        root,
        "db-1",
        &[single.clone(), g1.clone()],
        "2026-11-25T12:00:00.000Z",
    );
    import_crafted_at(
        &device,
        root,
        "db-2",
        &[sample_value(ADMIN1_DECLARATION), double.clone(), g2.clone()],
        "2026-11-26T12:00:00.000Z",
    );
    try_derive(&mut device, root, &digest_of(&g1)).unwrap();
    try_derive(&mut device, root, &digest_of(&g2)).unwrap();
    let error = kw_weave_intake::carry::carried(&device).unwrap_err();
    assert_eq!(error.code, codes::EXPORT_CARRY_REFUSED, "{error}");
    assert!(
        error
            .message
            .contains("two stored originals hold this record with different bytes"),
        "{error}"
    );
}

/// Put the container in `from` where the store keeps the original `import_id`.
fn replace_original(device: &Device, import_id: &str, from: &Path) {
    let stored = Layout::new(device.data_dir()).store(import_id);
    std::fs::remove_dir_all(&stored).unwrap();
    copy_dir(from, &stored);
}

/// The id of a stored original is its content. Another container is refused, valid or not.
#[test]
fn a_stored_original_is_not_exchanged_for_another_valid_container() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let grant = grant("g-swap", "t-swap", "7");
    import_crafted(&device, root, "first", std::slice::from_ref(&grant));
    let digest = digest_of(&grant);
    let ids: Vec<String> = derive::accepted_imports_with(device.storage().connection(), &digest)
        .unwrap()
        .into_iter()
        .map(|row| row.import_id)
        .collect();
    assert_eq!(ids.len(), 1);
    let other = root.join("other");
    aw_container(
        &other,
        std::slice::from_ref(&grant),
        None,
        "2026-11-23T13:00:00.000Z",
    );
    let original = root.join("original");
    copy_dir(&Layout::new(device.data_dir()).store(&ids[0]), &original);
    replace_original(&device, &ids[0], &other);
    let error = try_derive(&mut device, root, &digest).unwrap_err();
    assert_eq!(error.code, codes::DERIVE_NOT_VALID_NOW, "{error}");
    assert!(error.message.contains("no longer matches"), "{error}");
    replace_original(&device, &ids[0], &original);
    try_derive(&mut device, root, &digest).unwrap();
}

#[test]
fn promote_takes_only_the_pending_original_itself() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let device = device(&root.join("dev"));
    let conn = device.storage().connection();
    let promote = |id: &str| import::promote(conn, device.data_dir(), id, NOW, support::accepted());
    let container = |name: &str, at: &str| {
        aw_container(&root.join(name), &[], None, at);
        root.join(name)
    };
    let first = container("first", "2026-11-23T12:00:00.000Z");
    let other = container("other", "2026-11-23T13:00:00.000Z");
    let outcome = import_at(&device, &first);
    assert_eq!(outcome.decision, "pending", "{}", outcome.message);
    let id = outcome.import_id.unwrap();
    add_key(&device, &aw_org());
    replace_original(&device, &id, &other);
    let error = promote(&id).unwrap_err();
    assert_eq!(error.code, codes::PENDING_NOT_VALID, "{error}");
    assert!(error.message.contains("content address"), "{error}");
    replace_original(&device, &id, &first);
    assert_eq!(promote(&id).unwrap().decision, "accepted");
    // It is not pending any more.
    assert_eq!(code_of(promote(&id)), codes::PENDING_UNKNOWN);
}

/// The one who authorized is still trusted, the one who signed the manifest is not: the
/// container is not valid now, although the record in it is.
#[test]
fn derive_needs_a_container_that_is_valid_now() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let layout = Layout::new(device.data_dir());
    add_key(&device, &sample_record(ADMIN1_DECLARATION));
    keyset::remove(&layout, AW_ORG_KEY_ID).unwrap();
    let error = try_derive(&mut device, root, GRANT2).unwrap_err();
    assert_eq!(error.code, codes::DERIVE_NOT_VALID_NOW, "{error}");
    assert!(error.message.contains("and record valid"), "{error}");
}

/// The derivation remembers its ticket without the import that it came from.
#[test]
fn a_ticket_stays_used_when_only_its_derivation_is_left() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut device, _) = derive_device(root);
    let first = grant("g-first", "t-once", "7");
    import_crafted(&device, root, "first", std::slice::from_ref(&first));
    try_derive(&mut device, root, &digest_of(&first)).unwrap();
    device
        .storage()
        .connection()
        .execute(
            "DELETE FROM weave_import_records WHERE digest = ?1",
            [digest_of(&first)],
        )
        .unwrap();
    let second = grant("g-second", "t-once", "7");
    import_crafted(&device, root, "second", std::slice::from_ref(&second));
    assert_eq!(
        code_of(try_derive(&mut device, root, &digest_of(&second))),
        codes::DERIVE_TICKET_REUSED
    );
}

/// Pending means: valid once its own root declarations are trusted. A record by a key that
/// nobody declares stays unverifiable, so there is nothing to wait for.
#[test]
fn a_container_that_trust_would_not_make_valid_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let device = device(&root.join("dev"));
    let undeclared = grant_by(AW_ADMIN2_LABEL, "g-undeclared", "t-undeclared", "7");
    let dir = root.join("container");
    aw_container(&dir, &[undeclared], None, "2026-11-23T12:00:00.000Z");
    let outcome = import_at(&device, &dir);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
    assert_eq!(outcome.code, Some(codes::IMPORT_UNVERIFIABLE));
    assert!(outcome.message.contains("still"), "{}", outcome.message);
}
