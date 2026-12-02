// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! J2b intake through the library on file databases: the J2a samples, pending trust, refusals,
//! chains, and grant derivation (ADR 0007).

mod common;

use common::*;
use kw_kernel::{Device, FixedClock};
use kw_weave_intake::error::codes;
use kw_weave_intake::{derive, import, issuer, keyset, store::Layout};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

fn device(dir: &Path) -> Device {
    Device::open_with_clock(dir, Arc::new(FixedClock::new(NOW))).unwrap()
}

fn import_at(device: &Device, input: &Path) -> import::Outcome {
    import::import(device.storage().connection(), device.data_dir(), input, NOW).unwrap()
}

fn add_key(device: &Device, bytes: &[u8]) {
    let layout = Layout::new(device.data_dir());
    layout.ensure().unwrap();
    keyset::add(&layout, bytes).unwrap();
}

fn aw_org() -> Vec<u8> {
    std::fs::read(received().join("keyset/owner-declaration.json")).unwrap()
}

/// Owner, device co-signature, issuer init (test seed), co-sign, ingest.
fn setup_issuer(device: &mut Device, root: &Path) -> ed25519_dalek::SigningKey {
    let ts = kw_bridge_weave::wr::ts_from_unix(NOW).unwrap();
    let owner = root.join("owner");
    write_owner(&owner, &root.join("owner.keyset"), &ts);
    kw_bridge_weave::owner::cosign_device(&owner, device.data_dir(), device, &ts, false).unwrap();
    let key_path = root.join("issuer.key");
    write_issuer_key(&key_path);
    let declaration = root.join("issuer.declaration.json");
    issuer::init(
        device,
        "kw-weave-issuer",
        &key_path,
        true,
        &declaration,
        NOW,
        None,
    )
    .unwrap();
    let cosigned =
        kw_bridge_weave::owner::cosign_program(&owner, &std::fs::read(&declaration).unwrap())
            .unwrap();
    issuer::ingest(device, &cosigned.bytes, NOW).unwrap();
    issuer::load_key(&key_path).unwrap()
}

fn code_of<T: std::fmt::Debug>(result: kw_weave_intake::Result<T>) -> &'static str {
    match result {
        Ok(value) => panic!("expected a refusal, got {value:?}"),
        Err(error) => error.code,
    }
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
    );
    assert_eq!(code_of(still), codes::PENDING_NOT_VALID);
    add_key(&device, &aw_org());
    let promoted = import::promote(
        device.storage().connection(),
        device.data_dir(),
        &pending_id,
        NOW,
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

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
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

fn zip_of(dir: &Path, out: &Path) {
    // Stored (method 0) zip of a container directory, written by hand.
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    files.sort();
    let mut data = Vec::new();
    let mut central = Vec::new();
    for path in &files {
        let name = path
            .strip_prefix(dir)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let bytes = std::fs::read(path).unwrap();
        let crc = crc32(&bytes);
        let offset = data.len() as u32;
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        local.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        local.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        data.extend_from_slice(&local);
        data.extend_from_slice(&bytes);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        central.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = data.len() as u32;
    data.extend_from_slice(&central);
    data.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    data.extend_from_slice(&[0, 0, 0, 0]);
    data.extend_from_slice(&(files.len() as u16).to_le_bytes());
    data.extend_from_slice(&(files.len() as u16).to_le_bytes());
    data.extend_from_slice(&(central.len() as u32).to_le_bytes());
    data.extend_from_slice(&central_offset.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    std::fs::write(out, data).unwrap();
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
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

/// A device with the AW keyset, the J2a samples imported and the issuer ready.
fn derive_device(root: &Path) -> (Device, ed25519_dalek::SigningKey) {
    let mut device = device(&root.join("dev"));
    add_key(&device, &aw_org());
    for c in ["container-1", "container-2", "container-3"] {
        assert_eq!(import_at(&device, &received().join(c)).decision, "accepted");
    }
    let key = setup_issuer(&mut device, root);
    (device, key)
}

fn import_crafted(device: &Device, root: &Path, name: &str, records: &[Value]) {
    let dir = root.join(name);
    aw_container(&dir, records, None, "2026-11-23T12:00:00.000Z");
    let outcome = import_at(device, &dir);
    assert_eq!(outcome.decision, "accepted", "{name}: {}", outcome.message);
}

fn try_derive(
    device: &mut Device,
    root: &Path,
    digest: &str,
) -> kw_weave_intake::Result<derive::Derived> {
    let key = issuer::load_key(&root.join("issuer.key")).unwrap();
    let out = root.join(format!("kw001-{}.json", &digest[7..19]));
    derive::derive(device, digest, &key, &out, NOW)
}

#[test]
fn derive_grant_2_and_refuse_grant_1() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut device, _) = derive_device(tmp.path());
    let derived = try_derive(&mut device, tmp.path(), GRANT2).unwrap();
    assert_eq!(derived.issuer_key_id, ISSUER_KEY_ID);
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
        derive::envelope_id(GRANT2, ISSUER_KEY_ID)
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
    keys: &[&ed25519_dalek::SigningKey],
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
    // 3: evidence kind, unresolved id, wrong digest.
    cases.push((
        "evidence-kind",
        mutate(
            "g-ek",
            "t-ek",
            |v| v["body"]["grant"]["evidence"]["kind"] = json!("axioweave.ticket-note"),
            &[&admin],
        ),
        codes::DERIVE_EVIDENCE,
    ));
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
    use base64::Engine as _;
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
    declaration["body"]["public_key"] = json!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(agent.verifying_key().to_bytes())
    );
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
    write_issuer_key(&root.join("issuer.key"));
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

#[test]
fn issuer_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut device = device(&root.join("dev"));
    // No owner yet.
    write_issuer_key(&root.join("issuer.key"));
    let err = issuer::init(
        &mut device,
        "i",
        &root.join("issuer.key"),
        true,
        &root.join("d.json"),
        NOW,
        None,
    );
    assert_eq!(code_of(err), codes::ISSUER_REFUSED);
    let ts = kw_bridge_weave::wr::ts_from_unix(NOW).unwrap();
    let owner = root.join("owner");
    write_owner(&owner, &root.join("owner.keyset"), &ts);
    kw_bridge_weave::owner::cosign_device(&owner, device.data_dir(), &device, &ts, false).unwrap();
    // A key file readable by others is refused.
    let loose = root.join("loose.key");
    std::fs::write(&loose, seed(KW_ISSUER_LABEL)).unwrap();
    std::os::unix::fs::PermissionsExt::set_mode(
        &mut std::fs::metadata(&loose).unwrap().permissions(),
        0o644,
    );
    std::fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert_eq!(code_of(issuer::load_key(&loose)), codes::ISSUER_KEY_FILE);
    // A fresh key never replaces an existing file.
    let err = issuer::init(
        &mut device,
        "i",
        &root.join("issuer.key"),
        false,
        &root.join("d.json"),
        NOW,
        None,
    );
    assert_eq!(code_of(err), codes::ISSUER_KEY_FILE);
    let declaration = root.join("issuer.declaration.json");
    let init = issuer::init(
        &mut device,
        "kw-weave-issuer",
        &root.join("issuer.key"),
        true,
        &declaration,
        NOW,
        None,
    )
    .unwrap();
    assert_eq!(init.key_id, ISSUER_KEY_ID);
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
            .any(|t| t.key_id == ISSUER_KEY_ID)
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
/// the product with the embedded verifier at 61244db.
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
    issuer::init(
        &mut device,
        "kw-weave-issuer",
        &root.join("issuer.key"),
        true,
        &root.join("d.json"),
        NOW,
        None,
    )
    .unwrap();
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
