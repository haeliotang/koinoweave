// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regenerates `fixtures/weave-record/j2/{koinoweave-keyset,export-carry,export-plain}` and
//! compares them byte for byte with the checked-in copies (ADR 0007, section "Samples").
//! `KW_J2_WRITE_FIXTURES=1` writes them instead.
//!
//! Everything random in a normal run is pinned here, through public APIs only, and only in
//! this test: the device identity (seeded from a public test label), the fixed clock, the
//! device declaration id, and the export salts and opaque ids (derived from their keys).
//! Every key is a public test key; no secret is written to the repository.

mod common;

use common::*;
use kw_bridge_weave::export::{ExportOptions, ExportScope, export_container};
use kw_bridge_weave::{record, wr};
use kw_kernel::{Device, FixedClock};
use kw_weave_intake::{carry, derive, import, issuer, keyset, store::Layout};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn uuid_v4_from(label: &str) -> String {
    let mut b: [u8; 16] = Sha256::digest(label.as_bytes())[..16].try_into().unwrap();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// A device directory whose identity is the public test device key (what `Device::open` would
/// otherwise draw at random), written through the storage API exactly as the kernel does.
fn seeded_device(dir: &Path) -> Device {
    std::fs::create_dir_all(dir).unwrap();
    {
        let keystore = kw_storage::Keystore::load_or_create(dir.join("keystore.key")).unwrap();
        let storage = kw_storage::Storage::open(dir.join("kw.db")).unwrap();
        let conn = storage.connection();
        let device_seed = seed(KW_DEVICE_LABEL);
        let public = ed25519_dalek::SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes();
        let device_id = uuid_v4_from("koinoweave j2 fixture device id - public, test only");
        let sealed = keystore
            .seal(&device_seed, b"kw-device-signing-key-v1")
            .unwrap();
        kw_storage::put_secret(conn, "device-signing-key", &sealed, NOW).unwrap();
        kw_storage::meta_set(conn, "device_id", &device_id).unwrap();
        kw_storage::meta_set(conn, "device_name", "koinod").unwrap();
        kw_storage::meta_set(conn, "device_key_id", &format!("device-{device_id}")).unwrap();
        let payload = format!(
            "{{\"device_id\":\"{device_id}\",\"device_name\":\"koinod\",\"device_key_id\":\"device-{device_id}\",\"device_public_key_hex\":\"{}\",\"created_at_unix\":{NOW}}}",
            hex::encode(public)
        );
        kw_storage::append_event(conn, "device_initialized", &payload, NOW).unwrap();
    }
    let device = Device::open_with_clock(dir, Arc::new(FixedClock::new(NOW))).unwrap();
    assert_eq!(
        device.local_public_key_bytes(),
        ed25519_dalek::SigningKey::from_bytes(&seed(KW_DEVICE_LABEL))
            .verifying_key()
            .to_bytes()
    );
    device
}

/// `cosign_device` draws a random declaration id; re-issue the same declaration with a fixed
/// id (same fields, both signatures redone).
fn pin_device_declaration(device: &Device) {
    let path = device
        .data_dir()
        .join(kw_bridge_weave::DEVICE_DECLARATION_PATH);
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let device_key_id = value["body"]["key"].as_str().unwrap().to_owned();
    let suffix = device_key_id.trim_start_matches("ed25519:").to_owned();
    let fixed = uuid_v4_from("koinoweave j2 fixture device declaration - public, test only");
    value["id"] = json!(format!("koinoweave-device-key-declared-{suffix}-{fixed}"));
    value.as_object_mut().unwrap().remove("sigs");
    let digest = wr::record_digest(&value).unwrap();
    let signature = device.sign_weave_record_digest(&digest).unwrap();
    record::append_signature(&mut value, &device_key_id, &signature).unwrap();
    let owner = key(KW_OWNER_LABEL);
    record::sign(&mut value, &key_id(&owner), &owner).unwrap();
    std::fs::write(&path, record::file_bytes(&value).unwrap()).unwrap();
}

/// Salts and opaque ids are random per record in a normal export. Learn which ones this export
/// needs from a scratch copy, then store values derived from their keys before the real export.
fn pin_salts_and_opaque_ids(dir: &Path, scratch: &Path, options: &ExportOptions) {
    copy_tree(dir, scratch);
    let keys = {
        let mut device = Device::open_with_clock(scratch, Arc::new(FixedClock::new(NOW))).unwrap();
        export_container(&mut device, &scratch.join("out"), options).unwrap();
        let conn = device.storage().connection();
        let mut keys = Vec::new();
        for (table, column) in [
            ("weave_record_salts", "salt"),
            ("weave_record_opaque_ids", "opaque_id"),
        ] {
            let mut statement = conn
                .prepare(&format!(
                    "SELECT origin_instance, record_kind, record_id FROM {table} ORDER BY 1, 2, 3"
                ))
                .unwrap();
            let rows: Vec<(String, String, String)> = statement
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            for row in rows {
                keys.push((column, row));
            }
        }
        keys
    };
    std::fs::remove_dir_all(scratch).unwrap();
    let mut device = Device::open_with_clock(dir, Arc::new(FixedClock::new(NOW))).unwrap();
    for (column, (origin, kind, id)) in keys {
        let label = format!("koinoweave j2 fixture {column}\n{origin}\n{kind}\n{id}");
        let raw: [u8; 16] = Sha256::digest(label.as_bytes())[..16].try_into().unwrap();
        if column == "salt" {
            device
                .weave_salt_put(&origin, &kind, &id, &wr::b64_encode(&raw))
                .unwrap();
        } else {
            device
                .weave_opaque_id_put(&origin, &kind, &id, &hex::encode(raw))
                .unwrap();
        }
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn files(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.push((name, std::fs::read(&path).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// One run: receive the J2a containers, set up owner and issuer, derive grant-2, then export
/// the ledger with and without `--carry-received`. Returns the generated directories.
fn generate(work: &Path) -> Vec<(&'static str, PathBuf)> {
    let ts = wr::ts_from_unix(NOW).unwrap();
    let dev = work.join("dev");
    let owner_dir = work.join("owner");
    let owner_keyset = work.join("koinoweave-keyset");
    {
        let mut device = seeded_device(&dev);
        let layout = Layout::new(device.data_dir());
        layout.ensure().unwrap();
        keyset::add(
            &layout,
            &std::fs::read(received().join("keyset/owner-declaration.json")).unwrap(),
        )
        .unwrap();
        for c in ["container-1", "container-2", "container-3"] {
            let outcome = import::import(
                device.storage().connection(),
                device.data_dir(),
                &received().join(c),
                NOW,
            )
            .unwrap();
            assert_eq!(outcome.decision, "accepted", "{c}");
        }
        write_owner(&owner_dir, &owner_keyset, &ts);
        kw_bridge_weave::owner::cosign_device(&owner_dir, device.data_dir(), &device, &ts, false)
            .unwrap();
        pin_device_declaration(&device);
        let key_path = work.join("issuer.key");
        write_issuer_key(&key_path);
        let declaration = work.join("issuer.declaration.json");
        issuer::init(
            &mut device,
            "kw-weave-issuer",
            &key_path,
            true,
            &declaration,
            NOW,
            None,
        )
        .unwrap();
        let cosigned = kw_bridge_weave::owner::cosign_program(
            &owner_dir,
            &std::fs::read(&declaration).unwrap(),
        )
        .unwrap();
        issuer::ingest(&device, &cosigned.bytes, NOW).unwrap();
        device.record_time_anchor("j2-fixture", NOW, 0).unwrap();
        let key = issuer::load_key(&key_path).unwrap();
        let derived = derive::derive(
            &mut device,
            GRANT2,
            &key,
            &work.join("kw001-grant-2.json"),
            NOW,
        )
        .unwrap();
        assert_eq!(derived.outcome.as_str(), "ADMITTED");
    }
    let plain = work.join("dev-plain");
    copy_tree(&dev, &plain);
    let carried = {
        let device = Device::open_with_clock(&dev, Arc::new(FixedClock::new(NOW))).unwrap();
        carry::carried(&device).unwrap()
    };
    let mut digests: Vec<&str> = carried.iter().map(|c| c.digest.as_str()).collect();
    digests.sort();
    let admin1 = format!("sha256:{ADMIN1_DECLARATION}");
    let mut want = vec![GRANT2, admin1.as_str()];
    want.sort();
    assert_eq!(
        digests, want,
        "grant-2 and the human declaration of its signer"
    );
    let carry_options = ExportOptions {
        scope: ExportScope::Ledger,
        carry_received: carried,
        ..ExportOptions::default()
    };
    let plain_options = ExportOptions {
        scope: ExportScope::Ledger,
        ..ExportOptions::default()
    };
    let mut out = vec![("koinoweave-keyset", owner_keyset)];
    for (name, dir, options) in [
        ("export-carry", &dev, &carry_options),
        ("export-plain", &plain, &plain_options),
    ] {
        pin_salts_and_opaque_ids(dir, &work.join(format!("{name}-scratch")), options);
        let mut device = Device::open_with_clock(dir, Arc::new(FixedClock::new(NOW))).unwrap();
        let target = work.join(name);
        export_container(&mut device, &target, options).unwrap();
        out.push((name, target));
    }
    out
}

#[test]
fn j2_samples_regenerate_byte_for_byte() {
    let tmp = tempfile::tempdir().unwrap();
    let first = generate(&tmp.path().join("a"));
    let second = generate(&tmp.path().join("b"));
    for ((name, a), (_, b)) in first.iter().zip(&second) {
        assert_eq!(files(a), files(b), "{name}: two runs differ");
    }
    let fixtures = repo().join("fixtures/weave-record/j2");
    if std::env::var("KW_J2_WRITE_FIXTURES").as_deref() == Ok("1") {
        for (name, dir) in &first {
            let target = fixtures.join(name);
            assert!(
                !target.exists(),
                "{} exists; remove it to rewrite",
                target.display()
            );
            copy_tree(dir, &target);
        }
        return;
    }
    for (name, dir) in &first {
        let generated = files(dir);
        let checked_in = files(&fixtures.join(name));
        assert_eq!(
            generated.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            checked_in.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            "{name}: file list"
        );
        for ((file, a), (_, b)) in generated.iter().zip(&checked_in) {
            assert!(
                a == b,
                "{name}/{file}: regenerated bytes differ from the repository copy"
            );
        }
    }
}

/// `fixtures/weave-record/j2/cli/`: an export made by the real `kw` binary (default build,
/// random device and owner keys, real clock, random salts), kept as a comparison for the
/// library-made samples above. It cannot be regenerated byte for byte; it is checked by
/// verdict and by the carried bytes: valid with its own owner key and the AW organization key,
/// `unverifiable` with its owner key alone, `derived_from` found, and grant-2 and the admin-1
/// declaration carried as the received files.
#[test]
fn cli_export_sample_verifies_and_carries_the_received_bytes() {
    let cli = repo().join("fixtures/weave-record/j2/cli");
    let export = cli.join("export-carry");
    let owner = std::fs::read(cli.join("koinoweave-keyset/owner-declaration.json")).unwrap();
    let aw = std::fs::read(received().join("keyset/owner-declaration.json")).unwrap();
    let judge = |keyset: Vec<(String, Vec<u8>)>| {
        hyphaweave_verify::verify_container(
            hyphaweave_verify::ContainerInput::Directory(export.clone()),
            &keyset::options(&keyset, None),
        )
        .unwrap()
    };
    let both = judge(vec![
        ("aw.json".to_owned(), aw),
        ("kw.json".to_owned(), owner.clone()),
    ]);
    assert_eq!(both.verdict, hyphaweave_verify::Verdict::Valid);
    let refs: Vec<String> = both
        .records
        .iter()
        .flat_map(|r| r.refs.iter())
        .filter(|r| r.rel == "derived_from")
        .map(|r| r.state.clone())
        .collect();
    assert_eq!(refs, vec!["found".to_owned()]);
    let alone = judge(vec![("kw.json".to_owned(), owner)]);
    assert_eq!(alone.verdict, hyphaweave_verify::Verdict::Unverifiable);
    for hex in [&GRANT2["sha256:".len()..], ADMIN1_DECLARATION] {
        let name = format!("{hex}.json");
        assert_eq!(
            std::fs::read(export.join("records").join(&name)).unwrap(),
            sample_record(hex),
            "{name}: carried bytes differ from the received file"
        );
    }
    let carried = std::fs::read_dir(export.join("records")).unwrap().count();
    assert_eq!(
        carried, 9,
        "device, owner, issuer declarations, capability, three ledger events, two carried originals"
    );
}
