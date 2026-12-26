// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared test material for the J2b intake tests (also included by `kw-cli` tests).
//!
//! Every key here is public test material: its 32-byte seed is the SHA-256 of a label. The
//! Axioweave labels are those of the J2a samples (`received/` `expected.md`); the Koinoweave
//! labels are new and listed in `fixtures/weave-record/j2/expected.md`.

#![allow(dead_code)]

use kw_bridge_weave::{record, wr};
use kw_crypto::weave::WrSecretKey;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};

pub const AW_ORG_LABEL: &str = "axioweave j2 test organization owner key - public, test only";
pub const AW_NODE_LABEL: &str = "axioweave j2 test node key node-1 - public, test only";
pub const AW_ADMIN1_LABEL: &str = "axioweave j2 test human key admin-1 - public, test only";
pub const AW_ADMIN2_LABEL: &str = "axioweave j2 test human key admin-2 - public, test only";
pub const KW_ISSUER_LABEL: &str = "koinoweave j2 test capability issuer key - public, test only";
pub const KW_OWNER_LABEL: &str = "koinoweave j2 test organization owner key - public, test only";
pub const KW_DEVICE_LABEL: &str = "koinoweave j2 test device key - public, test only";

pub const GRANT1: &str = "sha256:ea2a23368f6e0a012a5ef2807c235f67479b653b463849eb99d6d09312152a1e";
pub const GRANT2: &str = "sha256:743fc9c53d594dbe52b6622c95e55b0824f1cfd5b7ddc04c7b58c1517d3dec17";
pub const GRANT1_ID: &str = "grant-580d3d008b8263d80c1c71f90973e10b";
pub const GRANT2_ID: &str = "grant-bf47e223436c2b5bfac6ed108e71dab3";
pub const ISSUER_KEY_ID: &str = "ed25519:517a91b1c1004142d347456628b3d83a";
pub const AW_ORG_KEY_ID: &str = "ed25519:ca4f5b8914429b7e2063014b3df5143e";
pub const AW_ADMIN1_KEY_ID: &str = "ed25519:ab17c0e3090e0934ca8565e04c5bad35";
pub const AW_NODE_KEY_ID: &str = "ed25519:fd07808ebcf8b54cefafd4256553ee2c";
/// Record files in the J2a samples (by digest hex).
pub const ORG_DECLARATION: &str =
    "c927dfa341cd37c28cac15669aee5db901f0035839f02e0de5bedec01120fc78";
pub const NODE_DECLARATION: &str =
    "ac0f1b5faf462bf1c08142bc9f4cd9d0482dbe7e897ba86fe29bc7dd5aebd880";
pub const ADMIN1_DECLARATION: &str =
    "bf6b464a1b0b9759a57438091a879ca40c56cf103c95334c9ec6e727de20a95e";
pub const EVIDENCE1: &str = "82ef65d297d4057bfca79a0584f476d326852d77ddf1347555c47bbd5a250504";
/// The evidence record grant-2 cites.
pub const EVIDENCE2: &str = "e1948fae78552905f51beed2ceb97129795a61fef0aec0e965e680bc7c981615";
/// 2026-11-25T00:00:00Z: inside both sample grant windows, after the revocation.
pub const NOW: i64 = 1_795_564_800;

pub fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

pub fn key(label: &str) -> WrSecretKey {
    WrSecretKey::from_secret_bytes(&seed(label)).unwrap()
}

pub fn key_id(key: &WrSecretKey) -> String {
    key.public_key().key_id().to_string()
}

/// The public key as declarations carry it.
pub fn public_key(key: &WrSecretKey) -> String {
    wr::b64_encode(key.public_key().as_bytes())
}

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

pub fn received() -> PathBuf {
    repo().join("fixtures/weave-record/j2/received")
}

pub fn sample_record(hex: &str) -> Vec<u8> {
    for c in ["container-1", "container-2", "container-3"] {
        if let Ok(bytes) = std::fs::read(
            received()
                .join(c)
                .join("records")
                .join(format!("{hex}.json")),
        ) {
            return bytes;
        }
    }
    panic!("no sample record {hex}");
}

pub fn sample_value(hex: &str) -> Value {
    serde_json::from_slice(&sample_record(hex)).unwrap()
}

/// Canonical record bytes as Axioweave writes them (no trailing newline).
pub fn aw_bytes(value: &Value) -> Vec<u8> {
    wr::canonical(value).unwrap().into_bytes()
}

pub fn digest_of(value: &Value) -> String {
    wr::record_digest(value).unwrap()
}

/// Strip the signatures and sign again with these keys.
pub fn resign(value: &mut Value, keys: &[&WrSecretKey]) {
    value.as_object_mut().unwrap().remove("sigs");
    for key in keys {
        record::sign(value, key).unwrap();
    }
}

/// A root grant like the sample grant-2, with its own id and ticket, signed by admin-1. Its
/// window runs from the sample's `valid_from` to 2099 (the sample's own window ends on
/// 2026-12-20), so a test that derives it through a build that reads the system clock does not
/// depend on the date it runs. Tests of the window itself set `valid_from` / `valid_until`.
pub fn grant(id: &str, ticket: &str, quantity: &str) -> Value {
    let mut value = sample_value(&GRANT2["sha256:".len()..]);
    value["id"] = json!(id);
    value["body"]["grant"]["valid_until"] = json!("2099-12-31T00:00:00.000Z");
    let scope = value["body"]["grant"]["scope"].as_array_mut().unwrap();
    for entry in scope.iter_mut() {
        let text = entry.as_str().unwrap().to_owned();
        if text.starts_with("koinoweave.ticket_ref=") {
            *entry = json!(format!("koinoweave.ticket_ref={ticket}"));
        } else if text.starts_with("koinoweave.maximum_quantity=") {
            *entry = json!(format!("koinoweave.maximum_quantity={quantity}"));
        }
    }
    resign(&mut value, &[&key(AW_ADMIN1_LABEL)]);
    value
}

/// Write an Axioweave-origin container (node-1 signs the manifest) holding the sample
/// declarations and evidence plus `extra` records. Returns the manifest bytes.
pub fn aw_container(
    out: &Path,
    extra: &[Value],
    previous: Option<&[u8]>,
    created_at: &str,
) -> Vec<u8> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for hex in [
        ORG_DECLARATION,
        NODE_DECLARATION,
        ADMIN1_DECLARATION,
        EVIDENCE1,
        EVIDENCE2,
    ] {
        files.push((format!("sha256:{hex}"), sample_record(hex)));
    }
    for value in extra {
        files.push((digest_of(value), aw_bytes(value)));
    }
    files.sort();
    files.dedup_by(|a, b| a.0 == b.0);
    write_container(out, &files, previous, created_at)
}

/// Write a container from (digest, bytes) records.
pub fn write_container(
    out: &Path,
    files: &[(String, Vec<u8>)],
    previous: Option<&[u8]>,
    created_at: &str,
) -> Vec<u8> {
    let origin = json!({"instance": AW_NODE_KEY_ID, "project": "axioweave"});
    write_container_of(origin, out, files, previous, created_at)
}

/// [`write_container`] that claims any origin; the AW node still signs it.
pub fn write_container_of(
    origin: Value,
    out: &Path,
    files: &[(String, Vec<u8>)],
    previous: Option<&[u8]>,
    created_at: &str,
) -> Vec<u8> {
    let entries: Vec<Value> = files
        .iter()
        .map(|(digest, bytes)| {
            let value: Value = serde_json::from_slice(bytes).unwrap();
            json!({"digest": digest, "id": value["id"], "kind": value["kind"]})
        })
        .collect();
    let manifest = json!({
        "created_at": created_at,
        "format": "weave-record/1",
        "level": "L0",
        "manifest_version": 1,
        "origin": origin,
        "previous_manifest": previous.map(|p| json!({"digest": wr::manifest_digest(p)})),
        "records": entries,
    });
    let manifest_bytes = wr::canonical(&manifest).unwrap().into_bytes();
    let digest = wr::manifest_digest(&manifest_bytes);
    let raw = hex::decode(&digest["sha256:".len()..]).unwrap();
    let signature = key(AW_NODE_LABEL)
        .sign_manifest(&raw.try_into().unwrap())
        .unwrap();
    let attestation = json!({
        "digest": digest,
        "format": "weave-record/1",
        "signatures": [{"alg": "ed25519", "key": AW_NODE_KEY_ID, "value": wr::b64_encode(&signature)}],
        "timestamps": [],
    });
    std::fs::create_dir_all(out.join("records")).unwrap();
    std::fs::create_dir_all(out.join("signatures")).unwrap();
    for (digest, bytes) in files {
        std::fs::write(
            out.join("records")
                .join(format!("{}.json", &digest["sha256:".len()..])),
            bytes,
        )
        .unwrap();
    }
    std::fs::write(out.join("manifest.json"), &manifest_bytes).unwrap();
    std::fs::write(
        out.join("signatures/manifest.sig.json"),
        wr::canonical(&attestation).unwrap(),
    )
    .unwrap();
    if let Some(previous) = previous {
        std::fs::create_dir_all(out.join("previous")).unwrap();
        std::fs::write(out.join("previous/manifest.json"), previous).unwrap();
    }
    manifest_bytes
}

/// Write the issuer test key (raw 32 bytes, 0600) for `issuer init --adopt-wr-key`.
pub fn write_issuer_key(path: &Path) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&seed(KW_ISSUER_LABEL)).unwrap();
}

/// A deterministic Koinoweave owner directory (`owner.key` + `owner.declaration.json`) and
/// keyset, as `weave owner init` writes them but from the public test seed.
pub fn write_owner(owner: &Path, keyset: &Path, recorded_at: &str) -> String {
    let key = key(KW_OWNER_LABEL);
    let id = key_id(&key);
    let mut declaration = record::build(&record::RecordSpec {
        kind: kw_bridge_weave::KIND_KEY_DECLARED.to_owned(),
        id: kw_bridge_weave::OWNER_DECLARATION_ID.to_owned(),
        origin_instance: id.clone(),
        actor_type: "organization".to_owned(),
        actor_key: id.clone(),
        stage: "accepted".to_owned(),
        recorded_at: recorded_at.to_owned(),
        occurred_at: None,
        body: json!({
            "algorithm": "ed25519",
            "key": id,
            "key_type": "organization",
            "public_key": public_key(&key),
        }),
        refs: Vec::new(),
        labels: Some(json!({"sensitivity": "public"})),
        salt: None,
    })
    .unwrap();
    record::sign(&mut declaration, &key).unwrap();
    let bytes = record::file_bytes(&declaration).unwrap();
    std::fs::create_dir_all(owner).unwrap();
    std::fs::create_dir_all(keyset).unwrap();
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(owner.join("owner.key"))
            .unwrap();
        file.write_all(&seed(KW_OWNER_LABEL)).unwrap();
    }
    std::fs::write(owner.join("owner.declaration.json"), &bytes).unwrap();
    std::fs::write(keyset.join("owner-declaration.json"), &bytes).unwrap();
    id
}

/// sha256 hex of every file under a directory, by relative path.
pub fn tree(root: &Path) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(
                    rel,
                    hex::encode(Sha256::digest(std::fs::read(&path).unwrap())),
                );
            }
        }
    }
    out
}

/// Stored (method 0) zip of a container directory, written by hand.
pub fn zip_of(dir: &Path, out: &Path) {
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

pub fn crc32(bytes: &[u8]) -> u32 {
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

/// A `human` key declaration like the sample admin-1 declaration, for the key of `label`,
/// recorded at `recorded_at`, signed by that key and co-signed by the AW organization owner.
/// Two calls that differ only in `recorded_at` give one key id two different declarations.
pub fn human_declaration(label: &str, recorded_at: &str) -> Value {
    let human = key(label);
    let id = key_id(&human);
    let mut value = sample_value(ADMIN1_DECLARATION);
    let suffix = id.strip_prefix("ed25519:").unwrap().to_owned();
    value["actor"]["key"] = json!(id);
    value["body"]["key"] = json!(id);
    value["body"]["public_key"] = json!(public_key(&human));
    value["id"] = json!(format!("key-declared-{suffix}"));
    value["origin"]["instance"] = json!(id);
    value["recorded_at"] = json!(recorded_at);
    resign(&mut value, &[&human, &key(AW_ORG_LABEL)]);
    value
}

/// [`human_declaration`] with another record id, re-signed: one key id, two declarations whose
/// `(origin, id)` differ, so only a lookup by `/body/key` can tell they are two of one key.
pub fn human_declaration_with_id(label: &str, recorded_at: &str, id: &str) -> Value {
    let mut value = human_declaration(label, recorded_at);
    value["id"] = json!(id);
    resign(&mut value, &[&key(label), &key(AW_ORG_LABEL)]);
    value
}

/// A root grant like [`grant`], signed by the human key of `label` instead of admin-1.
pub fn grant_by(label: &str, id: &str, ticket: &str, quantity: &str) -> Value {
    let human = key(label);
    let mut value = grant(id, ticket, quantity);
    value["actor"]["key"] = json!(key_id(&human));
    resign(&mut value, &[&human]);
    value
}

/// sha256 of the file a record value is written as (`sha256:<hex>`).
pub fn file_sha(value: &Value) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(aw_bytes(value))))
}
