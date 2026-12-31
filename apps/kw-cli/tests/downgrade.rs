// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! No way back through the `kw` binary: artifacts and databases of 0.1 and weaker, unknown or
//! mixed suites are refused with stable codes, and nothing of them is stored.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;
mod support;

use common::repo;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use support::{SUITE, command, ok, s, text};
use tempfile::TempDir;

const POLICY: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn device() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    support::copy_dir(support::DEVICE.path(), dir.path());
    dir
}

/// Run a command that must fail with `code`.
fn refused(root: &Path, args: &[&str], code: &str) {
    let out = command(root, args).output().unwrap();
    let all = text(&out);
    assert_eq!(out.status.code(), Some(1), "kw {args:?}: {all}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("kw error: [{code}]")),
        "kw {args:?}: expected {code}: {all}"
    );
}

/// The ledger may say that something was refused, but there is no artifact.
fn nothing_stored(root: &Path) {
    for list in ["capability", "receipt"] {
        assert_eq!(ok(root, &[list, "list"]), "", "{list}");
    }
    ok(root, &["replay"]);
}

fn trust(root: &Path, id: &str, records: &Path) {
    ok(
        root,
        &[
            "trust",
            "add",
            "--identity-id",
            id,
            "--records",
            s(records),
            "--policy-digest",
            POLICY,
            "--accept-unestablished-provenance",
        ],
    );
}

#[test]
fn artifacts_of_0_1_are_refused() {
    let dir = device();
    let root = dir.path();
    let old = repo().join("fixtures/contract/positive");
    let mut count = 0;
    let mut receipts = Vec::new();
    for entry in std::fs::read_dir(&old).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if name.starts_with("capability") {
            refused(
                root,
                &["capability", "import", "--file", s(&path)],
                "KW-1003",
            );
            count += 1;
        } else {
            let bytes = std::fs::read(&path).unwrap();
            receipts.push(serde_json::from_slice::<Value>(&bytes).unwrap());
        }
    }
    assert!(count >= 4 && receipts.len() >= 5);

    let bundle = root.join("old-bundle.json");
    let old_bundle = json!({
        "format": "kw-receipt-bundle/1",
        "bundle_id": "0d9f5b2a-1c3e-4f5a-9b7c-2e4d6f8a0b1c",
        "exported_at_unix": 1_800_000_000,
        "device_key_id": "old",
        "capabilities": [],
        "receipts": receipts,
    });
    std::fs::write(&bundle, old_bundle.to_string()).unwrap();
    refused(
        root,
        &["receipt", "import", "--file", s(&bundle)],
        "KW-5007",
    );

    // The public keys and ids of 0.1 give no trust: an identity needs its records.
    let keys = repo().join("fixtures/contract/keys.json");
    refused(
        root,
        &[
            "trust",
            "add",
            "--identity-id",
            "test-issuer",
            "--records",
            s(&keys),
            "--policy-digest",
            POLICY,
        ],
        "KW-1001",
    );
    nothing_stored(root);
}

/// Every artifact of the corpus in which a suite, a version, a key or half of a signature was
/// exchanged, with the code the corpus gives.
#[test]
fn weaker_unknown_and_mixed_suites_are_refused() {
    let dir = device();
    let root = dir.path();
    let corpus = repo().join("fixtures/contract-0.2");
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(corpus.join("manifest.json")).unwrap()).unwrap();
    for name in ["issuer-a", "issuer-b", "limited"] {
        let records = corpus.join(format!("identities/{name}.json"));
        let file: Value = serde_json::from_slice(&std::fs::read(&records).unwrap()).unwrap();
        trust(root, file["identity_id"].as_str().unwrap(), &records);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    for fixture in manifest["fixtures"].as_array().unwrap() {
        let id = fixture["id"].as_str().unwrap();
        let exchanged = [
            "-suite-",
            "-half-",
            "-halves-",
            "-version-0",
            "cross-purpose",
        ]
        .iter()
        .any(|part| id.contains(part));
        if fixture["kind"] != "capability"
            || fixture["expected"] != "INVALID"
            || fixture["forbid"] != json!([])
            || fixture["usage"] != "New"
            || !exchanged
        {
            continue;
        }
        let code = fixture["error"].as_str().unwrap();
        let file = corpus.join(fixture["file"].as_str().unwrap());
        refused(root, &["capability", "import", "--file", s(&file)], code);
        seen.insert(code.to_owned());
        count += 1;
    }
    assert!(count >= 25, "{count}");
    for code in ["KW-1003", "KW-1005", "KW-8001", "KW-8004"] {
        assert!(seen.contains(code), "{code} not among {seen:?}");
    }
    nothing_stored(root);
}

#[test]
fn commands_accept_only_known_and_permitted_suites() {
    let dir = device();
    let root = dir.path();
    let passphrase = root.join("passphrase");
    let new = |name: &str| root.join(name).to_str().unwrap().to_owned();
    for (suite, code) in [
        ("Ed25519", "KW-8001"),
        ("ed25519", "KW-8001"),
        ("id-mldsa65-ed25519-sha512", "KW-8001"),
        ("ML-DSA-87", "KW-8001"),
        // Known, but for recovery keys only.
        ("SLH-DSA-SHA2-192s", "KW-8002"),
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_kw"))
            .args(["--data-dir", &new("other"), "init", "--suite", suite])
            .args(["--recovery-out", &new("other.recovery")])
            .args(["--passphrase-file", s(&passphrase)])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(text(&out).contains(&format!("[{code}]")), "{}", text(&out));
        assert!(!root.join("other/kw.db").exists(), "{suite}");
        assert!(!root.join("other.recovery").exists(), "{suite}");
        refused(
            root,
            &[
                "identity",
                "rotate",
                "--accept-until",
                "2100-01-01T00:00:00Z",
                "--suite",
                suite,
            ],
            code,
        );
    }

    // A capability by a suite that the operator forbade, and the device's own suite.
    let issuer = root.join("issuer");
    let made = ok(
        root,
        &["dev", "identity", "--out", s(&issuer), "--suite", SUITE],
    );
    let id = made
        .lines()
        .find_map(|line| line.strip_prefix("identity_id: "))
        .unwrap();
    trust(root, id, &issuer.join("identity.json"));
    let capability = root.join("capability.json");
    ok(
        root,
        &[
            "dev",
            "issue-capability",
            "--issuer",
            s(&issuer),
            "--policy-digest",
            POLICY,
            "--out",
            s(&capability),
        ],
    );
    let forbid = ["crypto-policy", "forbid", "--suite", SUITE, "--confirm"];
    let out = command(root, &forbid).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("kw warning: "), "{}", text(&out));
    refused(
        root,
        &["capability", "import", "--file", s(&capability)],
        "KW-8002",
    );
    refused(
        root,
        &["ledger", "checkpoint", "create", "--out", &new("cp")],
        "KW-8002",
    );
    assert!(ok(root, &forbid).contains("nothing changed"));
    // Recovery to a permitted suite is the only way on.
    refused(
        root,
        &[
            "identity",
            "rotate",
            "--accept-until",
            "2100-01-01T00:00:00Z",
            "--suite",
            "id-MLDSA87-ECDSA-P384-SHA512",
        ],
        "KW-8002",
    );
    let recovery: PathBuf = root.join("dev.recovery");
    ok(
        root,
        &[
            "identity",
            "recover",
            "--recovery-file",
            s(&recovery),
            "--passphrase-file",
            s(&passphrase),
            "--recovery-out",
            &new("dev.recovery-2"),
            "--reason",
            "algorithm-failure",
            "--suite",
            "id-MLDSA87-ECDSA-P384-SHA512",
            "--confirm",
        ],
    );
    ok(
        root,
        &["ledger", "checkpoint", "create", "--out", &new("cp")],
    );
    ok(root, &["replay"]);
}

#[test]
fn a_database_of_0_1_is_refused_and_left_alone() {
    let dir = device();
    let db = dir.path().join("dev/kw.db");
    ok(dir.path(), &["status"]);
    // The schema version, in the header of the file.
    let mut bytes = std::fs::read(&db).unwrap();
    bytes[60..64].copy_from_slice(&5u32.to_be_bytes());
    std::fs::write(&db, &bytes).unwrap();
    let new_recovery = dir.path().join("new.recovery");
    let passphrase = dir.path().join("passphrase");
    for args in [
        vec!["status"],
        vec!["stock", "list"],
        vec!["keystore", "rotate"],
        vec!["weave", "grants"],
    ] {
        refused(dir.path(), &args, "KW-4002");
    }
    let init = [
        "init",
        "--recovery-out",
        s(&new_recovery),
        "--passphrase-file",
        s(&passphrase),
    ];
    let out = command(dir.path(), &init).output().unwrap();
    assert!(!out.status.success(), "init replaces nothing");
    assert!(!new_recovery.exists());
    assert!(std::fs::read(&db).unwrap() == bytes, "the file changed");
}
