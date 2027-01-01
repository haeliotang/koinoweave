// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw weave2` as an operator types it, and `kw weave export`, which writes nothing any more
//! (ADR 0015). What the commands decide is tested in `kw-weave-intake`.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;
mod support;

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Output;
use support::{ok, plain_command, s, text, weave2_identity};
use tempfile::TempDir;

fn device() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    support::copy_dir(support::DEVICE.path(), dir.path());
    dir
}

fn run(root: &Path, args: &[&str]) -> Output {
    plain_command(root, args).output().unwrap()
}

fn refused(root: &Path, args: &[&str], code: &str) {
    let out = run(root, args);
    assert_eq!(out.status.code(), Some(1), "kw {args:?}: {}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(code), "kw {args:?}: no {code} in {stderr}");
    assert!(!text(&out).contains(support::WEAVE2_PASSPHRASE));
}

/// The anchor that `kw weave2 identity show` prints for others.
fn anchor(root: &Path, dir: &str) -> Value {
    let shown = ok(root, &["weave2", "identity", "show", dir]);
    let line = shown.lines().find(|line| line.starts_with("anchor for"));
    serde_json::from_str(line.unwrap().split_once(": ").unwrap().1).unwrap()
}

#[test]
fn the_retired_version_is_not_written() {
    let dir = device();
    let root = dir.path();
    let out = root.join("out");
    for more in [
        &[][..],
        &["--new-chain"],
        &["--carry-received"],
        &["--scope", "receipts"],
    ] {
        let args = [&["weave", "export", "--out", s(&out)][..], more].concat();
        refused(root, &args, "[KWW-1008]");
        assert!(!out.exists());
    }
}

#[test]
fn an_export_is_accepted_by_another_device() {
    let (one, two) = (device(), device());
    let (one, two) = (one.path(), two.path());
    let own = weave2_identity(one, "own", "export");
    let out = one.join("out");
    let export = |out: &Path| {
        ok(
            one,
            &["weave2", "export", "--identity", &own, "--out", s(out)],
        )
    };
    export(&out);
    let policy = two.join("policy.json");
    let import = |out: &Path| run(two, &["weave2", "import", s(out), "--policy", s(&policy)]);

    fs::write(&policy, support::policy(&[])).unwrap();
    let refused = import(&out);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused).contains("[KWW-2002]"), "{}", text(&refused));

    fs::write(&policy, support::policy(&[anchor(one, &own)])).unwrap();
    let accepted = text(&import(&out));
    assert!(accepted.contains("decision: accepted"), "{accepted}");
    assert!(text(&import(&out)).contains("decision: duplicate"));
    let id = accepted
        .lines()
        .find_map(|line| line.strip_prefix("import id: "));
    let verified = ok(
        two,
        &["weave2", "verify", id.unwrap(), "--policy", s(&policy)],
    );
    assert!(verified.contains(": valid"), "{verified}");

    // The keys change; who trusts the identity needs no new policy.
    ok(one, &["weave2", "identity", "rotate", &own]);
    let next = one.join("next");
    assert!(export(&next).contains("previous manifest: sha384:"));
    let accepted = text(&import(&next));
    assert!(accepted.contains("chain: extends sha384:"), "{accepted}");

    // Each version has its own commands, and none tries the other.
    let old = run(
        two,
        &[
            "weave",
            "import",
            s(&next),
            kw_weave_intake::retired::OPTION,
        ],
    );
    assert!(text(&old).contains("decision: rejected"), "{}", text(&old));
    let old = common::received().join("container-1");
    assert!(text(&import(&old)).contains("decision: rejected"));
}

#[test]
fn a_lost_identity_is_recovered_and_ended() {
    let dir = device();
    let root = dir.path();
    let own = weave2_identity(root, "own", "export");
    let log = root.join("own.log");
    ok(
        root,
        &["weave2", "identity", "show", &own, "--log-out", s(&log)],
    );
    fs::rename(&own, root.join("lost")).unwrap();
    let passphrase = root.join("weave2.passphrase");
    let recovery = |file: &str| root.join(file).to_str().unwrap().to_owned();
    let (first, second) = (recovery("own.recovery"), recovery("second.recovery"));
    let recover = |more: &[&str]| {
        let args = [
            &[
                "weave2",
                "identity",
                "recover",
                &own,
                "--recovery",
                &first,
                "--log",
                s(&log),
                "--passphrase-file",
                s(&passphrase),
                "--recovery-out",
                &second,
                "--confirm",
            ][..],
            more,
        ]
        .concat();
        run(root, &args)
    };
    let out = recover(&["--reason", "key-compromise"]);
    assert!(
        !out.status.success() && text(&out).contains("--since"),
        "{}",
        text(&out)
    );
    let out = recover(&[
        "--reason",
        "key-compromise",
        "--since",
        "2026-01-01T00:00:00Z",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("(recovery)"), "{}", text(&out));
    let ended = ok(
        root,
        &[
            "weave2",
            "identity",
            "end",
            "--confirm",
            &own,
            "--recovery",
            &second,
            "--passphrase-file",
            s(&passphrase),
        ],
    );
    assert!(ended.contains("(deactivation)"), "{ended}");
    let out = root.join("out");
    refused(
        root,
        &["weave2", "export", "--identity", &own, "--out", s(&out)],
        "[KWW-3020]",
    );
    assert!(!out.exists());
}

#[test]
fn an_issuer_of_the_new_version_needs_no_declaration() {
    let dir = device();
    let root = dir.path();
    weave2_identity(root, "issuer-weave", "issuer");
    let report = ok(
        root,
        &[
            "weave2",
            "issuer",
            "init",
            "--out",
            s(&root.join("issuer")),
            "--label",
            "capabilities",
            "--suite",
            support::SUITE,
            "--recovery-out",
            s(&root.join("issuer.recovery")),
            "--passphrase-file",
            s(&root.join("passphrase")),
        ],
    );
    assert!(!report.contains("declaration"), "{report}");
    let policy = root.join("policy.json");
    fs::write(&policy, support::policy(&[])).unwrap();
    let grant = format!("sha384:{}", "0".repeat(96));
    let derive = |identity: &Path| {
        let out = root.join("kw001.json");
        let out = run(
            root,
            &[
                "weave2",
                "grant",
                "derive",
                "--grant",
                &grant,
                "--issuer-dir",
                s(&root.join("issuer")),
                "--identity",
                s(identity),
                "--policy",
                s(&policy),
                "--out",
                s(&out),
            ],
        );
        text(&out)
    };
    assert!(derive(&root.join("issuer-weave")).contains("[KWW-3001]"));
    fs::write(&policy, "{}").unwrap();
    assert!(derive(&root.join("issuer-weave")).contains("[KWW-2019]"));
}
