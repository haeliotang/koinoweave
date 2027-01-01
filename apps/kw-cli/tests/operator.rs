// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the operator of the `kw` binary can rely on: devices are only made on request, secrets
//! stay out of arguments and output, final steps need a flag, and issuer directories change
//! their keys.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;
mod support;

use common::{digest_of, grant, received};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;
use support::{PASSPHRASE, SUITE, command, ok, plain_command, s, text};
use tempfile::TempDir;

fn copy(from: &TempDir) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    support::copy_dir(from.path(), dir.path());
    dir
}

fn run(root: &Path, args: &[&str]) -> Output {
    command(root, args).output().unwrap()
}

/// The command fails, says `why` on stderr and shows no passphrase.
fn refused(root: &Path, args: &[&str], why: &str) {
    let out = run(root, args);
    assert_eq!(out.status.code(), Some(1), "kw {args:?}: {}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("kw "), "{stderr}");
    assert!(stderr.contains(why), "kw {args:?}: no `{why}` in {stderr}");
    assert!(!text(&out).contains(PASSPHRASE));
}

fn mode(path: &Path) -> u32 {
    path.metadata().unwrap().permissions().mode() & 0o777
}

fn field(output: &str, name: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no `{name}` in {output}"))
        .to_owned()
}

fn state(root: &Path) -> String {
    field(&ok(root, &["identity", "show"]), "state")
}

/// `kw identity recover` for the device or issuer in `root`.
fn recover<'a>(old: &'a str, new: &'a str, passphrase: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "identity",
        "recover",
        "--recovery-file",
        old,
        "--passphrase-file",
        passphrase,
        "--recovery-out",
        new,
        "--reason",
        "key-compromise",
        "--confirm",
    ];
    args.extend(more);
    args
}

#[test]
fn only_init_makes_a_device() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let policy = elsewhere.path().join("policy.json");
    fs::write(&policy, support::policy(&[])).unwrap();
    let root = dir.path();
    for args in [
        "status",
        "identity show",
        "identity export --out x",
        "identity rotate --accept-until 2100-01-01T00:00:00Z",
        "keystore rotate-kek",
        "crypto-policy show",
        "ledger checkpoint list",
        "trust list",
        "peer list",
        "time show",
        "stock list",
        "capability list",
        "capability recheck",
        "delivery list",
        "receipt list",
        "reconcile",
        "replay",
        "audit",
        "weave grants",
        "weave keyset list",
        "weave pending list",
        "weave2 grants",
        "weave2 verify x",
        "weave2 import x",
    ] {
        let mut args: Vec<&str> = args.split(' ').collect();
        // These read the policy first.
        if args[0] == "weave2" {
            args.extend(["--policy", s(&policy)]);
        }
        refused(root, &args, "[KW-6004]");
        assert_eq!(fs::read_dir(root).unwrap().count(), 0, "kw {args:?}");
    }
}

#[test]
fn init_keeps_secrets_private_and_replaces_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    support::write_passphrase(root);
    let passphrase = root.join("passphrase");
    let recovery = root.join("recovery");
    let init = |passphrase: &Path, recovery: &Path| {
        [
            "init",
            "--suite",
            SUITE,
            "--passphrase-file",
            s(passphrase),
            "--recovery-out",
            s(recovery),
        ]
        .map(str::to_owned)
    };
    fn refs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    // Standard input is no terminal here.
    refused(
        root,
        &["init", "--recovery-out", s(&recovery)],
        "--passphrase-file",
    );
    let short = root.join("short");
    kw_storage::files::write_new(&short, b"too short\n").unwrap();
    refused(root, &refs(&init(&short, &recovery)), "12 characters");
    let open = root.join("open");
    fs::write(&open, PASSPHRASE).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
    refused(root, &refs(&init(&open, &recovery)), "[KW-4003]");
    fs::write(&recovery, "older file").unwrap();
    refused(root, &refs(&init(&passphrase, &recovery)), "exists already");
    assert_eq!(fs::read(&recovery).unwrap(), b"older file");
    fs::remove_file(&recovery).unwrap();
    assert!(!root.join("dev").exists());
    // No passphrase as an argument.
    let out = run(
        root,
        &["init", "--recovery-out", s(&recovery), "--passphrase", "x"],
    );
    assert_eq!(out.status.code(), Some(2));

    let out = run(root, &refs(&init(&passphrase, &recovery)));
    assert!(out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains(PASSPHRASE));
    assert_eq!(mode(&root.join("dev")), 0o700);
    assert_eq!(mode(&recovery), 0o600);
    let mut files = 0;
    for entry in fs::read_dir(root.join("dev")).unwrap() {
        let path = entry.unwrap().path();
        assert_eq!(mode(&path), 0o600, "{}", path.display());
        let bytes = fs::read(&path).unwrap();
        let found = bytes
            .windows(PASSPHRASE.len())
            .any(|window| window == PASSPHRASE.as_bytes());
        assert!(!found, "{}", path.display());
        files += 1;
    }
    assert!(files >= 2);

    let before = ok(root, &["identity", "show"]);
    let second = root.join("recovery-2");
    let out = run(root, &refs(&init(&passphrase, &second)));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(!second.exists());
    assert_eq!(ok(root, &["identity", "show"]), before);
}

#[test]
fn outputs_are_private_and_replaced_as_a_whole() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let out = root.join("records.json");
    fs::write(&out, "x".repeat(1 << 20)).unwrap();
    fs::set_permissions(&out, fs::Permissions::from_mode(0o644)).unwrap();
    ok(root, &["identity", "export", "--out", s(&out)]);
    assert_eq!(mode(&out), 0o600);
    let id = field(&ok(root, &["identity", "show"]), "identity_id");
    let file: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(file["identity_id"], id.as_str());
    let bad = root.join("missing/records.json");
    refused(root, &["identity", "export", "--out", s(&bad)], "[KW-4001]");
    // An input is not read without a limit.
    let big = root.join("big.json");
    fs::write(&big, vec![b' '; (1 << 20) + 1]).unwrap();
    refused(root, &["receipt", "import", "--file", s(&big)], "[KW-1001]");
    refused(
        root,
        &["capability", "import", "--file", s(&big)],
        "[KW-1001]",
    );
}

#[test]
fn final_steps_need_an_explicit_flag() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let path = |name: &str| s(&root.join(name)).to_owned();
    let (old, new, pass, out) = (
        path("dev.recovery"),
        path("new.recovery"),
        path("passphrase"),
        path("records.json"),
    );
    let mut without = recover(&old, &new, &pass, &[]);
    without.retain(|arg| *arg != "--confirm");
    let revoke = |authority| {
        vec![
            "identity",
            "revoke",
            "--authority",
            authority,
            "--recovery-file",
            &old,
            "--passphrase-file",
            &pass,
            "--reason",
            "ceased",
            "--out",
            &out,
        ]
    };
    for args in [
        without,
        revoke("recovery"),
        revoke("operational"),
        vec!["crypto-policy", "forbid", "--suite", SUITE],
    ] {
        let result = run(root, &args);
        assert_eq!(result.status.code(), Some(2), "{}", text(&result));
        assert!(text(&result).contains("--confirm"), "{}", text(&result));
    }
    for args in [
        vec!["trust", "revoke", "--identity-id", "x"],
        vec!["peer", "revoke", "--identity-id", "x"],
    ] {
        let result = run(root, &args);
        assert_eq!(result.status.code(), Some(2), "{}", text(&result));
        assert!(text(&result).contains("--reason"), "{}", text(&result));
    }
    assert!(!root.join("new.recovery").exists() && !root.join("records.json").exists());
    assert_eq!(state(root), "ACTIVE");
}

#[test]
fn an_identity_moves_to_a_new_directory_and_ends() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let path = |name: &str| s(&root.join(name)).to_owned();
    let (first, second, pass) = (path("dev.recovery"), path("second"), path("passphrase"));
    let wrong = root.join("wrong");
    kw_storage::files::write_new(&wrong, b"another passphrase").unwrap();
    refused(root, &recover(&first, &second, s(&wrong), &[]), "[KW-4004]");
    refused(root, &recover(&first, &first, &pass, &[]), "exists already");
    // Not over a device that is there.
    refused(
        root,
        &recover(&first, &second, &pass, &["--new-device"]),
        "[KW-6001]",
    );
    assert!(!root.join("second").exists());
    let id = field(&ok(root, &["identity", "show"]), "identity_id");

    let lost = root.join("lost");
    fs::rename(root.join("dev"), &lost).unwrap();
    let new_pass = root.join("new-passphrase");
    kw_storage::files::write_new(&new_pass, b"quite another passphrase\n").unwrap();
    let out = run(
        root,
        &recover(
            &first,
            &second,
            &pass,
            &[
                "--new-device",
                "--new-recovery-key",
                "--new-passphrase-file",
                s(&new_pass),
            ],
        ),
    );
    assert!(out.status.success(), "{}", text(&out));
    let warning = String::from_utf8_lossy(&out.stderr);
    for told in [
        "the replaced recovery key keeps some of its power",
        "Restrictions of the old device are not carried over",
    ] {
        assert!(warning.contains(told), "{warning}");
    }
    assert!(
        warning.contains(kw_kernel::UNKNOWN_USE_WARNING),
        "{warning}"
    );
    assert_eq!(field(&text(&out), "identity_id"), id);
    ok(root, &["replay"]);

    // The end of the identity needs no device, and holds for every device that knows it.
    let records = path("revoked.json");
    let nowhere = root.join("nowhere");
    fs::create_dir(&nowhere).unwrap();
    let third = path("second");
    let revoke = [
        "identity",
        "revoke",
        "--authority",
        "recovery",
        "--recovery-file",
        &third,
        "--passphrase-file",
        s(&new_pass),
        "--reason",
        "ceased",
        "--out",
        &records,
        "--confirm",
    ];
    let said = ok(&nowhere, &revoke);
    assert!(said.contains("not imported"), "{said}");
    assert_eq!(fs::read_dir(&nowhere).unwrap().count(), 0);
    assert_eq!(state(root), "ACTIVE", "until it hears of it");
    ok(root, &["identity", "import", "--records", &records]);
    assert_eq!(state(root), "REVOKED");
    refused(
        root,
        &["ledger", "checkpoint", "create", "--out", &path("cp")],
        "[KW-8012]",
    );
    refused(
        root,
        &recover(&third, &path("fourth"), s(&new_pass), &[]),
        "[KW-",
    );
    ok(root, &["replay"]);
}

#[test]
fn a_stopped_identity_resumes_only_by_recovery() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let path = |name: &str| s(&root.join(name)).to_owned();
    let records = path("stopped.json");
    let said = ok(
        root,
        &[
            "identity",
            "revoke",
            "--authority",
            "operational",
            "--reason",
            "device-loss",
            "--out",
            &records,
            "--confirm",
        ],
    );
    assert!(said.contains("STOPPED"), "{said}");
    assert!(root.join("stopped.json").is_file());
    assert_eq!(state(root), "STOPPED");
    refused(
        root,
        &["ledger", "checkpoint", "create", "--out", &path("cp")],
        "[KW-8012]",
    );
    let (old, new, pass) = (path("dev.recovery"), path("new"), path("passphrase"));
    ok(root, &recover(&old, &new, &pass, &[]));
    assert_eq!(state(root), "ACTIVE");
    ok(
        root,
        &["ledger", "checkpoint", "create", "--out", &path("cp")],
    );
    ok(root, &["replay"]);
}

#[test]
fn the_key_encryption_key_is_replaced() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let keys = || {
        let mut names: Vec<_> = fs::read_dir(root.join("dev"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("keystore-"))
            .collect();
        names.sort();
        names
    };
    let before = keys();
    let shown = ok(root, &["identity", "show"]);
    ok(root, &["keystore", "rotate-kek"]);
    let after = keys();
    assert_eq!((before.len(), after.len()), (1, 1));
    assert_ne!(before, after);
    ok(root, &["keystore", "rotate"]);
    assert_ne!(after, keys());
    assert_eq!(ok(root, &["identity", "show"]), shown);
    ok(root, &["time", "anchor", "--at", "2027-01-01T00:00:00Z"]);
    ok(root, &["replay"]);
}

fn import_grant(root: &Path, name: &str) -> String {
    let value = grant(&format!("g-{name}"), &format!("t-{name}"), "7");
    let container = root.join(name);
    let records = std::slice::from_ref(&value);
    common::aw_container(&container, records, None, "2026-11-23T12:00:00.000Z");
    ok(root, &["weave", "import", s(&container)]);
    digest_of(&value)
}

fn derive(root: &Path, grant: &str, out: &str) -> Output {
    run(
        root,
        &[
            "weave",
            "grant",
            "derive",
            "--grant",
            grant,
            "--issuer-dir",
            s(&root.join("issuer")),
            "--out",
            s(&root.join(out)),
        ],
    )
}

#[test]
fn an_issuer_directory_rotates_and_recovers() {
    let dir = copy(&support::READY);
    let root = dir.path();
    let issuer = root.join("issuer");
    let (one, two) = (import_grant(root, "one"), import_grant(root, "two"));
    let rotated = ok(
        root,
        &[
            "identity",
            "rotate",
            "--accept-until",
            "2100-01-01T00:00:00Z",
            "--issuer-dir",
            s(&issuer),
        ],
    );
    assert_eq!(field(&rotated, "key_epoch"), "1");
    let out = derive(root, &one, "one.json");
    assert!(out.status.success(), "{}", text(&out));

    assert!(rotated.contains("kw identity export --identity-id"));

    // A new WR key needs the owner again; the sample grants name the old one.
    let path = |name: &str| s(&root.join(name)).to_owned();
    let (old, new, pass) = (
        path("issuer.recovery"),
        path("issuer.recovery-2"),
        path("passphrase"),
    );
    // The declaration of `init` is still at the default place and stays there.
    let first = fs::read(root.join("issuer.declaration.json")).unwrap();
    let declaration = path("issuer.declaration-65536.json");
    let more = ["--issuer-dir", s(&issuer)];
    let recovered = ok(root, &recover(&old, &new, &pass, &more));
    assert_eq!(field(&recovered, "key_epoch"), "65536");
    assert_ne!(field(&rotated, "wr_key_id"), field(&recovered, "wr_key_id"));
    assert_eq!(field(&recovered, "self-signed declaration"), declaration);
    assert_eq!(
        fs::read(root.join("issuer.declaration.json")).unwrap(),
        first
    );
    for next in ["identity export --identity-id", "Destroy the old recovery"] {
        assert!(recovered.contains(next), "{recovered}");
    }
    assert_eq!(mode(&root.join("issuer.recovery-2")), 0o600);
    let out = derive(root, &two, "two.json");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("[KWW-3007]"), "{}", text(&out));
    assert!(!root.join("two.json").exists());
    ok(root, &["replay"]);
}

/// The sidecar beside a container binds its key to an identity; without it nothing changes but
/// that line.
#[test]
fn an_import_states_whether_the_key_is_bound_to_an_identity() {
    // An identity of its own, not the one of the prepared device.
    let sender = tempfile::tempdir().unwrap();
    support::init(sender.path());
    support::owner_ready(sender.path());
    let export = sender.path().join("export");
    let made = support::retired_export(sender.path(), &export, false);
    assert!(made.status.success(), "{}", text(&made));
    let sidecar = kw_bridge_weave::sidecar::path_of(&export);
    let sidecar = s(&sidecar);
    assert_eq!(mode(Path::new(sidecar)), 0o600);
    let id = field(&ok(sender.path(), &["identity", "show"]), "identity_id");

    for with_sidecar in [true, false] {
        let receiver = copy(&support::RECEIVED);
        for entry in fs::read_dir(sender.path().join("own.keyset")).unwrap() {
            let file = entry.unwrap().path();
            ok(receiver.path(), &["weave", "keyset", "add", s(&file)]);
        }
        if !with_sidecar {
            fs::remove_file(sidecar).unwrap();
        }
        let said = ok(receiver.path(), &["weave", "import", s(&export)]);
        assert!(said.contains("decision: accepted"), "{said}");
        let binding = field(&said, "binding");
        if with_sidecar {
            assert!(binding.starts_with("ESTABLISHED"), "{binding}");
            assert!(binding.contains(&id), "{binding}");
            assert!(binding.contains("not pinned here"), "{binding}");
        } else {
            assert!(binding.starts_with("NOT_ESTABLISHED"), "{binding}");
        }
    }
    // The samples of another program have none.
    let other = copy(&support::DEVICE);
    let declaration = received().join("keyset/owner-declaration.json");
    ok(other.path(), &["weave", "keyset", "add", s(&declaration)]);
    let container = received().join("container-1");
    let said = ok(other.path(), &["weave", "import", s(&container)]);
    assert!(field(&said, "binding").starts_with("NOT_ESTABLISHED"));
}

/// ADR 0014: without the option, import, promotion and derivation refuse with KWW-2018 before
/// the device is opened, also for a container and a grant that are accepted with it.
#[test]
fn the_retired_weave_format_is_off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let container = received().join("container-1");
    let out = root.join("kw001.json");
    let digest = format!("sha256:{}", "0".repeat(64));
    let derive = [
        "weave",
        "grant",
        "derive",
        "--grant",
        &digest,
        "--issuer-dir",
        s(root),
        "--out",
        s(&out),
    ];
    let cases: [&[&str]; 3] = [
        &["weave", "import", s(&container)],
        &["weave", "pending", "promote", "any"],
        &derive,
    ];
    let code = "[KWW-2018]";
    for args in cases {
        let refused = plain_command(root, args).output().unwrap();
        assert_eq!(refused.status.code(), Some(1), "kw {args:?}");
        let said = text(&refused);
        assert!(said.contains(code), "kw {args:?}: {said}");
        assert!(said.contains(kw_weave_intake::retired::OPTION), "{said}");
        // Nothing was made, not even the data directory.
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 0, "kw {args:?}");

        let allowed = command(root, args).output().unwrap();
        assert!(!text(&allowed).contains(code), "kw {args:?}");
        assert!(!allowed.status.success(), "there is no device: {args:?}");
        for entry in std::fs::read_dir(root).unwrap() {
            std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
        }
    }

    // On a real device the option is asked for at every call: there is no stored setting.
    let device = support::RECEIVED.path();
    let again = plain_command(device, &["weave", "import", s(&container)])
        .output()
        .unwrap();
    assert!(text(&again).contains(code));
    ok(device, &["weave", "grants"]);
}
