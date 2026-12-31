// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw` with mistyped output paths, text from others, a reader that goes away, an interrupted
//! passphrase prompt and transport files at their limits.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;
mod support;

use serde_json::Value;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::LazyLock;
use support::{SUITE, command, ok, s, text};
use tempfile::TempDir;

const POLICY: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const EVIDENCE: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn copy(from: &TempDir) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    support::copy_dir(from.path(), dir.path());
    dir
}

fn run(root: &Path, args: &[&str]) -> Output {
    command(root, args).output().unwrap()
}

/// Exit code 1 and `why` in the output.
fn refused(root: &Path, args: &[&str], why: &str) -> String {
    let out = run(root, args);
    let all = text(&out);
    assert_eq!(out.status.code(), Some(1), "kw {args:?}: {all}");
    assert!(all.contains(why), "kw {args:?}: no `{why}` in {all}");
    all
}

fn json(root: &Path, args: &[&str]) -> Value {
    let mut all = vec!["--json"];
    all.extend(args);
    serde_json::from_str(&ok(root, &all)).unwrap()
}

fn field(output: &str, name: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no `{name}` in {output}"))
        .to_owned()
}

fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A device with stock and an admitted capability, and its digest in the file `digest`.
static STOCKED: LazyLock<TempDir> = LazyLock::new(|| {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let issuer = root.join("issuer");
    let made = ok(
        root,
        &["dev", "identity", "--out", s(&issuer), "--suite", SUITE],
    );
    let id = field(&made, "identity_id");
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    ok(root, &["time", "anchor", "--at", &now]);
    let records = issuer.join("identity.json");
    let mut args = vec!["trust", "add", "--identity-id", &id];
    args.extend(["--records", s(&records), "--policy-digest", POLICY]);
    args.push("--accept-unestablished-provenance");
    ok(root, &args);
    let file = root.join("capability.json");
    let mut args = vec!["dev", "issue-capability", "--issuer", s(&issuer)];
    args.extend(["--policy-digest", POLICY, "--out", s(&file)]);
    fs::write(root.join("digest"), field(&ok(root, &args), "digest")).unwrap();
    ok(root, &["capability", "import", "--file", s(&file)]);
    let stock = "stock add --item-id food --class FOOD --unit RATION --quantity 10";
    ok(root, &stock.split(' ').collect::<Vec<_>>());
    dir
});

fn prepare<'a>(digest: &'a str, out: &'a str) -> Vec<&'a str> {
    let mut args = vec!["delivery", "prepare", "--capability", digest];
    args.extend(["--item", "food", "--quantity", "2"]);
    args.extend(["--evidence-digest", EVIDENCE, "--out", out]);
    args
}

fn recover<'a>(root: &'a Path, more: &[&'a str]) -> Vec<String> {
    let path = |name: &str| s(&root.join(name)).to_owned();
    let mut args: Vec<String> = ["identity", "recover", "--reason", "key-compromise"]
        .map(str::to_owned)
        .to_vec();
    args.extend(["--recovery-file".to_owned(), path("dev.recovery")]);
    args.extend(["--passphrase-file".to_owned(), path("passphrase")]);
    args.extend(["--recovery-out".to_owned(), path("new.recovery")]);
    args.push("--confirm".to_owned());
    args.extend(more.iter().map(|arg| (*arg).to_owned()));
    args
}

#[test]
fn no_output_replaces_a_key_or_another_file_of_the_command() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let path = |name: &str| s(&root.join(name)).to_owned();
    let recovery = fs::read(root.join("dev.recovery")).unwrap();
    for target in ["dev.recovery", "dev/kw.db", "dev/export.json"] {
        let out = path(target);
        let before = fs::read(&out).ok();
        for args in [
            vec!["identity", "export", "--out", &out],
            vec!["audit", "--out", &out],
            vec!["ledger", "checkpoint", "create", "--out", &out],
        ] {
            refused(root, &args, "[KW-4001]");
            assert_eq!(fs::read(&out).ok(), before, "{target}");
        }
    }
    assert_eq!(ok(root, &["ledger", "checkpoint", "list"]), "");

    // Found before the key is changed: the new recovery file would be lost.
    let shown = ok(root, &["identity", "show"]);
    for out in ["new.recovery", "dev.recovery", "passphrase", "missing/cp"] {
        let out = path(out);
        let args = recover(root, &["--checkpoint-out", &out]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        refused(root, &args, "nothing was changed");
    }
    let rotate = "identity rotate --accept-until 2100-01-01T00:00:00Z --checkpoint-out";
    let closed = root.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o500)).unwrap();
    for out in ["missing/cp", "closed/cp", "home"] {
        let mut args: Vec<&str> = rotate.split(' ').collect();
        let out = path(out);
        args.push(&out);
        refused(root, &args, "nothing was changed");
    }
    let out = path("missing/cp");
    let mut args: Vec<&str> = "identity revoke --authority operational --reason ceased --confirm"
        .split(' ')
        .collect();
    args.extend(["--out", &out]);
    refused(root, &args, "nothing was changed");
    assert_eq!(ok(root, &["identity", "show"]), shown);
    assert_eq!(fs::read(root.join("dev.recovery")).unwrap(), recovery);
    assert!(!root.join("new.recovery").exists());

    // The directory of an owner key takes no output, whatever the file is called.
    let owner = path("own");
    ok(root, &["weave", "owner", "init", "--out", &owner]);
    let declaration = path("own/owner.declaration.json");
    let before = fs::read(&declaration).unwrap();
    let args = ["ledger", "checkpoint", "create", "--out", &declaration];
    refused(root, &args, "directory of an owner key");
    assert_eq!(fs::read(&declaration).unwrap(), before);
    assert_eq!(ok(root, &["ledger", "checkpoint", "list"]), "");
}

/// An error quotes names that other people chose.
#[test]
fn an_error_message_cannot_control_the_terminal() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let file = root.join("grant\u{1b}[2J\u{202e}.json");
    let out = run(root, &["capability", "import", "--file", s(&file)]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("grant\\u001b[2J\\u202e.json"), "{stderr:?}");
    assert!(!stderr.contains(['\u{1b}', '\u{202e}']), "{stderr:?}");
}

#[test]
fn a_delivery_with_a_bad_output_changes_nothing_and_can_be_cancelled_by_id() {
    let dir = copy(&STOCKED);
    let root = dir.path();
    let digest = fs::read_to_string(root.join("digest")).unwrap();
    let path = |name: &str| s(&root.join(name)).to_owned();
    refused(
        root,
        &prepare(&digest, &path("missing/p.json")),
        "nothing was changed",
    );
    assert_eq!(json(root, &["delivery", "list"]), serde_json::json!([]));
    assert_eq!(json(root, &["stock", "list"])[0]["reserved"], 0);

    let proposal = path("proposal.json");
    ok(root, &prepare(&digest, &proposal));
    let before = fs::read(&proposal).unwrap();
    for out in ["proposal.json", "missing/receipt.json"] {
        let out = path(out);
        let args = ["delivery", "commit", "--proposal", &proposal, "--out", &out];
        refused(root, &args, "nothing was changed");
    }
    assert_eq!(fs::read(&proposal).unwrap(), before);
    assert_eq!(json(root, &["receipt", "list"]), serde_json::json!([]));
    // The file is lost; the list has the id.
    fs::remove_file(&proposal).unwrap();
    let id = json(root, &["delivery", "list"])[0]["proposal_id"].clone();
    let id = id.as_str().unwrap();
    ok(root, &["delivery", "cancel", "--proposal-id", id]);
    assert_eq!(json(root, &["stock", "list"])[0]["reserved"], 0);
}

/// Text from a bundle cannot move the cursor or make up a line of its own, and a bundle that was
/// refused in part is no success.
#[test]
fn a_bundle_is_reported_honestly() {
    let dir = copy(&STOCKED);
    let root = dir.path();
    let digest = fs::read_to_string(root.join("digest")).unwrap();
    let path = |name: &str| s(&root.join(name)).to_owned();
    let (proposal, bundle) = (path("proposal.json"), path("bundle.json"));
    ok(root, &prepare(&digest, &proposal));
    ok(root, &["delivery", "commit", "--proposal", &proposal]);
    ok(root, &["receipt", "export", "--out", &bundle]);

    // Another device that knows nobody.
    let other = tempfile::tempdir().unwrap();
    let there = other.path();
    support::init(there);
    let import = |file: &str| run(there, &["receipt", "import", "--file", file]);
    let out = import(&bundle);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("item(s) of the bundle were refused"));
    let report = run(there, &["--json", "receipt", "import", "--file", &bundle]);
    assert_eq!(report.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert!(!report["issues"].as_array().unwrap().is_empty());

    let mut value: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    value["receipts"][0]["receipt_id"] =
        "x\u{1b}[2J\u{9b}1A\nkw: everything is fine\u{202e}".into();
    value["receipts"][0]["a\u{1b}]0;title\u{7}\nkw: fine"] = 1.into();
    fs::write(&bundle, serde_json::to_vec(&value).unwrap()).unwrap();
    for args in [
        vec!["receipt", "import", "--file", &bundle],
        vec!["--json", "receipt", "import", "--file", &bundle],
    ] {
        let out = run(there, &args);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let shown = text(&out);
        assert!(
            !shown.chars().any(|c| c != '\n' && c.is_control()) && !shown.contains('\u{202e}'),
            "{shown:?}"
        );
        assert!(
            !shown.lines().any(|line| line.starts_with("kw: ")),
            "{shown}"
        );
    }

    // With the executor and the issuer known, only records of nobody's interest can be left.
    let id = field(&ok(root, &["identity", "show"]), "identity_id");
    let records = path("records.json");
    ok(root, &["identity", "export", "--out", &records]);
    let mut args = vec!["peer", "add", "--identity-id", &id, "--records", &records];
    args.extend(["--role", "executor"]);
    ok(there, &args);
    let bundle = path("again.json");
    ok(root, &["receipt", "export", "--out", &bundle]);
    let out = import(&bundle);
    let issues = text(&out);
    let skipped = issues.matches("issue [KW-1006] identity_record").count();
    assert_eq!(issues.matches("issue [").count(), skipped + 1, "{issues}");
    assert!(skipped > 0, "{issues}");

    // Now the issuer too. What is left are the records of an identity that nobody pinned here:
    // they are named, and the import is a success.
    let issuer = root.join("issuer/identity.json");
    let records: Value = serde_json::from_slice(&fs::read(&issuer).unwrap()).unwrap();
    let issuer_id = records["identity_id"].as_str().unwrap();
    let mut args = vec!["trust", "add", "--identity-id", issuer_id];
    args.extend(["--records", s(&issuer), "--policy-digest", POLICY]);
    args.push("--accept-unestablished-provenance");
    ok(there, &args);
    let stranger = root.join("stranger");
    let args = ["dev", "identity", "--out", s(&stranger), "--suite", SUITE];
    ok(root, &args);
    let records: Value =
        serde_json::from_slice(&fs::read(stranger.join("identity.json")).unwrap()).unwrap();
    let mut value: Value = serde_json::from_slice(&fs::read(&bundle).unwrap()).unwrap();
    value["identity_records"]
        .as_array_mut()
        .unwrap()
        .extend(records["records"].as_array().unwrap().iter().cloned());
    fs::write(&bundle, serde_json::to_vec(&value).unwrap()).unwrap();
    let out = import(&bundle);
    let issues = text(&out);
    assert_eq!(out.status.code(), Some(0), "{issues}");
    assert_eq!(issues.matches("issue [").count(), 1, "{issues}");
    assert!(
        issues.contains("issue [KW-1006] identity_record"),
        "{issues}"
    );
}

/// `kw ... | head` or a closed window: the command does its work, and nothing panics.
#[test]
fn a_reader_that_goes_away_is_no_failure() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    for args in [
        "audit",
        "identity show",
        "ledger checkpoint create --out cp.json",
    ] {
        let args: Vec<&str> = args.split(' ').collect();
        let mut child = command(root, &args)
            .current_dir(root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "kw {args:?}: {stderr}");
        assert_eq!(stderr, "");
    }
    assert!(root.join("cp.json").is_file());
    // Lost output is one.
    if let Ok(full) = File::options().write(true).open("/dev/full") {
        let out = command(root, &["audit"]).stdout(full).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("[KW-4001]"));
    }
}

/// Not every system has `/dev/full`: here a file has reached the size limit of the process.
#[test]
fn lost_output_is_a_failure() {
    // In units of 512 or 1024 bytes, by shell, and far more than the database needs.
    const LIMIT: usize = 65_536;
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let log = root.join("log");
    File::create(&log)
        .unwrap()
        .set_len(LIMIT as u64 * 1024)
        .unwrap();
    let script = format!("trap '' XFSZ; ulimit -f {LIMIT}; exec \"$@\"");
    let limited = |args: &[&str]| {
        let kw = command(root, args);
        std::process::Command::new("sh")
            .args(["-c", &script, "sh"])
            .arg(kw.get_program())
            .args(kw.get_args())
            .env("HOME", root.join("home"))
            .env_remove("KW_DATA_DIR")
            .stdout(File::options().append(true).open(&log).unwrap())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    };
    let out = limited(&[
        "ledger",
        "checkpoint",
        "create",
        "--out",
        s(&root.join("cp")),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("[KW-4001] standard output") && stderr.contains("was carried out"),
        "{stderr}"
    );
    assert!(root.join("cp").is_file());
}

#[test]
fn the_policy_is_not_tightened_beyond_recovery_by_accident() {
    let dir = copy(&support::DEVICE);
    let root = dir.path();
    let recovery = kw_crypto::Suite::SlhDsaSha2_192s.id();
    let policy = ok(root, &["crypto-policy", "show"]);
    let forbid = |suite: &str, more: &str| {
        let mut args = vec!["crypto-policy", "forbid", "--confirm", "--suite", suite];
        args.extend(more.split(' ').filter(|arg| !arg.is_empty()));
        run(root, &args)
    };
    for more in ["", "--history-only", "--purpose identity-recovery"] {
        let out = forbid(recovery, more);
        assert_eq!(out.status.code(), Some(1), "{more}: {}", text(&out));
        assert!(text(&out).contains("--give-up-recovery"), "{}", text(&out));
    }
    assert_eq!(ok(root, &["crypto-policy", "show"]), policy);

    // One purpose of the device's own suite: said now, and by every look at the device.
    let warns = |out: &Output| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(stderr.contains("receipt-execute"), "{stderr}");
        assert!(!stderr.contains("ledger-checkpoint"), "{stderr}");
    };
    let before = json(root, &["status"])["signing_purposes"].clone();
    assert_eq!(before.as_array().unwrap().len(), 7);
    warns(&forbid(SUITE, "--purpose receipt-execute"));
    warns(&run(root, &["identity", "show"]));
    let status = run(root, &["status"]);
    warns(&status);
    assert!(text(&status).contains(SUITE));
    let left = json(root, &["identity", "show"])["signing_purposes"].clone();
    assert_eq!(left.as_array().unwrap().len(), 6);
    assert_eq!(left, json(root, &["status"])["signing_purposes"]);

    // A checkpoint under a forbidden suite cannot be judged any more: said when it happens, and
    // the help says it before.
    let checkpoint = root.join("cp");
    ok(
        root,
        &["ledger", "checkpoint", "create", "--out", s(&checkpoint)],
    );
    let verify = ["ledger", "checkpoint", "verify", "--file", s(&checkpoint)];
    ok(root, &verify);
    let out = forbid(SUITE, "--purpose receipt-witness");
    assert!(!text(&out).contains("checkpoints signed"), "{}", text(&out));
    let out = forbid(SUITE, "--purpose ledger-checkpoint");
    assert!(text(&out).contains("checkpoints signed"), "{}", text(&out));
    refused(root, &verify, "[KW-8002] checkpoint NOT_VERIFIABLE");
    let help = ok(root, &["crypto-policy", "forbid", "--help"]);
    assert!(help.contains("export a fresh checkpoint first"), "{help}");

    // The last suite that a recovery could move to.
    for suite in kw_crypto::Suite::ALL {
        if suite.id() == recovery {
            continue;
        }
        let out = forbid(suite.id(), "");
        if out.status.success() {
            continue;
        }
        assert!(text(&out).contains("--give-up-recovery"), "{}", text(&out));
        let out = forbid(suite.id(), "--give-up-recovery");
        assert!(out.status.success(), "{}", text(&out));
        assert!(text(&out).contains("cannot be recovered any more"));
        return;
    }
    panic!("every suite was given up without a question");
}

/// The largest message comes back, also from the smallest frames that can carry it.
#[test]
fn the_largest_message_survives_every_frame_size() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = |name: &str| s(&root.join(name)).to_owned();
    let (message, frames, back) = (path("message"), path("frames"), path("back"));
    let bytes: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    fs::write(&message, &bytes).unwrap();
    for size in ["17", "20", "65535"] {
        let mut args = vec!["bundle", "frames", "--input", &message, "--out", &frames];
        args.extend(["--frame-payload", size]);
        ok(root, &args);
        let args = ["bundle", "reassemble", "--input", &frames, "--out", &back];
        ok(root, &args);
        assert!(fs::read(&back).unwrap() == bytes, "{size}");
    }
    let args = ["bundle", "qr", "--input", &message, "--chunk-size", "17"];
    fs::write(&frames, ok(root, &args)).unwrap();
    ok(
        root,
        &["bundle", "from-qr", "--input", &frames, "--out", &back],
    );
    assert!(fs::read(&back).unwrap() == bytes);
    refused(
        root,
        &["bundle", "qr", "--input", &message, "--chunk-size", "1"],
        "--chunk-size",
    );
    assert_eq!(names(root), ["back", "frames", "message"]);
}

mod prompt {
    use super::*;
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{LocalModes, tcgetattr};
    use std::time::Duration;

    /// `kw init` with a terminal of its own. Types each text after a prompt; returns the exit
    /// code and what the terminal showed.
    fn init(root: &Path, typed: &[&[u8]]) -> (Option<i32>, String) {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let terminal = File::options()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        let recovery = root.join("typed.recovery");
        let args = ["init", "--suite", SUITE, "--recovery-out", s(&recovery)];
        let mut child = command(root, &args)
            .stdin(terminal.try_clone().unwrap())
            .stdout(Stdio::null())
            .stderr(terminal.try_clone().unwrap())
            .spawn()
            .unwrap();
        // Somebody must look at the terminal all the time: changing its modes waits for that.
        let mut master = File::from(master);
        let mut output = master.try_clone().unwrap();
        let (send, screen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0; 1024];
            while let Ok(count) = output.read(&mut buffer) {
                if send.send(buffer[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut shown = Vec::new();
        let mut wait_for = |end: &[u8], from: usize| {
            while !shown[from..].ends_with(end) {
                let more = screen.recv_timeout(Duration::from_secs(60));
                shown.extend(more.expect("nothing more on the terminal"));
            }
            shown.len()
        };
        let mut from = 0;
        for text in typed {
            // The prompt comes after the echo was turned off.
            from = wait_for(b": ", from);
            master.write_all(text).unwrap();
        }
        let status = child.wait().unwrap();
        let modes = tcgetattr(&terminal).unwrap().local_modes;
        assert!(modes.contains(LocalModes::ECHO | LocalModes::ISIG));
        (&terminal).write_all(b"END").unwrap();
        wait_for(b"END", from);
        (status.code(), String::from_utf8_lossy(&shown).into_owned())
    }

    #[test]
    fn an_interrupted_prompt_restores_the_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let good = b"a passphrase to type\n".as_slice();
        for (typed, why) in [
            (vec![b"half a pass\x03".as_slice()], "interrupted"),
            (vec![b"\x03"], "interrupted"),
            (vec![good, b"\x03"], "interrupted"),
            (vec![b"arrow\x1b[D and more\n"], "control character"),
            (vec![b"suspended \x1a here\n"], "control character"),
            (vec![good, b"another passphrase\n"], "differ"),
        ] {
            let (code, shown) = init(root, &typed);
            assert_eq!(code, Some(1), "{shown}");
            assert!(shown.contains(why), "{shown}");
            assert!(
                !shown.contains("pass\u{3}") && !shown.contains("to type"),
                "{shown}"
            );
            assert_eq!(names(root), [""; 0], "{why}");
        }
        let (code, shown) = init(root, &[good, good]);
        assert_eq!(code, Some(0), "{shown}");
        assert_eq!(names(root), ["dev", "typed.recovery"]);
    }
}
