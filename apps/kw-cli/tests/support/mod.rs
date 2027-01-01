// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Devices for the tests of the binary, made by the binary. A new identity takes about a second
//! because of its recovery key, so each test program makes one of each kind and every test
//! works on a copy.

#![allow(dead_code)]

use crate::common::{received, write_issuer_key};
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::LazyLock;
use tempfile::TempDir;

/// The smaller suite, because it is faster.
pub const SUITE: &str = "id-MLDSA65-Ed25519-SHA512";
pub const PASSPHRASE: &str = "correct horse battery staple";
pub const ISSUER_LABEL: &str = "kw-weave-issuer";

pub fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// [`plain_command`], with the retired weave format accepted where a command asks for it. The
/// tests of import and derivation need it; `the_retired_weave_format_is_off_by_default` does not
/// use it.
pub fn command(root: &Path, args: &[&str]) -> Command {
    let mut command = plain_command(root, args);
    let words: Vec<&str> = args
        .iter()
        .copied()
        .filter(|arg| !arg.starts_with("--"))
        .take(3)
        .collect();
    if matches!(
        words[..],
        ["weave", "import", ..] | ["weave", "pending", "promote"] | ["weave", "grant", "derive"]
    ) {
        command.arg(kw_weave_intake::retired::OPTION);
    }
    command
}

/// `kw` for the device `root/dev`, with nothing taken from the environment of the tester.
pub fn plain_command(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kw"));
    command
        .arg("--data-dir")
        .arg(root.join("dev"))
        .args(args)
        .env("HOME", root.join("home"))
        .env_remove("KW_DATA_DIR")
        .env_remove("KW_TEST_NOW")
        .env_remove("KW_INTAKE_FAULT")
        .stdin(Stdio::null());
    command
}

pub fn text(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

pub fn ok(root: &Path, args: &[&str]) -> String {
    let out = command(root, args).output().unwrap();
    assert!(out.status.success(), "kw {args:?}: {}", text(&out));
    String::from_utf8(out.stdout).unwrap()
}

/// Write the passphrase file `root/passphrase`.
pub fn write_passphrase(root: &Path) {
    kw_storage::files::write_new(&root.join("passphrase"), PASSPHRASE.as_bytes()).unwrap();
}

/// A new device `root/dev` with its recovery file `dev.recovery`, `passphrase` and `home`.
pub fn init(root: &Path) {
    fs::create_dir_all(root.join("home")).unwrap();
    write_passphrase(root);
    ok(
        root,
        &[
            "init",
            "--suite",
            SUITE,
            "--recovery-out",
            s(&root.join("dev.recovery")),
            "--passphrase-file",
            s(&root.join("passphrase")),
        ],
    );
}

fn step(before: &TempDir, make: impl FnOnce(&Path)) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(before.path(), dir.path());
    make(dir.path());
    dir
}

/// Only what [`init`] makes.
pub static DEVICE: LazyLock<TempDir> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    dir
});

/// [`DEVICE`] with the AW organization declaration in the keyset and the three J2a containers.
pub static RECEIVED: LazyLock<TempDir> = LazyLock::new(|| {
    step(&DEVICE, |root| {
        let declaration = received().join("keyset/owner-declaration.json");
        ok(root, &["weave", "keyset", "add", s(&declaration)]);
        for name in ["container-1", "container-2", "container-3"] {
            let out = ok(root, &["weave", "import", s(&received().join(name))]);
            assert!(out.contains("decision: accepted"), "{name}: {out}");
        }
    })
});

/// The arguments of `kw weave issuer init` for the directory `root/issuer` with the test key
/// that the sample grants name.
pub fn issuer_init_args(root: &Path) -> Vec<String> {
    let path = |name: &str| s(&root.join(name)).to_owned();
    [
        "weave issuer init --accept-classical-provenance".to_owned(),
        format!("--label {ISSUER_LABEL} --suite {SUITE}"),
    ]
    .join(" ")
    .split(' ')
    .map(str::to_owned)
    .chain(["--out".to_owned(), path("issuer")])
    .chain(["--adopt-wr-key".to_owned(), path("issuer.key")])
    .chain(["--recovery-out".to_owned(), path("issuer.recovery")])
    .chain(["--passphrase-file".to_owned(), path("passphrase")])
    .collect()
}

pub fn owner_ready(root: &Path) {
    let own = root.join("own");
    ok(root, &["weave", "owner", "init", "--out", s(&own)]);
    ok(root, &["weave", "owner", "cosign", "--owner-dir", s(&own)]);
}

/// Have the owner co-sign `root/issuer.declaration.json` and ingest it.
pub fn ingest_issuer(root: &Path) {
    let cosigned = root.join("issuer.cosigned.json");
    ok(
        root,
        &[
            "weave",
            "owner",
            "cosign-program",
            "--owner-dir",
            s(&root.join("own")),
            "--declaration",
            s(&root.join("issuer.declaration.json")),
            "--out",
            s(&cosigned),
        ],
    );
    ok(root, &["weave", "issuer", "ingest", s(&cosigned)]);
}

/// [`RECEIVED`] with a KW owner `own`, a co-signed device and the registered issuer `issuer`.
pub static READY: LazyLock<TempDir> = LazyLock::new(|| {
    step(&RECEIVED, |root| {
        owner_ready(root);
        write_issuer_key(&root.join("issuer.key"));
        let args = issuer_init_args(root);
        ok(root, &args.iter().map(String::as_str).collect::<Vec<_>>());
        ingest_issuer(root);
    })
});

/// Copy a directory with its links and modes.
pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    fs::set_permissions(to, from.metadata().unwrap().permissions()).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_dir(&entry.path(), &target);
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path()).unwrap(), target).unwrap();
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// An export of the retired `weave-record/1`, with the code that wrote it before `kw` stopped.
/// Containers of that time are still taken in, and the rules for carrying what was received are
/// still those of the importer, so the tests of both need some. What `kw` printed then.
pub fn retired_export(root: &Path, out: &Path, carry_received: bool) -> Output {
    use std::os::unix::process::ExitStatusExt as _;
    let export = || -> Result<String, String> {
        let mut device = kw_kernel::Device::open(root.join("dev")).map_err(|e| e.to_string())?;
        let carry_received = if carry_received {
            kw_weave_intake::carry::carried(&device).map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        let options = kw_bridge_weave::ExportOptions {
            carry_received,
            ..Default::default()
        };
        let summary = kw_bridge_weave::export_container(&mut device, out, &options)
            .map_err(|e| format!("[{}] weave export: {e}", e.code()))?;
        Ok(format!("manifest: {}\n", summary.manifest_digest))
    };
    let (code, stdout, stderr) = match export() {
        Ok(said) => (0, said, String::new()),
        Err(why) => (1, String::new(), format!("kw error: {why}\n")),
    };
    Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: stdout.into_bytes(),
        stderr: stderr.into_bytes(),
    }
}

/// Passphrase file of this test run.
pub const WEAVE2_PASSPHRASE: &str = "a passphrase for tests only";

/// `kw weave2 identity init` in `root`; returns the directory. `<name>.recovery` is beside it.
pub fn weave2_identity(root: &Path, name: &str, used: &str) -> String {
    let passphrase = root.join("weave2.passphrase");
    if !passphrase.exists() {
        kw_storage::files::write_new(&passphrase, WEAVE2_PASSPHRASE.as_bytes()).unwrap();
    }
    let dir = root.join(name);
    let recovery = root.join(format!("{name}.recovery"));
    let out = command(
        root,
        &[
            "weave2",
            "identity",
            "init",
            "--out",
            s(&dir),
            "--use",
            used,
            "--recovery-out",
            s(&recovery),
            "--passphrase-file",
            s(&passphrase),
        ],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    s(&dir).to_owned()
}

/// A `weave-policy/1` file that trusts these anchors.
pub fn policy(anchors: &[serde_json::Value]) -> Vec<u8> {
    let approved = serde_json::json!({"cutoff": null, "state": "approved"});
    let policy = serde_json::json!({
        "anchors": anchors,
        "digest_cutoff": null,
        "evaluation_time": "2026-01-01T00:00:00.000Z",
        "format": "weave-policy/1",
        "suites": {"mldsa65-ed25519-sha512": approved, "slhdsa-sha2-192s": approved},
        "tsa": [],
        "version": 1,
    });
    serde_json::to_vec(&policy).unwrap()
}
