// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! J2b through the real `kw` binary (default build): derive refusals with the KWW code printed
//! on stderr, concurrent import / derive / export, and input files swapped while being read
//! (ADR 0007). Every run uses a temporary HOME and data directory.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;

use common::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub struct Kw {
    _tmp: tempfile::TempDir,
    pub root: PathBuf,
    pub data: PathBuf,
    home: PathBuf,
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

impl Default for Kw {
    fn default() -> Self {
        Self::new()
    }
}

impl Kw {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        Kw {
            data: root.join("dev"),
            root,
            home,
            _tmp: tmp,
        }
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kw"));
        command
            .arg("--data-dir")
            .arg(&self.data)
            .args(args)
            .env("HOME", &self.home)
            .env_remove("KW_DATA_DIR")
            .env_remove("KW_TEST_NOW")
            .env_remove("KW_INTAKE_FAULT")
            .stdin(Stdio::null());
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    pub fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "kw {args:?}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// `kw init`, the AW organization declaration in the keyset, and the three J2a containers.
    pub fn received() -> Self {
        let kw = Kw::new();
        kw.ok(&["init"]);
        kw.ok(&[
            "weave",
            "keyset",
            "add",
            s(&received().join("keyset/owner-declaration.json")),
        ]);
        for c in ["container-1", "container-2", "container-3"] {
            let out = kw.ok(&["weave", "import", s(&received().join(c))]);
            assert!(out.contains("decision: accepted"), "{c}: {out}");
        }
        kw
    }

    /// [`Kw::received`] plus a KW owner, a co-signed device and a registered issuer (test seed).
    pub fn ready() -> Self {
        let kw = Kw::received();
        let own = kw.path("own");
        kw.ok(&["weave", "owner", "init", "--out", s(&own)]);
        kw.ok(&["weave", "owner", "cosign", "--owner-dir", s(&own)]);
        let key = kw.path("issuer.key");
        write_issuer_key(&key);
        kw.ok(&[
            "weave",
            "issuer",
            "init",
            "--issuer-id",
            "kw-weave-issuer",
            "--out",
            s(&key),
            "--adopt",
        ]);
        let cosigned = kw.path("issuer.cosigned.json");
        kw.ok(&[
            "weave",
            "owner",
            "cosign-program",
            "--owner-dir",
            s(&own),
            "--declaration",
            s(&kw.path("issuer.key.declaration.json")),
            "--out",
            s(&cosigned),
        ]);
        kw.ok(&["weave", "issuer", "ingest", s(&cosigned)]);
        kw
    }

    pub fn derive(&self, digest: &str, key: &Path) -> Output {
        let out = self.path(&format!("kw001-{}-{}.json", &digest[7..19], unique()));
        self.run(&[
            "weave",
            "grant",
            "derive",
            "--grant",
            digest,
            "--issuer-key",
            s(key),
            "--out",
            s(&out),
        ])
    }

    /// Write a crafted AW container holding `records` and import it; it must be accepted.
    pub fn import_crafted(&self, name: &str, records: &[Value]) {
        let dir = self.path(name);
        aw_container(&dir, records, None, "2026-11-23T12:00:00.000Z");
        let out = self.ok(&["weave", "import", s(&dir)]);
        assert!(out.contains("decision: accepted"), "{name}: {out}");
    }
}

fn unique() -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    )
}

/// The KWW code `kw` printed on stderr (`kw error: [KWW-xxxx] …`).
pub fn kww(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .find(|line| line.starts_with("kw error: [KWW-"))
        .unwrap_or_else(|| panic!("no KWW code on stderr: {stderr}"));
    line["kw error: [".len().."kw error: [KWW-0000".len()].to_owned()
}

fn refused(out: &Output, code: &str, what: &str) {
    assert!(!out.status.success(), "{what}: expected a refusal");
    assert_eq!(
        kww(out),
        code,
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("{what}: exit {:?}, stderr code {code}", out.status.code());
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

/// Section 2.4 refusals through the binary; each asserts the code printed on stderr.
#[test]
fn derive_refusals_print_their_kww_code() {
    let kw = Kw::ready();
    let issuer = kw.path("issuer.key");
    let admin = key(AW_ADMIN1_LABEL);
    let org = key(AW_ORG_LABEL);
    // 1: no such grant.
    refused(
        &kw.derive(&format!("sha256:{}", "1".repeat(64)), &issuer),
        "KWW-3001",
        "unknown grant",
    );
    // 2: organization root; human + organization (valid under H1, refused here).
    let cases = vec![
        (
            "org-root",
            mutate(
                "g-org",
                "t-org",
                |v| v["actor"] = json!({"type": "organization", "key": AW_ORG_KEY_ID}),
                &[&org],
            ),
            "KWW-3003",
        ),
        (
            "two-sigs",
            mutate("g-two", "t-two", |_| {}, &[&admin, &org]),
            "KWW-3003",
        ),
        // 3: evidence kind.
        (
            "evidence-kind",
            mutate(
                "g-ek",
                "t-ek",
                |v| v["body"]["grant"]["evidence"]["kind"] = json!("axioweave.ticket-note"),
                &[&admin],
            ),
            "KWW-3004",
        ),
        // 5: not yet valid.
        (
            "not-yet",
            mutate(
                "g-ny",
                "t-ny",
                |v| {
                    v["body"]["grant"]["valid_from"] = json!("2099-01-01T00:00:00.000Z");
                    v["body"]["grant"]["valid_until"] = json!("2099-02-01T00:00:00.000Z");
                },
                &[&admin],
            ),
            "KWW-3006",
        ),
        // 6: grantee.
        (
            "grantee",
            mutate(
                "g-ge",
                "t-ge",
                |v| v["body"]["grant"]["grantee"]["key"] = json!(AW_NODE_KEY_ID),
                &[&admin],
            ),
            "KWW-3007",
        ),
        // 7: kinds.
        (
            "kinds",
            mutate(
                "g-k",
                "t-k",
                |v| v["body"]["grant"]["kinds"] = json!(["koinoweave.receipt"]),
                &[&admin],
            ),
            "KWW-3008",
        ),
        // 8: unknown koinoweave. scope key.
        (
            "scope-unknown",
            mutate(
                "g-su",
                "t-su",
                |v| {
                    v["body"]["grant"]["scope"] = json!([
                        "koinoweave.ticket_ref=t-su",
                        "koinoweave.resource_class=FOOD",
                        "koinoweave.unit=RATION",
                        "koinoweave.maximum_quantity=1",
                        "koinoweave.price=1"
                    ])
                },
                &[&admin],
            ),
            "KWW-3009",
        ),
    ];
    let records: Vec<Value> = cases.iter().map(|(_, value, _)| value.clone()).collect();
    kw.import_crafted("crafted", &records);
    for (name, value, code) in &cases {
        refused(&kw.derive(&digest_of(value), &issuer), code, name);
    }
    // 4: container-3 revokes grant-1.
    refused(&kw.derive(GRANT1, &issuer), "KWW-3005", "revoked grant-1");
    // 6 (issuer side): a key that was never registered.
    let stranger = kw.path("stranger.key");
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let seed = seed("koinoweave j2 test unregistered key - public, test only");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stranger)
            .unwrap();
        file.write_all(&seed).unwrap();
    }
    refused(
        &kw.derive(GRANT2, &stranger),
        "KWW-3007",
        "unregistered issuer",
    );
    // 11: two grant ids with one ticket; 12: one id with two digests.
    let a = grant("g-ticket-a", "t-shared", "7");
    let b = grant("g-ticket-b", "t-shared", "8");
    kw.import_crafted("ticket-shared", &[a.clone(), b]);
    refused(
        &kw.derive(&digest_of(&a), &issuer),
        "KWW-3012",
        "shared ticket_ref",
    );
    let x = grant("g-same-id", "t-same-1", "7");
    let y = grant("g-same-id", "t-same-2", "8");
    kw.import_crafted("same-id-1", std::slice::from_ref(&x));
    kw.import_crafted("same-id-2", &[y]);
    refused(
        &kw.derive(&digest_of(&x), &issuer),
        "KWW-3013",
        "same id, other bytes",
    );
    // grant-2 derives once; the second derivation is refused.
    let first = kw.derive(GRANT2, &issuer);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    refused(&kw.derive(GRANT2, &issuer), "KWW-3011", "second derivation");
}

/// Check 2: a stored original changed after import fails the re-verification at derive time.
#[test]
fn derive_refuses_a_stored_original_changed_after_import() {
    let kw = Kw::ready();
    let store = kw.data.join("weave/intake/store");
    let name = format!("{}.json", &GRANT2["sha256:".len()..]);
    let mut changed = 0;
    for entry in std::fs::read_dir(&store).unwrap() {
        let path = entry.unwrap().path().join("records").join(&name);
        if path.exists() {
            let mut bytes = std::fs::read(&path).unwrap();
            let at = bytes.iter().position(|&b| b == b'8').unwrap();
            bytes[at] = b'9';
            std::fs::write(&path, bytes).unwrap();
            changed += 1;
        }
    }
    assert!(changed >= 1);
    refused(
        &kw.derive(GRANT2, &kw.path("issuer.key")),
        "KWW-3002",
        "tampered stored original",
    );
}

/// `--carry-received` carries stored bytes, never a re-serialization: an original replaced by
/// the same value in other bytes is refused with a digest mismatch. `cosign-program` refuses a
/// device declaration. Both print their J2b code.
#[test]
fn carry_refuses_reserialized_originals_and_cosign_program_refuses_devices() {
    let kw = Kw::ready();
    let derived = kw.derive(GRANT2, &kw.path("issuer.key"));
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
    let device_declaration = kw.data.join("weave/device-declaration.json");
    refused(
        &kw.run(&[
            "weave",
            "owner",
            "cosign-program",
            "--owner-dir",
            s(&kw.path("own")),
            "--declaration",
            s(&device_declaration),
            "--out",
            s(&kw.path("device.cosigned.json")),
        ]),
        "KWW-3017",
        "cosign-program on a device declaration",
    );
    let ok = kw.run(&[
        "weave",
        "export",
        "--out",
        s(&kw.path("carry-ok")),
        "--carry-received",
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let name = format!("{}.json", &GRANT2["sha256:".len()..]);
    let mut changed = 0;
    for entry in std::fs::read_dir(kw.data.join("weave/intake/store")).unwrap() {
        let path = entry.unwrap().path().join("records").join(&name);
        if path.exists() {
            let value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let pretty = serde_json::to_vec_pretty(&value).unwrap();
            assert_ne!(pretty, std::fs::read(&path).unwrap());
            std::fs::write(&path, pretty).unwrap();
            changed += 1;
        }
    }
    assert!(changed >= 1);
    refused(
        &kw.run(&[
            "weave",
            "export",
            "--out",
            s(&kw.path("carry-bad")),
            "--carry-received",
        ]),
        "KWW-1005",
        "carry of a re-serialized original",
    );
    assert!(!kw.path("carry-bad").exists());
}

fn spawn(kw: &Kw, args: &[&str]) -> std::process::Child {
    kw.cmd(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn store_entries(kw: &Kw) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(kw.data.join("weave/intake/store"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn concurrent_import_derive_and_export() {
    // The same container imported twice at once: one copy stored, both runs succeed.
    let kw = Kw::new();
    kw.ok(&["init"]);
    kw.ok(&[
        "weave",
        "keyset",
        "add",
        s(&received().join("keyset/owner-declaration.json")),
    ]);
    kw.ok(&["weave", "owner", "init", "--out", s(&kw.path("own"))]);
    kw.ok(&[
        "weave",
        "owner",
        "cosign",
        "--owner-dir",
        s(&kw.path("own")),
    ]);
    let c1 = received().join("container-1");
    let one = spawn(&kw, &["weave", "import", s(&c1)]);
    let two = spawn(&kw, &["weave", "import", s(&c1)]);
    let (one, two) = (
        one.wait_with_output().unwrap(),
        two.wait_with_output().unwrap(),
    );
    let decisions: Vec<String> = [&one, &two]
        .iter()
        .map(|o| {
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.starts_with("decision:"))
                .unwrap()
                .to_owned()
        })
        .collect();
    let mut sorted = decisions.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        ["decision: accepted", "decision: duplicate"],
        "{decisions:?}"
    );
    assert_eq!(store_entries(&kw).len(), 1);
    // Import and export at once: both complete, and the next export still works.
    let export_a = kw.path("export-a");
    let import = spawn(
        &kw,
        &["weave", "import", s(&received().join("container-2"))],
    );
    let export = spawn(&kw, &["weave", "export", "--out", s(&export_a)]);
    let (import, export) = (
        import.wait_with_output().unwrap(),
        export.wait_with_output().unwrap(),
    );
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    assert!(export_a.join("manifest.json").is_file());
    kw.ok(&["weave", "import", s(&received().join("container-3"))]);
    kw.ok(&["weave", "export", "--out", s(&kw.path("export-b"))]);
    assert_eq!(store_entries(&kw).len(), 3);
    for id in store_entries(&kw) {
        kw.ok(&["weave", "verify", &id]);
    }
    // The same grant derived twice at once: exactly one KW-001.
    let ready = Kw::ready();
    let key = ready.path("issuer.key");
    let outs = [ready.path("a.json"), ready.path("b.json")];
    let children: Vec<_> = outs
        .iter()
        .map(|out| {
            spawn(
                &ready,
                &[
                    "weave",
                    "grant",
                    "derive",
                    "--grant",
                    GRANT2,
                    "--issuer-key",
                    s(&key),
                    "--out",
                    s(out),
                ],
            )
        })
        .collect();
    let results: Vec<Output> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect();
    let ok = results.iter().filter(|o| o.status.success()).count();
    assert_eq!(
        ok,
        1,
        "{:?}",
        results
            .iter()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
            .collect::<Vec<_>>()
    );
    let loser = results.iter().find(|o| !o.status.success()).unwrap();
    assert_eq!(kww(loser), "KWW-3011");
    assert_eq!(outs.iter().filter(|p| p.exists()).count(), 1);
    let listed = ready.ok(&["capability", "list"]);
    assert_eq!(
        listed.lines().filter(|l| l.contains("status=")).count(),
        1,
        "{listed}"
    );
}

/// Run `kw weave import <input>` with a timeout; a hang is a failure.
fn import_with_timeout(kw: &Kw, input: &Path, limit: Duration) -> Output {
    let mut child = spawn(kw, &["weave", "import", s(input)]);
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "kw weave import {} did not finish within {limit:?}",
                input.display()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn mkfifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo {}", path.display());
}

/// Swap `target` between a regular file and `other` (a FIFO or a symbolic link) until `stop`;
/// between the two the name is briefly absent.
fn swapper(
    target: PathBuf,
    regular: PathBuf,
    other: PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        let mut swaps = 0;
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            std::fs::rename(&regular, &target).unwrap();
            std::thread::sleep(Duration::from_micros(300));
            std::fs::rename(&target, &regular).unwrap();
            std::fs::rename(&other, &target).unwrap();
            std::thread::sleep(Duration::from_micros(300));
            std::fs::rename(&target, &other).unwrap();
            swaps += 1;
        }
        std::fs::rename(&regular, &target).unwrap();
        swaps
    })
}

fn decision(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| l.starts_with("decision:"))
        .unwrap_or("decision: none")
        .to_owned()
}

/// K3: the input is swapped for a FIFO or a symbolic link while `kw` reads it. No run may hang;
/// every run is accepted with the real bytes or refused with KWW-2005.
#[test]
fn swapped_inputs_never_hang_or_store_foreign_bytes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let kw = Kw::new();
    kw.ok(&["init"]);
    kw.ok(&[
        "weave",
        "keyset",
        "add",
        s(&received().join("keyset/owner-declaration.json")),
    ]);
    let limit = Duration::from_secs(30);
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    // The zip form: the input file itself alternates with a FIFO, 40 rounds.
    let zip = kw.path("c1.zip");
    zip_of(&received().join("container-1"), &zip);
    let zip_sha = sha256_hex(&std::fs::read(&zip).unwrap());
    for round in 0..40 {
        let input = kw.path(&format!("zip-{round}/c1.zip"));
        std::fs::create_dir_all(input.parent().unwrap()).unwrap();
        std::fs::copy(&zip, &input).unwrap();
        let fifo = input.with_extension("fifo");
        mkfifo(&fifo);
        let regular = input.with_extension("regular");
        std::fs::rename(&input, &regular).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = swapper(input.clone(), regular, fifo, stop.clone());
        let out = import_with_timeout(&kw, &input, limit);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        record_swap_outcome(&kw, &out, &mut tally, "zip-fifo");
    }
    for id in store_entries(&kw) {
        if !id.starts_with('.') {
            let stored = kw
                .data
                .join("weave/intake/store")
                .join(&id)
                .join("container.zip");
            if stored.exists() {
                assert_eq!(sha256_hex(&std::fs::read(stored).unwrap()), zip_sha);
            }
        }
    }
    // The directory form: one record file alternates with a FIFO, then with a symbolic link to a
    // foreign file, 40 rounds each.
    let foreign = kw.path("foreign.json");
    std::fs::write(&foreign, b"{\"foreign\":true}").unwrap();
    for (label, rounds) in [("dir-fifo", 40), ("dir-symlink", 40)] {
        for round in 0..rounds {
            let dir = kw.path(&format!("{label}-{round}"));
            copy_tree(&received().join("container-2"), &dir);
            let record = dir
                .join("records")
                .join(format!("{}.json", &GRANT2["sha256:".len()..]));
            let regular = record.with_extension("regular");
            std::fs::rename(&record, &regular).unwrap();
            let other = record.with_extension("other");
            if label == "dir-fifo" {
                mkfifo(&other);
            } else {
                std::os::unix::fs::symlink(&foreign, &other).unwrap();
            }
            let stop = Arc::new(AtomicBool::new(false));
            let handle = swapper(record.clone(), regular, other, stop.clone());
            let out = import_with_timeout(&kw, &dir, limit);
            stop.store(true, Ordering::SeqCst);
            handle.join().unwrap();
            record_swap_outcome(&kw, &out, &mut tally, label);
        }
    }
    eprintln!("K3 outcomes: {tally:?}");
    // Nothing foreign was ever stored, and every stored original still verifies.
    for id in store_entries(&kw) {
        let out = kw.run(&["weave", "verify", &id]);
        assert!(
            out.status.success(),
            "{id}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mut stack = vec![kw.data.join("weave/intake/store")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            assert!(
                meta.is_dir() || meta.is_file(),
                "{}: not a plain file",
                path.display()
            );
            if meta.is_dir() {
                stack.push(path);
            } else {
                assert_ne!(std::fs::read(&path).unwrap(), b"{\"foreign\":true}");
            }
        }
    }
}

fn record_swap_outcome(
    kw: &Kw,
    out: &Output,
    tally: &mut std::collections::BTreeMap<String, usize>,
    label: &str,
) {
    let decision = decision(out);
    let key = if out.status.success() {
        assert!(
            decision == "decision: accepted" || decision == "decision: duplicate",
            "{label}: {decision}"
        );
        decision
    } else {
        let code = kww(out);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let why = if stderr.contains("not a regular file") || stderr.contains("FIFOs") {
            "fifo-or-link"
        } else if stderr.contains("cannot open")
            || stderr.contains("changed while")
            || stderr.contains("replaced while")
        {
            "vanished-or-link"
        } else {
            "other"
        };
        *tally.entry(format!("{label} {code} {why}")).or_default() += 1;
        assert!(
            code == "KWW-2005" || code == "KWW-2001",
            "{label}: {code} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        code
    };
    let _ = kw;
    *tally.entry(format!("{label} {key}")).or_default() += 1;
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

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// K3: a symbolic link as the input, a hard-linked input changed after import.
#[test]
fn symbolic_and_hard_links() {
    let kw = Kw::new();
    kw.ok(&["init"]);
    kw.ok(&[
        "weave",
        "keyset",
        "add",
        s(&received().join("keyset/owner-declaration.json")),
    ]);
    let zip = kw.path("c1.zip");
    zip_of(&received().join("container-1"), &zip);
    // The input path is a symbolic link: refused, nothing stored.
    let link = kw.path("link.zip");
    std::os::unix::fs::symlink(&zip, &link).unwrap();
    let out = kw.run(&["weave", "import", s(&link)]);
    refused(&out, "KWW-2005", "symbolic-link input");
    // A record file inside the container is a symbolic link: refused.
    let dir = kw.path("with-link");
    copy_tree(&received().join("container-1"), &dir);
    let record = dir.join("records").join(format!("{ORG_DECLARATION}.json"));
    let real = kw.path("real.json");
    std::fs::rename(&record, &real).unwrap();
    std::os::unix::fs::symlink(&real, &record).unwrap();
    refused(
        &kw.run(&["weave", "import", s(&dir)]),
        "KWW-2005",
        "symbolic-link record",
    );
    assert!(store_entries(&kw).is_empty());
    // A hard-linked input: stored as a copy, so changing the other link later changes nothing.
    let hard = kw.path("hard.zip");
    std::fs::hard_link(&zip, &hard).unwrap();
    let before = std::fs::read(&hard).unwrap();
    let out = kw.ok(&["weave", "import", s(&hard)]);
    assert!(out.contains("decision: accepted"), "{out}");
    let id = out
        .lines()
        .find_map(|l| l.strip_prefix("import id: "))
        .unwrap()
        .to_owned();
    let mut changed = before.clone();
    let at = changed.len() - 1;
    changed[at] ^= 1;
    std::fs::write(&zip, &changed).unwrap();
    assert_eq!(
        std::fs::read(&hard).unwrap(),
        changed,
        "the two names share one inode"
    );
    let stored = std::fs::read(
        kw.data
            .join("weave/intake/store")
            .join(&id)
            .join("container.zip"),
    )
    .unwrap();
    assert_eq!(stored, before);
    kw.ok(&["weave", "verify", &id]);
}

/// G6: named fault points (`KW_INTAKE_FAULT`, `test-hooks` builds only) and `kill -9`. After a
/// rerun, stored originals, the import index and the chain heads agree, and one grant has at
/// most one KW-001.
#[cfg(feature = "test-hooks")]
mod faults {
    use super::*;

    const IMPORT_POINTS: [&str; 6] = [
        "I-journal",
        "I-staged",
        "I-before-rename",
        "I-after-rename",
        "I-before-commit",
        "I-after-commit",
    ];
    const DERIVE_POINTS: [&str; 3] = ["D-after-sign", "D-after-admission", "D-before-record"];

    fn faulted(kw: &Kw, point: &str, args: &[&str]) -> Output {
        let out = kw.cmd(args).env("KW_INTAKE_FAULT", point).output().unwrap();
        assert!(
            !out.status.success(),
            "{point}: the run was not interrupted"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("FAULT {point}")),
            "{point}: not reached: {stderr}"
        );
        out
    }

    fn import(kw: &Kw, name: &str) -> String {
        let out = kw.ok(&["weave", "import", s(&received().join(name))]);
        decision(&Output {
            status: std::process::ExitStatus::default(),
            stdout: out.into_bytes(),
            stderr: Vec::new(),
        })
    }

    /// Stored originals == index rows, every one reproduces, no temporary survives, and the chain
    /// heads are exactly the accepted imports nobody else continues. Returns (accepted, pending).
    fn consistent(kw: &Kw) -> (usize, usize) {
        let device = kw_kernel::Device::open(&kw.data).unwrap();
        let conn = device.storage().connection();
        let rows = kw_weave_intake::store::list_imports(conn, None).unwrap();
        let mut ids: Vec<String> = rows.iter().map(|r| r.import_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, store_entries(kw), "index rows vs stored originals");
        let journal: i64 = conn
            .query_row("SELECT count(*) FROM weave_intake_journal", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(journal, 0, "journal rows left");
        let staging = kw.data.join("weave/intake/staging");
        assert_eq!(
            std::fs::read_dir(&staging).map(|d| d.count()).unwrap_or(0),
            0,
            "staging not empty"
        );
        let mut statement = conn
            .prepare("SELECT manifest_digest, import_id FROM weave_chain_heads")
            .unwrap();
        let mut heads: Vec<(String, String)> = statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        drop(statement);
        heads.sort();
        let accepted: Vec<_> = rows.iter().filter(|r| r.state == "accepted").collect();
        let continued: std::collections::BTreeSet<&str> = accepted
            .iter()
            .filter_map(|r| r.previous_import_id.as_deref())
            .collect();
        let mut want: Vec<(String, String)> = accepted
            .iter()
            .filter(|r| !continued.contains(r.import_id.as_str()))
            .map(|r| (r.manifest_digest.clone(), r.import_id.clone()))
            .collect();
        want.sort();
        assert_eq!(heads, want, "chain heads");
        drop(device);
        for id in &ids {
            kw.ok(&["weave", "verify", id]);
        }
        let pending = rows.iter().filter(|r| r.state == "pending").count();
        (accepted.len(), pending)
    }

    fn base() -> Kw {
        let kw = Kw::new();
        kw.ok(&["init"]);
        kw.ok(&[
            "weave",
            "keyset",
            "add",
            s(&received().join("keyset/owner-declaration.json")),
        ]);
        assert_eq!(import(&kw, "container-1"), "decision: accepted");
        kw
    }

    #[test]
    fn import_fault_points_then_rerun() {
        for point in IMPORT_POINTS {
            let kw = base();
            faulted(
                &kw,
                point,
                &["weave", "import", s(&received().join("container-2"))],
            );
            let again = import(&kw, "container-2");
            let want = if point == "I-after-commit" {
                "decision: duplicate"
            } else {
                "decision: accepted"
            };
            assert_eq!(again, want, "{point}");
            assert_eq!(import(&kw, "container-3"), "decision: accepted", "{point}");
            assert_eq!(consistent(&kw), (3, 0), "{point}");
            eprintln!("{point}: interrupted, rerun {again}, consistent");
        }
    }

    #[test]
    fn import_killed_at_random_points_then_rerun() {
        let mut finished = 0;
        for round in 0..10u64 {
            let kw = base();
            let mut child = spawn(
                &kw,
                &["weave", "import", s(&received().join("container-2"))],
            );
            std::thread::sleep(Duration::from_millis(5 + round * 12));
            let _ = child.kill(); // SIGKILL
            let status = child.wait().unwrap();
            if status.success() {
                finished += 1;
            }
            let again = import(&kw, "container-2");
            assert!(
                again == "decision: accepted" || again == "decision: duplicate",
                "{round}: {again}"
            );
            assert_eq!(import(&kw, "container-3"), "decision: accepted", "{round}");
            assert_eq!(consistent(&kw), (3, 0), "{round}");
            eprintln!("kill round {round}: exited {status:?}, rerun {again}, consistent");
        }
        assert!(
            finished < 10,
            "every run finished before the kill; nothing was interrupted"
        );
    }

    #[test]
    fn promote_fault_then_rerun() {
        let kw = Kw::new();
        kw.ok(&["init"]);
        let out = kw.run(&["weave", "import", s(&received().join("container-1"))]);
        assert_eq!(
            out.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let id = stdout
            .lines()
            .find_map(|l| l.strip_prefix("import id: "))
            .unwrap()
            .to_owned();
        kw.ok(&[
            "weave",
            "keyset",
            "add",
            s(&received().join("keyset/owner-declaration.json")),
        ]);
        faulted(&kw, "P-before-judge", &["weave", "pending", "promote", &id]);
        assert_eq!(
            consistent(&kw),
            (0, 1),
            "still pending after the interrupted promote"
        );
        assert!(kw.ok(&["weave", "pending", "list"]).contains(&id));
        let promoted = kw.ok(&["weave", "pending", "promote", &id]);
        assert!(promoted.contains("decision: accepted"), "{promoted}");
        assert_eq!(import(&kw, "container-2"), "decision: accepted");
        assert_eq!(consistent(&kw), (2, 0));
    }

    #[test]
    fn derive_fault_points_then_rerun() {
        for point in DERIVE_POINTS {
            let kw = Kw::ready();
            let key = kw.path("issuer.key");
            let out = kw.path("kw001.json");
            let args = [
                "weave",
                "grant",
                "derive",
                "--grant",
                GRANT2,
                "--issuer-key",
                s(&key),
                "--out",
                s(&out),
            ];
            faulted(&kw, point, &args);
            let rerun = kw.ok(&args);
            assert!(rerun.contains("capability:"), "{point}: {rerun}");
            let second = kw.run(&args);
            assert_eq!(kww(&second), "KWW-3011", "{point}");
            let listed = kw.ok(&["capability", "list"]);
            assert_eq!(
                listed.lines().filter(|l| l.contains("status=")).count(),
                1,
                "{point}: {listed}"
            );
            let device = kw_kernel::Device::open(&kw.data).unwrap();
            let rows: i64 = device
                .storage()
                .connection()
                .query_row("SELECT count(*) FROM weave_grant_derivations", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(rows, 1, "{point}");
            eprintln!("{point}: interrupted, rerun derived, one KW-001");
        }
    }
}
