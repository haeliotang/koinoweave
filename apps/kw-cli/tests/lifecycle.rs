// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The life of a device key through the `kw` binary: two devices and an issuer exchange
//! deliveries while the first device rotates its key, loses it to a thief and recovers.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;
mod support;

use serde_json::Value;
use std::path::{Path, PathBuf};
use support::{SUITE, command, ok, s, text};
use tempfile::TempDir;

const POLICY: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const EVIDENCE: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// The value of a `name: value` line.
fn field(output: &str, name: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no `{name}` in {output}"))
        .to_owned()
}

fn fails(root: &Path, args: &[&str], code: &str) -> String {
    let out = command(root, args).output().unwrap();
    let all = text(&out);
    assert_eq!(out.status.code(), Some(1), "kw {args:?}: {all}");
    assert!(
        all.contains(&format!("kw error: [{code}]")),
        "{code}: {all}"
    );
    all
}

fn json(root: &Path, args: &[&str]) -> Value {
    let mut all = vec!["--json"];
    all.extend(args);
    serde_json::from_str(&ok(root, &all)).unwrap()
}

struct World {
    dir: TempDir,
    issuer: String,
    witness: String,
}

impl World {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A test identity `name`; returns its id.
    fn identity(root: &Path, name: &str) -> String {
        let out = root.join(name);
        let made = ok(
            root,
            &["dev", "identity", "--out", s(&out), "--suite", SUITE],
        );
        field(&made, "identity_id")
    }

    /// Trust the issuer, know the witness and the time.
    fn configure(&self, root: &Path) {
        let now = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        ok(root, &["time", "anchor", "--at", &now]);
        ok(
            root,
            &[
                "trust",
                "add",
                "--identity-id",
                &self.issuer,
                "--records",
                s(&self.path("issuer/identity.json")),
                "--policy-digest",
                POLICY,
                "--accept-unestablished-provenance",
            ],
        );
        self.add_peer(
            root,
            &self.witness,
            &self.path("witness/identity.json"),
            "witness",
        );
    }

    fn add_peer(&self, root: &Path, id: &str, records: &Path, role: &str) {
        ok(
            root,
            &[
                "peer",
                "add",
                "--identity-id",
                id,
                "--records",
                s(records),
                "--role",
                role,
            ],
        );
    }

    /// A capability for `ticket`, admitted by the device in `root`; returns its digest.
    fn admitted(&self, root: &Path, ticket: &str) -> String {
        let file = self.path(&format!("{ticket}.json"));
        let made = ok(
            root,
            &[
                "dev",
                "issue-capability",
                "--issuer",
                s(&self.path("issuer")),
                "--policy-digest",
                POLICY,
                "--ticket-ref",
                ticket,
                "--max-quantity",
                "4",
                "--min-witnesses",
                "1",
                "--out",
                s(&file),
            ],
        );
        let report = ok(root, &["capability", "import", "--file", s(&file)]);
        assert!(report.contains("-> ADMITTED"), "{report}");
        field(&made, "digest")
    }

    /// Deliver one ration with a witness; returns the receipt.
    fn deliver(&self, root: &Path, capability: &str) -> Value {
        let (proposal, signature) = (root.join("proposal.json"), root.join("signature.json"));
        ok(
            root,
            &[
                "delivery",
                "prepare",
                "--capability",
                capability,
                "--item",
                "food-1",
                "--quantity",
                "1",
                "--evidence-digest",
                EVIDENCE,
                "--witness",
                &self.witness,
                "--out",
                s(&proposal),
            ],
        );
        ok(
            root,
            &[
                "dev",
                "witness-sign",
                "--proposal",
                s(&proposal),
                "--witness",
                s(&self.path("witness")),
                "--out",
                s(&signature),
            ],
        );
        let receipt = json(
            root,
            &[
                "delivery",
                "commit",
                "--proposal",
                s(&proposal),
                "--witness-sig",
                s(&signature),
            ],
        );
        assert_eq!(receipt["verified_witness_count"], 1);
        receipt
    }
}

/// Carry every receipt of `from` to `to`. The exit code tells if one was rejected.
fn carry(from: &Path, to: &Path) -> Value {
    let bundle = from.join("bundle.json");
    ok(from, &["receipt", "export", "--out", s(&bundle)]);
    let args = ["--json", "receipt", "import", "--file", s(&bundle)];
    let out = command(to, &args).output().unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rejected = report["receipts_rejected"] != 0;
    assert_eq!(out.status.code(), Some(rejected.into()), "{}", text(&out));
    report
}

fn replay(root: &Path) {
    let report = json(root, &["replay"]);
    assert_eq!(report["projections_match"], true, "{report}");
    assert_eq!(report["chain_ok"], true, "{report}");
}

#[test]
fn two_devices_deliver_through_a_rotation_and_a_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    support::copy_dir(support::DEVICE.path(), &a);
    support::init(&b);
    let world = World {
        issuer: World::identity(dir.path(), "issuer"),
        witness: World::identity(dir.path(), "witness"),
        dir,
    };
    world.configure(&a);
    world.configure(&b);
    ok(
        &a,
        &[
            "stock",
            "add",
            "--item-id",
            "food-1",
            "--class",
            "FOOD",
            "--unit",
            "RATION",
            "--quantity",
            "10",
        ],
    );
    let id_file = a.join("identity.json");
    let id = field(
        &ok(&a, &["identity", "export", "--out", s(&id_file)]),
        "identity_id",
    );
    world.add_peer(&b, &id, &id_file, "executor");

    // The first key.
    let first = world.admitted(&a, "first");
    assert_eq!(world.deliver(&a, &first)["executor_key_epoch"], 0);
    assert_eq!(carry(&a, &b)["receipts_imported"], 1);

    // Rotation. The other device learns the new key from the records.
    let checkpoint = a.join("checkpoint.json");
    let accept_until = "2100-01-01T00:00:00Z";
    ok(
        &a,
        &[
            "identity",
            "rotate",
            "--accept-until",
            accept_until,
            "--checkpoint-out",
            s(&checkpoint),
        ],
    );
    ok(&a, &["identity", "export", "--out", s(&id_file)]);
    let report = json(&b, &["identity", "import", "--records", s(&id_file)]);
    assert_eq!(report[0]["records_added"], 1, "{report}");
    let second = world.admitted(&a, "second");
    assert_eq!(world.deliver(&a, &second)["executor_key_epoch"], 1);
    let report = carry(&a, &b);
    assert_eq!(report["receipts_imported"], 1, "{report}");
    assert_eq!(report["receipts_duplicate"], 1, "{report}");

    // A thief copies the whole device and goes on delivering.
    let thief = world.path("thief");
    support::copy_dir(&a, &thief);
    let stolen = world.admitted(&thief, "stolen");
    world.deliver(&thief, &stolen);
    let forged = thief.join("checkpoint.json");
    ok(
        &thief,
        &["ledger", "checkpoint", "create", "--out", s(&forged)],
    );

    // The owner recovers.
    let out = command(
        &a,
        &[
            "identity",
            "recover",
            "--recovery-file",
            s(&a.join("dev.recovery")),
            "--passphrase-file",
            s(&a.join("passphrase")),
            "--recovery-out",
            s(&a.join("dev.recovery-2")),
            "--reason",
            "key-compromise",
            "--checkpoint",
            s(&checkpoint),
            "--confirm",
        ],
    )
    .output()
    .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let warnings = String::from_utf8_lossy(&out.stderr);
    assert!(
        warnings.contains(kw_kernel::OUTDATED_RECOVERY_WARNING),
        "{warnings}"
    );
    assert!(
        warnings.contains(kw_kernel::UNKNOWN_USE_WARNING),
        "{warnings}"
    );
    // The others already have these receipts, but this device cannot know that.
    let lost = kw_kernel::COMPROMISED_RECEIPTS_WARNING;
    assert!(warnings.contains(lost), "{warnings}");
    let bundle = a.join("after.json");
    let out = command(&a, &["receipt", "export", "--out", s(&bundle)])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains(lost), "{}", text(&out));
    ok(&a, &["identity", "export", "--out", s(&id_file)]);
    ok(&b, &["identity", "import", "--records", s(&id_file)]);

    // Nothing more from the stolen key, while its earlier receipts stay.
    let report = carry(&thief, &b);
    assert_eq!(report["receipts_imported"], 0, "{report}");
    assert_eq!(report["receipts_rejected"], 1, "{report}");
    let third = world.admitted(&a, "third");
    assert_eq!(world.deliver(&a, &third)["executor_key_epoch"], 65_536);
    let report = carry(&a, &b);
    assert_eq!(report["receipts_imported"], 1, "{report}");
    assert_eq!(report["receipts_duplicate"], 2, "{report}");
    assert_eq!(report["receipts_rejected"], 0, "{report}");
    let receipts = json(&b, &["receipt", "list"]);
    assert_eq!(receipts.as_array().unwrap().len(), 3);

    let summary = json(&b, &["reconcile"]);
    assert_eq!(summary["report"]["conflicts_total"], 0, "{summary}");
    // The thief's receipt is shown for review and changes nothing.
    let unaccepted = &summary["unaccepted_receipts"];
    assert_eq!(unaccepted.as_array().unwrap().len(), 1, "{summary}");
    assert_eq!(unaccepted[0]["codes"], serde_json::json!(["KW-8009"]));
    assert_eq!(&json(&b, &["status"])["unaccepted_receipts"], unaccepted);
    for command in ["reconcile", "status"] {
        let shown = ok(&b, &[command]);
        assert!(
            shown.contains("unaccepted receipts: 1 (needs review"),
            "{shown}"
        );
        assert!(shown.contains(unaccepted[0]["receipt_digest"].as_str().unwrap()));
    }
    replay(&a);
    replay(&b);

    // The checkpoint from before the theft still matches; the thief's does not, and on another
    // device it says nothing.
    let verify = |root: &Path, file: &Path| {
        command(root, &["ledger", "checkpoint", "verify", "--file", s(file)])
            .output()
            .unwrap()
    };
    let matching = verify(&a, &checkpoint);
    assert!(matching.status.success(), "{}", text(&matching));
    assert!(text(&matching).contains("outcome: MATCH"));
    let mismatch = fails(
        &a,
        &["ledger", "checkpoint", "verify", "--file", s(&forged)],
        "KW-4006",
    );
    assert!(mismatch.contains("outcome: MISMATCH"), "{mismatch}");
    let other = verify(&b, &checkpoint);
    assert_eq!(other.status.code(), Some(1));
    assert!(text(&other).contains("OTHER_LEDGER"), "{}", text(&other));

    // End of trust and of a role are final, and the ledger still replays.
    ok(
        &b,
        &[
            "peer",
            "revoke",
            "--identity-id",
            &id,
            "--role",
            "executor",
            "--reason",
            "test",
        ],
    );
    ok(
        &a,
        &[
            "trust",
            "revoke",
            "--identity-id",
            &world.issuer,
            "--reason",
            "test",
        ],
    );
    let capabilities = json(&a, &["capability", "list"]);
    for capability in capabilities.as_array().unwrap() {
        assert_ne!(capability["authority_state"], "VALID", "{capability}");
    }
    replay(&a);
    replay(&b);
}
