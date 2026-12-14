// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! KW-Q34 probe: a record live in one accepted import and erased (a `weave.erased` placeholder
//! plus its `weave.erasure` attestation) in another accepted import, through the real `kw`
//! binary (`weave import`, `weave grants`, `weave grant derive`, `weave export
//! --carry-received`).
//!
//! Hyphaweave H1 v1.0.2 (Q34) resolves a reference to `erased` when one verification context
//! holds both the placeholder and the live record. Koinoweave's derivation reads across
//! accepted imports, which is not one H1 context, and ADR 0007 keeps erasure out of this slice
//! ("F9 erasure | not in this slice"). These tests pin what the binary does **today**; they are
//! `#[ignore]` because the behaviour they record is not a decided requirement. A later slice
//! that decides cross-import erasure turns them into positive tests (the comment on each
//! assertion says which way it would flip). Run with `-- --ignored --nocapture`.
//!
//! Set `KW_Q34_PROBE_KEEP=<dir>` to keep the crafted containers there (for checking them with
//! the H1 and Python command lines); otherwise they live in the temporary directory.

#[path = "../../../crates/kw-weave-intake/tests/common/mod.rs"]
mod common;

use common::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Kw {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    data: PathBuf,
    home: PathBuf,
    keep: Option<PathBuf>,
    case: String,
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

impl Kw {
    /// `kw init`, the AW organization declaration in the keyset, the three J2a containers, a KW
    /// owner, a co-signed device and a registered issuer (test seed).
    fn ready(case: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let keep = std::env::var_os("KW_Q34_PROBE_KEEP").map(PathBuf::from);
        let kw = Kw {
            data: root.join("dev"),
            root,
            home,
            _tmp: tmp,
            keep,
            case: case.to_owned(),
        };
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
        let own = kw.root.join("own");
        kw.ok(&["weave", "owner", "init", "--out", s(&own)]);
        kw.ok(&["weave", "owner", "cosign", "--owner-dir", s(&own)]);
        let key = kw.root.join("issuer.key");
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
        let cosigned = kw.root.join("issuer.cosigned.json");
        kw.ok(&[
            "weave",
            "owner",
            "cosign-program",
            "--owner-dir",
            s(&own),
            "--declaration",
            s(&kw.root.join("issuer.key.declaration.json")),
            "--out",
            s(&cosigned),
        ]);
        kw.ok(&["weave", "issuer", "ingest", s(&cosigned)]);
        kw
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kw"))
            .arg("--data-dir")
            .arg(&self.data)
            .args(args)
            .env("HOME", &self.home)
            .env_remove("KW_DATA_DIR")
            .env_remove("KW_TEST_NOW")
            .env_remove("KW_INTAKE_FAULT")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "kw {args:?}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Where a crafted container of this case is written.
    fn container_dir(&self, name: &str) -> PathBuf {
        match &self.keep {
            Some(keep) => keep.join(&self.case).join(name),
            None => self.root.join(name),
        }
    }

    /// Import a crafted container; print and return the decision line and the exit code.
    fn import(&self, name: &str, dir: &Path) -> (String, Option<i32>) {
        let out = self.run(&["weave", "import", s(dir)]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let decision = stdout
            .lines()
            .find(|l| l.starts_with("decision: "))
            .unwrap_or("(no decision line)")
            .to_owned();
        eprintln!(
            "[{}] kw weave import {name}: exit {:?}, {decision}{}",
            self.case,
            out.status.code(),
            first_kww(&out).map_or(String::new(), |c| format!(", stderr {c}"))
        );
        (decision, out.status.code())
    }

    fn derive(&self, digest: &str) -> Output {
        let out = self.root.join(format!("kw001-{}.json", &digest[7..19]));
        let _ = std::fs::remove_file(&out);
        let result = self.run(&[
            "weave",
            "grant",
            "derive",
            "--grant",
            digest,
            "--issuer-key",
            s(&self.root.join("issuer.key")),
            "--out",
            s(&out),
        ]);
        eprintln!(
            "[{}] kw weave grant derive --grant {}: exit {:?}, {}",
            self.case,
            &digest[..19],
            result.status.code(),
            first_kww(&result).unwrap_or_else(|| last_line(&result.stdout))
        );
        result
    }

    /// The `kw weave grants` paragraph of one grant digest (printed).
    fn grant_block(&self, digest: &str) -> String {
        let listing = self.ok(&["weave", "grants"]);
        let mut lines = listing.lines().skip_while(|l| !l.starts_with(digest));
        let mut block = vec![
            lines
                .next()
                .unwrap_or_else(|| panic!("{digest} not listed: {listing}")),
        ];
        block.extend(lines.take_while(|l| l.starts_with("  ")));
        let block = block.join("\n");
        eprintln!(
            "[{}] kw weave grants (block of {}):\n{block}",
            self.case,
            &digest[..19]
        );
        block
    }
}

fn first_kww(out: &Output) -> Option<String> {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .find(|l| l.starts_with("kw error: [KWW-"))
        .map(|l| l["kw error: ".len().."kw error: [KWW-0000]".len()].to_owned())
}

fn last_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .last()
        .unwrap_or("")
        .to_owned()
}

fn origin_of(value: &Value) -> Value {
    value["origin"].clone()
}

/// The `weave.erasure` attestation (signed by the AW organization key, a direct signer under
/// §10.2) and the `weave.erased` placeholder (§4.5) for `target`.
fn erasure_of(target: &Value, tag: &str) -> (Value, Value) {
    let target_digest = digest_of(target);
    let mut erasure = json!({
        "actor": {"key": AW_ORG_KEY_ID, "type": "organization"},
        "body": {
            "basis": null,
            "erased": {
                "digest": target_digest,
                "id": target["id"],
                "kind": target["kind"],
                "origin": origin_of(target),
            },
            "reason": "data-subject-request",
            "reason_note": null,
        },
        "format": "weave-record/1",
        "id": format!("erasure-q34-{tag}"),
        "kind": "weave.erasure",
        "labels": {"sensitivity": "public"},
        "origin": {"instance": AW_NODE_KEY_ID, "project": "axioweave"},
        "recorded_at": "2026-11-24T09:00:00.000Z",
        "stage": "accepted",
    });
    resign(&mut erasure, &[&key(AW_ORG_LABEL)]);
    let placeholder = json!({
        "attestation": {
            "digest": digest_of(&erasure),
            "id": erasure["id"],
            "kind": "weave.erasure",
            "origin": origin_of(&erasure),
        },
        "digest": target_digest,
        "format": "weave-record/1",
        "id": target["id"],
        "kind": "weave.erased",
        "origin": origin_of(target),
    });
    (placeholder, erasure)
}

/// An Axioweave-origin container holding the three sample declarations plus `records` (no
/// sample evidence, so the evidence can be erased here). Returns the manifest bytes.
fn decl_container(out: &Path, records: &[Value], previous: Option<&[u8]>, at: &str) -> Vec<u8> {
    let mut files: Vec<(String, Vec<u8>)> = [ORG_DECLARATION, NODE_DECLARATION, ADMIN1_DECLARATION]
        .iter()
        .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
        .collect();
    for value in records {
        files.push((digest_of(value), aw_bytes(value)));
    }
    files.sort();
    files.dedup_by(|a, b| a.0 == b.0);
    write_container(out, &files, previous, at)
}

fn evidence2() -> Value {
    sample_value(EVIDENCE2)
}

/// Probe 1: grant G live in accepted import A, G erased in accepted import B (B does not hold
/// G). Both arrival orders.
#[test]
#[ignore = "KW-Q34 probe: records today's cross-import erasure behaviour, not a decided rule"]
fn q34_probe_1_grant_live_in_one_import_erased_in_another() {
    let g = grant("g-q34-1", "t-q34-1", "7");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&g, "1");
    for order in ["a-then-b", "b-then-a"] {
        let kw = Kw::ready(&format!("probe1-{order}"));
        let a = kw.container_dir("A");
        let b = kw.container_dir("B");
        aw_container(
            &a,
            std::slice::from_ref(&g),
            None,
            "2026-11-23T12:00:00.000Z",
        );
        decl_container(
            &b,
            &[placeholder.clone(), erasure.clone()],
            None,
            "2026-11-24T12:00:00.000Z",
        );
        let steps: [(&str, &Path); 2] = if order == "a-then-b" {
            [("A", &a), ("B", &b)]
        } else {
            [("B", &b), ("A", &a)]
        };
        for (name, dir) in steps {
            let (decision, _) = kw.import(name, dir);
            assert!(
                decision.starts_with("decision: accepted"),
                "{order} {name}: {decision}"
            );
        }
        let block = kw.grant_block(&digest);
        let derived = kw.derive(&digest);
        // Today: refused only through check 12 — the placeholder shares G's (origin, id) and
        // its file bytes differ, so it reads as "same id, different bytes" (KWW-3013), not as
        // an erasure. A fix that reads placeholders would refuse for the erasure itself.
        assert!(
            block.contains("same id, different bytes"),
            "{order}: {block}"
        );
        assert!(
            block.contains("derivable: no [KWW-3013]"),
            "{order}: {block}"
        );
        assert_eq!(
            first_kww(&derived).as_deref(),
            Some("[KWW-3013]"),
            "{order}"
        );
    }
}

/// Probe 1c: G derived first, then the import erasing G arrives; the export with
/// `--carry-received` and the grant view afterwards.
#[test]
#[ignore = "KW-Q34 probe: records today's cross-import erasure behaviour, not a decided rule"]
fn q34_probe_1c_grant_erased_after_derivation() {
    let g = grant("g-q34-1c", "t-q34-1c", "7");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&g, "1c");
    let kw = Kw::ready("probe1c");
    let a = kw.container_dir("A");
    let b = kw.container_dir("B");
    aw_container(
        &a,
        std::slice::from_ref(&g),
        None,
        "2026-11-23T12:00:00.000Z",
    );
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("A", &a).0.starts_with("decision: accepted"));
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let block = kw.grant_block(&digest);
    let carry = kw.run(&[
        "weave",
        "export",
        "--out",
        s(&kw.root.join("carry")),
        "--carry-received",
    ]);
    eprintln!(
        "[probe1c] kw weave export --carry-received: exit {:?}, {}",
        carry.status.code(),
        first_kww(&carry).unwrap_or_else(|| last_line(&carry.stdout))
    );
    let plain = kw.run(&["weave", "export", "--out", s(&kw.root.join("plain"))]);
    eprintln!(
        "[probe1c] kw weave export (no carry): exit {:?}, {}",
        plain.status.code(),
        first_kww(&plain).unwrap_or_else(|| last_line(&plain.stdout))
    );
    // Today: the KW-001 stays issued (revocation of issued capabilities is another slice); the
    // view flags "same id, different bytes" and carrying refuses the whole export (KWW-1006)
    // through check 12, so the erased grant's bytes are not passed on.
    assert!(block.contains("same id, different bytes"), "{block}");
    assert_eq!(first_kww(&carry).as_deref(), Some("[KWW-1006]"));
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
}

/// Probe 2: the evidence of grant G is erased in accepted import B; G and the live evidence are
/// in accepted import A (B holds neither G nor the evidence).
#[test]
#[ignore = "KW-Q34 probe: records today's cross-import erasure behaviour, not a decided rule"]
fn q34_probe_2_evidence_live_in_one_import_erased_in_another() {
    let g = grant("g-q34-2", "t-q34-2", "7");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&evidence2(), "2");
    let kw = Kw::ready("probe2");
    let a = kw.container_dir("A");
    let b = kw.container_dir("B");
    aw_container(
        &a,
        std::slice::from_ref(&g),
        None,
        "2026-11-23T12:00:00.000Z",
    );
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("A", &a).0.starts_with("decision: accepted"));
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let block = kw.grant_block(&digest);
    let derived = kw.derive(&digest);
    // Today: found-first across imports — check 3 reads the evidence in A only, so G is
    // derivable and derived although B attests the evidence's erasure. Under "placeholder
    // first" across accepted imports this flips to a refusal (KWW-3004).
    assert!(block.contains("derivable: yes"), "{block}");
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
}

/// Probe 2b: as probe 2, but B also holds G (identical bytes), so both imports hold G and the
/// one read by check 1 decides. Which one is read follows the chain position: B as A's
/// successor, then A as B's successor.
#[test]
#[ignore = "KW-Q34 probe: records today's cross-import erasure behaviour, not a decided rule"]
fn q34_probe_2b_outcome_follows_which_import_is_read() {
    let g = grant("g-q34-2b", "t-q34-2b", "7");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&evidence2(), "2b");
    let b_records = [g.clone(), placeholder, erasure];
    let mut outcomes = Vec::new();
    for order in ["b-succeeds-a", "a-succeeds-b"] {
        let kw = Kw::ready(&format!("probe2b-{order}"));
        let a = kw.container_dir("A");
        let b = kw.container_dir("B");
        let steps: [(&str, &Path); 2] = if order == "b-succeeds-a" {
            let ma = aw_container(
                &a,
                std::slice::from_ref(&g),
                None,
                "2026-11-23T12:00:00.000Z",
            );
            decl_container(&b, &b_records, Some(&ma), "2026-11-24T12:00:00.000Z");
            [("A", &a), ("B", &b)]
        } else {
            let mb = decl_container(&b, &b_records, None, "2026-11-23T12:00:00.000Z");
            aw_container(
                &a,
                std::slice::from_ref(&g),
                Some(&mb),
                "2026-11-24T12:00:00.000Z",
            );
            [("B", &b), ("A", &a)]
        };
        for (name, dir) in steps {
            let (decision, _) = kw.import(name, dir);
            assert!(
                decision.starts_with("decision: accepted"),
                "{order} {name}: {decision}"
            );
        }
        let block = kw.grant_block(&digest);
        let derived = kw.derive(&digest);
        outcomes.push((order, block, first_kww(&derived), derived.status.success()));
    }
    // Today: the same two accepted imports give opposite answers depending on which one is the
    // later chain link. B read (it succeeds A): check 3 sees the placeholder's `erased` verdict
    // and refuses (KWW-3004). A read (it succeeds B): G is derived. A fix makes both refuse.
    assert_eq!(
        outcomes[0].2.as_deref(),
        Some("[KWW-3004]"),
        "{:?}",
        outcomes[0]
    );
    assert!(outcomes[1].3, "{:?}", outcomes[1]);
}

/// Probe 3: the sample revocation of grant-1 (live in sample container-3) is erased in accepted
/// import B.
#[test]
#[ignore = "KW-Q34 probe: records today's cross-import erasure behaviour, not a decided rule"]
fn q34_probe_3_revocation_live_in_one_import_erased_in_another() {
    let revocation =
        sample_value("a9ed6665d08bd3a7923bc8fc0988a27d90a8361ac7a21b29061d7610467f4dad");
    assert_eq!(revocation["body"]["action"], "revoke");
    let (placeholder, erasure) = erasure_of(&revocation, "3");
    let kw = Kw::ready("probe3");
    let b = kw.container_dir("B");
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let block = kw.grant_block(GRANT1);
    let derived = kw.derive(GRANT1);
    // Today: found-first across imports, in the fail-closed direction — check 4 still finds the
    // live revocation in container-3 and refuses (KWW-3005). Under "placeholder first" the
    // revocation would be `erased`, not a valid revocation in force, and grant-1 would no longer
    // be refused by check 4.
    assert!(block.contains("revoked by"), "{block}");
    assert_eq!(first_kww(&derived).as_deref(), Some("[KWW-3005]"));
}
