// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Erasure across accepted imports (ADR 0008): a record live in one accepted import and erased
//! (a `weave.erased` placeholder plus its `weave.erasure` attestation) in another accepted
//! import, through the real `kw` binary (`weave import`, `weave grants`, `weave grant derive`,
//! `weave export --carry-received`).
//!
//! Hyphaweave H1 v1.0.2 (Q34) resolves a reference to `erased` when one verification context
//! holds both the placeholder and the live record. Derivation reads across accepted imports,
//! which is not one H1 context; ADR 0008 makes it fail-closed there: an erasure of the grant,
//! of its evidence, of a revocation of it or of a human key declaration of its granter in an
//! original holding it, attested in any accepted import, refuses derivation with `KWW-3018`
//! (check 13), the grant view lists it, and carrying refuses (`KWW-1006`).
//! Check 12 (`KWW-3013`) no longer stands in for it. These were the ignored KW-Q34 probes of
//! the earlier behaviour; each assertion now pins the decided one.
//!
//! The grants built here are valid until 2099, so the outcome does not depend on the date the
//! tests run (the sample grant windows end on 2026-12-20). Probe 3 uses sample grant-1; check 13
//! and the revocation check both run before the validity window, so its refusal does not depend
//! on the date either. Set `KW_Q34_PROBE_KEEP=<dir>` to keep the crafted containers there (for
//! checking them with the H1 and Python command lines); otherwise they live in the temporary
//! directory.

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

/// A root grant like [`grant`] whose window runs to 2099, so that no test here expires.
fn grant_long(id: &str, ticket: &str) -> Value {
    let mut value = grant(id, ticket, "7");
    value["body"]["grant"]["valid_from"] = json!("2026-11-20T00:00:00.000Z");
    value["body"]["grant"]["valid_until"] = json!("2099-12-31T00:00:00.000Z");
    resign(&mut value, &[&key(AW_ADMIN1_LABEL)]);
    value
}

/// The derivation was refused with `code` and wrote nothing.
fn refused_with(kw: &Kw, derived: &Output, digest: &str, code: &str, what: &str) {
    assert!(!derived.status.success(), "{what}: derivation succeeded");
    assert_eq!(first_kww(derived).as_deref(), Some(code), "{what}");
    let out = kw.root.join(format!("kw001-{}.json", &digest[7..19]));
    assert!(!out.exists(), "{what}: {} written", out.display());
}

/// Control: B erases a record G does not depend on (sample evidence 1; G cites evidence 2). G
/// stays derivable and is derived, so check 13 refuses only for G's own records.
#[test]
fn erasure_of_an_unrelated_record_does_not_refuse() {
    let g = grant_long("g-q34-0", "t-q34-0");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&sample_value(EVIDENCE1), "0");
    let kw = Kw::ready("control0");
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
    assert!(!block.contains("erasure attested"), "{block}");
    assert!(block.contains("derivable: yes"), "{block}");
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
}

/// Probe 1: grant G live in accepted import A, G erased in accepted import B (B does not hold
/// G). In both arrival orders the view lists the erasure and derivation refuses with KWW-3018,
/// not through check 12 (the placeholder is not a second byte string of G).
#[test]
fn q34_probe_1_grant_live_in_one_import_erased_in_another() {
    let g = grant_long("g-q34-1", "t-q34-1");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&g, "1");
    let mut blocks = Vec::new();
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
        assert!(
            block.contains(&format!(
                "erasure attested: grant {digest} erased in accepted import"
            )),
            "{order}: {block}"
        );
        assert!(
            !block.contains("same id, different bytes"),
            "{order}: {block}"
        );
        assert!(
            block.contains("derivable: no [KWW-3018]"),
            "{order}: {block}"
        );
        refused_with(&kw, &derived, &digest, "[KWW-3018]", order);
        blocks.push(block);
    }
    assert_eq!(
        blocks[0], blocks[1],
        "the view does not depend on the order"
    );
}

/// Probe 1c: G derived first, then the import erasing G arrives. The KW-001 stays issued (ADR
/// 0008: an erasure does not withdraw a capability derived before it arrived), the view lists
/// the erasure, and the export with `--carry-received` refuses (KWW-1006) for the erasure, so
/// the erased grant's bytes are not passed on; the export without carrying still works.
#[test]
fn q34_probe_1c_grant_erased_after_derivation() {
    let g = grant_long("g-q34-1c", "t-q34-1c");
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
    let before = kw.run(&[
        "weave",
        "export",
        "--out",
        s(&kw.root.join("carry-before")),
        "--carry-received",
    ]);
    assert!(
        before.status.success(),
        "carrying works before the erasure arrives: {}",
        String::from_utf8_lossy(&before.stderr)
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
        String::from_utf8_lossy(&carry.stderr).trim()
    );
    let plain = kw.run(&["weave", "export", "--out", s(&kw.root.join("plain"))]);
    assert!(block.contains("derived as capability"), "{block}");
    assert!(
        block.contains(&format!(
            "erasure attested: grant {digest} erased in accepted import"
        )),
        "{block}"
    );
    assert!(!block.contains("same id, different bytes"), "{block}");
    assert!(block.contains("derivable: no [KWW-3018]"), "{block}");
    assert!(!carry.status.success());
    assert_eq!(first_kww(&carry).as_deref(), Some("[KWW-1006]"));
    assert!(
        String::from_utf8_lossy(&carry.stderr).contains("erasure attested in an accepted import"),
        "{}",
        String::from_utf8_lossy(&carry.stderr)
    );
    assert!(!kw.root.join("carry").exists());
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
}

/// Probe 2: the evidence of grant G is erased in accepted import B; G and the live evidence are
/// in accepted import A (B holds neither). Check 3 alone would find the evidence in A; check 13
/// refuses (KWW-3018) and the view names the evidence.
#[test]
fn q34_probe_2_evidence_live_in_one_import_erased_in_another() {
    let g = grant_long("g-q34-2", "t-q34-2");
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
    assert!(
        block.contains(&format!(
            "erasure attested: evidence sha256:{EVIDENCE2} erased in accepted import"
        )),
        "{block}"
    );
    assert!(block.contains("derivable: no [KWW-3018]"), "{block}");
    refused_with(&kw, &derived, &digest, "[KWW-3018]", "probe 2");
}

/// Probe 2b: as probe 2, but B also holds G (identical bytes), so both imports hold G and check
/// 1 reads the later chain link: B as A's successor, then A as B's successor. Both orders
/// refuse with the same code (KWW-3018); the outcome no longer follows which import is read.
#[test]
fn q34_probe_2b_outcome_does_not_follow_which_import_is_read() {
    let g = grant_long("g-q34-2b", "t-q34-2b");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&evidence2(), "2b");
    let b_records = [g.clone(), placeholder, erasure];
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
        assert!(
            block.contains(&format!(
                "erasure attested: evidence sha256:{EVIDENCE2} erased in accepted import"
            )),
            "{order}: {block}"
        );
        assert!(
            block.contains("derivable: no [KWW-3018]"),
            "{order}: {block}"
        );
        refused_with(&kw, &derived, &digest, "[KWW-3018]", order);
    }
}

/// Probe 3: the sample revocation of grant-1 (live in sample container-3) is erased in accepted
/// import B. The erasure does not lift the revocation: grant-1 is still refused, now by check
/// 13 (KWW-3018), and the view still lists the revocation next to its erasure.
#[test]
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
    assert!(block.contains("revoked by"), "{block}");
    assert!(
        block.contains(
            "erasure attested: revocation sha256:a9ed6665d08bd3a7923bc8fc0988a27d90a8361ac7a21b29061d7610467f4dad erased in accepted import"
        ),
        "{block}"
    );
    assert!(block.contains("derivable: no [KWW-3018]"), "{block}");
    refused_with(&kw, &derived, GRANT1, "[KWW-3018]", "probe 3");
}

/// Check 12 still counts a placeholder that stands for another record under G's id: B erases
/// G', a grant with G's (origin, id) and other content, never received live. That is one id
/// with two records (KWW-3013), not an erasure of G, so check 13 names nothing.
#[test]
fn placeholder_of_another_record_under_the_same_id_is_check_12() {
    let g = grant_long("g-q34-v", "t-q34-v");
    let other = {
        let mut value = grant_long("g-q34-v", "t-q34-v");
        value["body"]["grant"]["valid_until"] = json!("2098-12-31T00:00:00.000Z");
        resign(&mut value, &[&key(AW_ADMIN1_LABEL)]);
        value
    };
    let digest = digest_of(&g);
    assert_ne!(digest, digest_of(&other));
    let (placeholder, erasure) = erasure_of(&other, "v");
    let kw = Kw::ready("check12");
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
    assert!(block.contains("same id, different bytes"), "{block}");
    assert!(!block.contains("erasure attested"), "{block}");
    assert!(block.contains("derivable: no [KWW-3013]"), "{block}");
    refused_with(&kw, &derived, &digest, "[KWW-3013]", "check 12");
}

/// A placeholder whose `digest` member is `target_digest` under an arbitrary (origin, id, kind),
/// with its `weave.erasure` attestation (as [`erasure_of`], for a target that is not a record
/// here).
fn erasure_raw(
    origin: Value,
    id: &str,
    kind: &str,
    target_digest: &str,
    tag: &str,
) -> (Value, Value) {
    let mut erasure = json!({
        "actor": {"key": AW_ORG_KEY_ID, "type": "organization"},
        "body": {
            "basis": null,
            "erased": {"digest": target_digest, "id": id, "kind": kind, "origin": origin},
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
        "id": id,
        "kind": "weave.erased",
        "origin": origin,
    });
    (placeholder, erasure)
}

/// A in which G is live, then B holding only `placeholder` and `erasure`; both accepted.
fn a_then_b(case: &str, g: &Value, placeholder: Value, erasure: Value) -> Kw {
    let kw = Kw::ready(case);
    let a = kw.container_dir("A");
    let b = kw.container_dir("B");
    aw_container(
        &a,
        std::slice::from_ref(g),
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
    kw
}

/// A placeholder whose `digest` member is a well-formed digest string (H1 section 2.7) other
/// than `sha256:<64 hex>`, of a record nothing here depends on, is accepted by H1 and names no
/// record this device can identify: it is not an erasure of any grant and not unreadable, so an
/// unrelated grant stays derivable and the view lists no erasure (review of KW-Q34-C, jia 3a-3c).
fn placeholder_of_another_digest_form_refuses_nothing(tag: &str, member: &str) {
    let g = grant_long(&format!("g-q34-{tag}"), &format!("t-q34-{tag}"));
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_raw(
        json!({"instance": AW_NODE_KEY_ID, "project": "axioweave"}),
        &format!("unrelated-{tag}"),
        "example.note",
        member,
        tag,
    );
    let kw = a_then_b(&format!("digest-form-{tag}"), &g, placeholder, erasure);
    let listing = kw.ok(&["weave", "grants"]);
    assert!(!listing.contains("erasure attested"), "{tag}: {listing}");
    assert!(!listing.contains("cannot be read"), "{tag}: {listing}");
    let block = kw.grant_block(&digest);
    assert!(block.contains("derivable: yes"), "{tag}: {block}");
    let sample = kw.grant_block(GRANT2);
    assert!(!sample.contains("[KWW-3018]"), "{tag}: {sample}");
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{tag}: {}",
        String::from_utf8_lossy(&derived.stderr)
    );
}

#[test]
fn placeholder_with_a_sha512_digest_refuses_nothing() {
    placeholder_of_another_digest_form_refuses_nothing(
        "3a",
        &format!("sha512:{}", "ab".repeat(64)),
    );
}

#[test]
fn placeholder_with_a_short_sha256_digest_refuses_nothing() {
    placeholder_of_another_digest_form_refuses_nothing(
        "3b",
        &format!("sha256:{}", "ab".repeat(31)),
    );
}

#[test]
fn placeholder_with_another_algorithm_refuses_nothing() {
    placeholder_of_another_digest_form_refuses_nothing(
        "3c",
        &format!("blake3:{}", "cd".repeat(32)),
    );
}

/// Contrast to the three above: a stored placeholder file that is changed or deleted after
/// import cannot be read, and every grant is refused (KWW-3018, "cannot be read") until its
/// bytes are restored.
#[test]
fn changed_or_deleted_placeholder_file_refuses_every_grant() {
    let g = grant_long("g-q34-4", "t-q34-4");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&sample_value(EVIDENCE1), "4");
    let hex = digest_of(&placeholder)["sha256:".len()..].to_owned();
    let kw = a_then_b("unreadable", &g, placeholder, erasure);
    assert!(kw.grant_block(&digest).contains("derivable: yes"));
    let store = kw.data.join("weave/intake/store");
    let file = std::fs::read_dir(&store)
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .path()
                .join("records")
                .join(format!("{hex}.json"))
        })
        .find(|file| file.exists())
        .expect("stored placeholder");
    let original = std::fs::read(&file).unwrap();
    let mut changed: Value = serde_json::from_slice(&original).unwrap();
    changed["digest"] = json!(format!("sha256:{}", "0".repeat(64)));
    std::fs::write(&file, aw_bytes(&changed)).unwrap();
    let block = kw.grant_block(&digest);
    assert!(block.contains("cannot be read"), "changed: {block}");
    refused_with(&kw, &kw.derive(&digest), &digest, "[KWW-3018]", "changed");
    std::fs::remove_file(&file).unwrap();
    let block = kw.grant_block(&digest);
    assert!(block.contains("cannot be read"), "deleted: {block}");
    refused_with(&kw, &kw.derive(&digest), &digest, "[KWW-3018]", "deleted");
    std::fs::write(&file, &original).unwrap();
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "restored: {}",
        String::from_utf8_lossy(&derived.stderr)
    );
}

/// Check 13 runs before check 2: an erased grant whose granter is not a human root (an
/// organization-signed root grant, which check 2 refuses with KWW-3003 on its own) is refused
/// with KWW-3018 once its erasure is attested.
#[test]
fn check_13_comes_before_check_2() {
    let mut g = grant_long("g-q34-org", "t-q34-org");
    g["actor"] = json!({"type": "organization", "key": AW_ORG_KEY_ID});
    resign(&mut g, &[&key(AW_ORG_LABEL)]);
    let digest = digest_of(&g);
    let kw = Kw::ready("check13-before-2");
    let a = kw.container_dir("A");
    aw_container(
        &a,
        std::slice::from_ref(&g),
        None,
        "2026-11-23T12:00:00.000Z",
    );
    assert!(kw.import("A", &a).0.starts_with("decision: accepted"));
    refused_with(
        &kw,
        &kw.derive(&digest),
        &digest,
        "[KWW-3003]",
        "not erased: check 2",
    );
    let (placeholder, erasure) = erasure_of(&g, "org");
    let b = kw.container_dir("B");
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let block = kw.grant_block(&digest);
    assert!(block.contains("derivable: no [KWW-3018]"), "{block}");
    refused_with(
        &kw,
        &kw.derive(&digest),
        &digest,
        "[KWW-3018]",
        "erased: check 13",
    );
}

/// A root grant by admin-2 (window to 2099) and admin-2's human key declaration, both to be
/// held live in accepted import A (KW-DECL-ERASED).
fn admin2_grant_and_declaration(tag: &str) -> (Value, Value) {
    let declaration = human_declaration(AW_ADMIN2_LABEL, "2026-11-22T09:02:00.000Z");
    let g = grant_by(
        AW_ADMIN2_LABEL,
        &format!("g-decl-{tag}"),
        &format!("t-decl-{tag}"),
        "7",
    );
    assert_eq!(
        g["body"]["grant"]["valid_until"],
        "2099-12-31T00:00:00.000Z"
    );
    (g, declaration)
}

fn carry(kw: &Kw, name: &str) -> Output {
    kw.run(&[
        "weave",
        "export",
        "--out",
        s(&kw.root.join(name)),
        "--carry-received",
    ])
}

/// Check 13 covers the granter's human key declaration (KW-DECL-ERASED): G (by admin-2) and
/// admin-2's declaration are live in accepted import A; G is derived and carried. Then
/// accepted import B attests the erasure of that declaration. The view lists it
/// (`erasure attested: declaration ...`, also in the JSON field `erasure_attested`), derivation
/// refuses with KWW-3018, carrying refuses with KWW-1006 and writes nothing, the export without
/// carrying still works.
#[test]
fn granter_declaration_erased_refuses_derivation() {
    let (g, declaration) = admin2_grant_and_declaration("1");
    let digest = digest_of(&g);
    let declaration_digest = digest_of(&declaration);
    let (placeholder, erasure) = erasure_of(&declaration, "decl-1");
    let kw = Kw::ready("decl-erased");
    let a = kw.container_dir("A");
    let b = kw.container_dir("B");
    aw_container(
        &a,
        &[declaration.clone(), g.clone()],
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
    let block = kw.grant_block(&digest);
    assert!(!block.contains("erasure attested"), "{block}");
    assert!(block.contains("derivable: yes"), "{block}");
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
    let before = carry(&kw, "carry-before");
    assert!(
        before.status.success(),
        "carrying works before the erasure arrives: {}",
        String::from_utf8_lossy(&before.stderr)
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let block = kw.grant_block(&digest);
    assert!(
        block.contains(&format!(
            "erasure attested: declaration {declaration_digest} erased in accepted import"
        )),
        "{block}"
    );
    assert!(!block.contains("same id, different bytes"), "{block}");
    assert!(block.contains("derivable: no [KWW-3018]"), "{block}");
    let json: Value = serde_json::from_str(&kw.ok(&["--json", "weave", "grants"])).unwrap();
    let view = json
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["digest"] == digest.as_str())
        .unwrap();
    let lines: Vec<&str> = view["erasure_attested"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "{view}");
    assert!(
        lines[0].starts_with(&format!("declaration {declaration_digest} erased")),
        "{view}"
    );
    assert_eq!(view["derivable"], false, "{view}");
    let again = kw.derive(&digest);
    refused_with(&kw, &again, &digest, "[KWW-3018]", "declaration erased");
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("declaration"),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let refused = carry(&kw, "carry");
    assert!(!refused.status.success());
    assert_eq!(first_kww(&refused).as_deref(), Some("[KWW-1006]"));
    assert!(!kw.root.join("carry").exists());
    let plain = kw.run(&["weave", "export", "--out", s(&kw.root.join("plain"))]);
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
}

/// The erasure arrives first (B, then A holding G and the declaration live): derivation refuses
/// with KWW-3018 and the view lists the declaration, as in the other order.
#[test]
fn granter_declaration_erased_before_the_grant_arrives() {
    let (g, declaration) = admin2_grant_and_declaration("2");
    let digest = digest_of(&g);
    let (placeholder, erasure) = erasure_of(&declaration, "decl-2");
    let kw = Kw::ready("decl-erased-first");
    let a = kw.container_dir("A");
    let b = kw.container_dir("B");
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-22T12:00:00.000Z",
    );
    aw_container(
        &a,
        &[declaration.clone(), g.clone()],
        None,
        "2026-11-23T12:00:00.000Z",
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    assert!(kw.import("A", &a).0.starts_with("decision: accepted"));
    let block = kw.grant_block(&digest);
    assert!(
        block.contains(&format!(
            "erasure attested: declaration {} erased in accepted import",
            digest_of(&declaration)
        )),
        "{block}"
    );
    assert!(block.contains("derivable: no [KWW-3018]"), "{block}");
    refused_with(
        &kw,
        &kw.derive(&digest),
        &digest,
        "[KWW-3018]",
        "declaration erased first",
    );
}

/// Control: a placeholder under the declaration's (origin, id, kind) whose `digest` member is
/// a well-formed digest string other than `sha256:<64 hex>` (the KW-Q34-C-FIX1 rule) names no
/// record here: G stays derivable and the view lists no erasure.
#[test]
fn granter_declaration_placeholder_of_another_digest_form_refuses_nothing() {
    for (tag, member) in [
        ("3a", format!("sha512:{}", "ab".repeat(64))),
        ("3b", format!("sha256:{}", "ab".repeat(31))),
    ] {
        let (g, declaration) = admin2_grant_and_declaration(tag);
        let digest = digest_of(&g);
        let (placeholder, erasure) = erasure_raw(
            origin_of(&declaration),
            declaration["id"].as_str().unwrap(),
            "weave.key.declared",
            &member,
            &format!("decl-{tag}"),
        );
        let kw = Kw::ready(&format!("decl-digest-form-{tag}"));
        let a = kw.container_dir("A");
        let b = kw.container_dir("B");
        aw_container(
            &a,
            &[declaration.clone(), g.clone()],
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
        let listing = kw.ok(&["weave", "grants"]);
        assert!(!listing.contains("erasure attested"), "{tag}: {listing}");
        assert!(!listing.contains("cannot be read"), "{tag}: {listing}");
        let block = kw.grant_block(&digest);
        assert!(block.contains("derivable: yes"), "{tag}: {block}");
        let derived = kw.derive(&digest);
        assert!(
            derived.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&derived.stderr)
        );
        let carried = carry(&kw, "carry");
        assert!(
            carried.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&carried.stderr)
        );
    }
}

/// Control: the erased declaration is another granter's (admin-1's sample declaration). G, by
/// admin-2, stays derivable and is derived and carried; the sample grant-2, by admin-1, is now
/// refused by check 13 (which runs before its validity window, so not by the date) and its view
/// names the declaration.
#[test]
fn erasure_of_another_granters_declaration_does_not_refuse() {
    let (g, declaration) = admin2_grant_and_declaration("4");
    let digest = digest_of(&g);
    let admin1 = sample_value(ADMIN1_DECLARATION);
    let (placeholder, erasure) = erasure_of(&admin1, "decl-4");
    let kw = Kw::ready("decl-other");
    let a = kw.container_dir("A");
    let b = kw.container_dir("B");
    aw_container(
        &a,
        &[declaration.clone(), g.clone()],
        None,
        "2026-11-23T12:00:00.000Z",
    );
    // B holds the organization and node declarations only (admin-1's is what it erases).
    let files: Vec<(String, Vec<u8>)> = {
        let mut files: Vec<(String, Vec<u8>)> = [ORG_DECLARATION, NODE_DECLARATION]
            .iter()
            .map(|hex| (format!("sha256:{hex}"), sample_record(hex)))
            .chain(
                [placeholder, erasure]
                    .iter()
                    .map(|value| (digest_of(value), aw_bytes(value))),
            )
            .collect();
        files.sort();
        files
    };
    write_container(&b, &files, None, "2026-11-24T12:00:00.000Z");
    assert!(kw.import("A", &a).0.starts_with("decision: accepted"));
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let block = kw.grant_block(&digest);
    assert!(!block.contains("erasure attested"), "{block}");
    assert!(block.contains("derivable: yes"), "{block}");
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
    let carried = carry(&kw, "carry");
    assert!(
        carried.status.success(),
        "{}",
        String::from_utf8_lossy(&carried.stderr)
    );
    let sample = kw.grant_block(GRANT2);
    assert!(
        sample.contains(&format!(
            "erasure attested: declaration {} erased in accepted import",
            digest_of(&admin1)
        )),
        "{sample}"
    );
    assert!(sample.contains("derivable: no [KWW-3018]"), "{sample}");
}

/// Same key, two declarations: G (by admin-2) is live in accepted imports A1 and A2, which hold
/// two different declarations of admin-2 (only `recorded_at` differs). B erases the one in A1.
/// Whichever of A1 and A2 arrives later (and so is the original check 1 reads and carrying
/// takes its declaration from), derivation refuses with KWW-3018 and the view names the erased
/// declaration: check 13 takes the granter's declaration of every accepted original holding
/// the grant, so the answer does not follow the arrival order.
#[test]
fn granter_declaration_erased_in_either_holder_refuses_in_both_orders() {
    let g = grant_by(AW_ADMIN2_LABEL, "g-decl-5", "t-decl-5", "7");
    let digest = digest_of(&g);
    let d1 = human_declaration(AW_ADMIN2_LABEL, "2026-11-22T09:02:00.000Z");
    let d2 = human_declaration(AW_ADMIN2_LABEL, "2026-11-23T09:02:00.000Z");
    assert_ne!(digest_of(&d1), digest_of(&d2));
    let mut blocks = Vec::new();
    for order in ["A1 then A2", "A2 then A1"] {
        let (placeholder, erasure) = erasure_of(&d1, "decl-5");
        let kw = Kw::ready(&format!("decl-two-{}", &order[..2]));
        let a1 = kw.container_dir("A1");
        let a2 = kw.container_dir("A2");
        let b = kw.container_dir("B");
        aw_container(
            &a1,
            &[d1.clone(), g.clone()],
            None,
            "2026-11-23T12:00:00.000Z",
        );
        aw_container(
            &a2,
            &[d2.clone(), g.clone()],
            None,
            "2026-11-23T13:00:00.000Z",
        );
        decl_container(
            &b,
            &[placeholder, erasure],
            None,
            "2026-11-24T12:00:00.000Z",
        );
        let (first, second) = if order == "A1 then A2" {
            (("A1", &a1), ("A2", &a2))
        } else {
            (("A2", &a2), ("A1", &a1))
        };
        assert!(
            kw.import(first.0, first.1)
                .0
                .starts_with("decision: accepted")
        );
        assert!(
            kw.import(second.0, second.1)
                .0
                .starts_with("decision: accepted")
        );
        assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
        let block = kw.grant_block(&digest);
        assert!(
            block.contains(&format!(
                "erasure attested: declaration {} erased in accepted import",
                digest_of(&d1)
            )),
            "{order}: {block}"
        );
        assert!(
            block.contains("derivable: no [KWW-3018]"),
            "{order}: {block}"
        );
        refused_with(&kw, &kw.derive(&digest), &digest, "[KWW-3018]", order);
        blocks.push(block);
    }
    assert_eq!(
        blocks[0], blocks[1],
        "the view does not depend on the order"
    );
}

/// The JSON `erasure_attested` lines of one grant (`kw --json weave grants`).
fn erasure_lines(kw: &Kw, digest: &str) -> Vec<String> {
    let json: Value = serde_json::from_str(&kw.ok(&["--json", "weave", "grants"])).unwrap();
    let view = json
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["digest"] == digest)
        .unwrap_or_else(|| panic!("{digest} not in the JSON view"))
        .clone();
    view["erasure_attested"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_owned())
        .collect()
}

/// Carrying refuses with `code` and writes nothing; returns its stderr.
fn carry_refused(kw: &Kw, name: &str, code: &str) -> String {
    let refused = carry(kw, name);
    let stderr = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(!refused.status.success(), "{name}: carrying succeeded");
    assert_eq!(
        first_kww(&refused).as_deref(),
        Some(code),
        "{name}: {stderr}"
    );
    assert!(!kw.root.join(name).exists(), "{name}: wrote a directory");
    stderr
}

/// The record files of a carried directory (`<hex>.json`).
fn carried_files(kw: &Kw, name: &str) -> Vec<String> {
    std::fs::read_dir(kw.root.join(name).join("records"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

/// The stored record file with this digest (in whichever stored original holds it; the
/// callers' digests are held by one original only).
fn stored_record(kw: &Kw, digest: &str) -> PathBuf {
    let hex = &digest["sha256:".len()..];
    let files: Vec<PathBuf> = std::fs::read_dir(kw.data.join("weave/intake/store"))
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .path()
                .join("records")
                .join(format!("{hex}.json"))
        })
        .filter(|file| file.exists())
        .collect();
    assert_eq!(files.len(), 1, "{digest}: {files:?}");
    files[0].clone()
}

/// A1 (holding G and `d1`) then, at least a second later, A2 (holding G and `d2`): A2 is the
/// later import, so the original check 1 reads and carrying takes its declaration from. The
/// pause is what orders them (`imported_at_unix` counts seconds); nothing depends on the date.
fn a1_then_later_a2(kw: &Kw, g: &Value, d1: &Value, d2: &Value) {
    import_holders(kw, g, d1, d2, false);
}

/// The containers A1 (G and `d1`) and A2 (G and `d2`), imported a second apart: A1 first, or
/// A2 first when `a2_first`. The containers are the same bytes either way.
fn import_holders(kw: &Kw, g: &Value, d1: &Value, d2: &Value, a2_first: bool) {
    let a1 = kw.container_dir("A1");
    let a2 = kw.container_dir("A2");
    aw_container(
        &a1,
        &[d1.clone(), g.clone()],
        None,
        "2026-11-23T12:00:00.000Z",
    );
    aw_container(
        &a2,
        &[d2.clone(), g.clone()],
        None,
        "2026-11-23T13:00:00.000Z",
    );
    let (first, second) = if a2_first {
        (("A2", &a2), ("A1", &a1))
    } else {
        (("A1", &a1), ("A2", &a2))
    };
    assert!(
        kw.import(first.0, first.1)
            .0
            .starts_with("decision: accepted")
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(
        kw.import(second.0, second.1)
            .0
            .starts_with("decision: accepted")
    );
}

/// One original holds G (by admin-2) and two human declarations of admin-2. H1 verifies G with
/// the earliest by `(recorded_at, digest)`, which here is the later one in record order (its
/// digest sorts after the other's, so `aw_container` writes it second); carrying passes on the
/// first in record order. Check 13 takes both: erasing either refuses derivation (KWW-3018),
/// the view lists it, and carrying refuses (KWW-1006). Taking only the first in record order
/// lets the erasure of the one H1 used through (review jia M1).
#[test]
fn granter_declaration_erased_h1_used_not_first_in_record_order() {
    let g = grant_by(AW_ADMIN2_LABEL, "g-decl-6", "t-decl-6", "7");
    let digest = digest_of(&g);
    let (early, late) = (0..200)
        .map(|i| {
            (
                human_declaration_with_id(
                    AW_ADMIN2_LABEL,
                    "2026-11-21T09:02:00.000Z",
                    &format!("key-declared-decl-6-early-{i}"),
                ),
                human_declaration_with_id(
                    AW_ADMIN2_LABEL,
                    "2026-11-22T09:02:00.000Z",
                    &format!("key-declared-decl-6-late-{i}"),
                ),
            )
        })
        .find(|(early, late)| digest_of(early) > digest_of(late))
        .expect("a pair whose earlier-recorded declaration sorts after the later one");
    for (case, erased) in [("h1-used", &early), ("first-in-record-order", &late)] {
        let kw = Kw::ready(&format!("decl-two-in-one-{case}"));
        let a = kw.container_dir("A");
        let b = kw.container_dir("B");
        aw_container(
            &a,
            &[early.clone(), late.clone(), g.clone()],
            None,
            "2026-11-23T12:00:00.000Z",
        );
        let (placeholder, erasure) = erasure_of(erased, &format!("decl-6-{case}"));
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
            "{case}: {}",
            String::from_utf8_lossy(&derived.stderr)
        );
        let before = carry(&kw, "carry-before");
        assert!(before.status.success(), "{case}");
        assert!(
            carried_files(&kw, "carry-before")
                .contains(&format!("{}.json", &digest_of(&late)["sha256:".len()..])),
            "{case}: carrying passes on the first in record order"
        );
        assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
        let line = format!(
            "erasure attested: declaration {} erased in accepted import",
            digest_of(erased)
        );
        let block = kw.grant_block(&digest);
        assert!(block.contains(&line), "{case}: {block}");
        assert!(
            block.contains("derivable: no [KWW-3018]"),
            "{case}: {block}"
        );
        let again = kw.derive(&digest);
        refused_with(&kw, &again, &digest, "[KWW-3018]", case);
        assert!(
            String::from_utf8_lossy(&again.stderr).contains(&digest_of(erased)),
            "{case}"
        );
        let stderr = carry_refused(&kw, "carry", "[KWW-1006]");
        assert!(stderr.contains(&digest_of(erased)), "{case}: {stderr}");
    }
}

/// Carrying refuses when the erased declaration is not the one it passes on (review jia L1):
/// G is held by A1 (declaration d1) and the later A2 (d2); G is derived and carried (d2 goes
/// with it, d1 does not). B then erases d1: carrying refuses with KWW-1006 and names d1.
/// Checking only the carried declaration (the shape before KW-DECL-ERASED) would carry it.
#[test]
fn carrying_refuses_when_another_holders_declaration_is_erased() {
    let g = grant_by(AW_ADMIN2_LABEL, "g-decl-7", "t-decl-7", "7");
    let digest = digest_of(&g);
    let d1 = human_declaration(AW_ADMIN2_LABEL, "2026-11-22T09:02:00.000Z");
    let d2 = human_declaration(AW_ADMIN2_LABEL, "2026-11-23T09:02:00.000Z");
    let kw = Kw::ready("decl-carry-nonlatest");
    a1_then_later_a2(&kw, &g, &d1, &d2);
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
    let before = carry(&kw, "carry-before");
    assert!(
        before.status.success(),
        "{}",
        String::from_utf8_lossy(&before.stderr)
    );
    let files = carried_files(&kw, "carry-before");
    assert!(files.contains(&format!("{}.json", &digest_of(&d2)["sha256:".len()..])));
    assert!(!files.contains(&format!("{}.json", &digest_of(&d1)["sha256:".len()..])));
    let b = kw.container_dir("B");
    let (placeholder, erasure) = erasure_of(&d1, "decl-7");
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let stderr = carry_refused(&kw, "carry", "[KWW-1006]");
    assert!(
        stderr.contains(&format!("declaration {}", digest_of(&d1))),
        "{stderr}"
    );
}

/// Both holders' declarations erased (review jia L2): whichever of A1 and A2 arrives later, the
/// view block and the refusal are the same text, the two declaration lines in digest order.
#[test]
fn both_holders_declarations_erased_same_text_in_both_orders() {
    let g = grant_by(AW_ADMIN2_LABEL, "g-decl-8", "t-decl-8", "7");
    let digest = digest_of(&g);
    let d1 = human_declaration(AW_ADMIN2_LABEL, "2026-11-22T09:02:00.000Z");
    let d2 = human_declaration(AW_ADMIN2_LABEL, "2026-11-23T09:02:00.000Z");
    let mut sorted = [digest_of(&d1), digest_of(&d2)];
    sorted.sort();
    let mut blocks = Vec::new();
    let mut refusals = Vec::new();
    for order in ["A1 then A2", "A2 then A1"] {
        let kw = Kw::ready(&format!("decl-both-{}", &order[..2]));
        import_holders(&kw, &g, &d1, &d2, order == "A2 then A1");
        for (n, d) in [("1", &d1), ("2", &d2)] {
            let b = kw.container_dir(&format!("B{n}"));
            let (placeholder, erasure) = erasure_of(d, &format!("decl-8-{n}"));
            decl_container(
                &b,
                &[placeholder, erasure],
                None,
                &format!("2026-11-24T1{n}:00:00.000Z"),
            );
            assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
        }
        let block = kw.grant_block(&digest);
        let first = block.find(&format!("declaration {}", sorted[0]));
        let second = block.find(&format!("declaration {}", sorted[1]));
        assert!(
            first.is_some() && second.is_some() && first < second,
            "{order}: {block}"
        );
        let derived = kw.derive(&digest);
        refused_with(&kw, &derived, &digest, "[KWW-3018]", order);
        blocks.push(block);
        refusals.push(String::from_utf8_lossy(&derived.stderr).into_owned());
    }
    assert_eq!(blocks[0], blocks[1], "the view does not follow the order");
    assert_eq!(
        refusals[0], refusals[1],
        "the refusal does not follow the order"
    );
}

/// Two holders carry byte-identical declarations (the same record in two containers): its
/// erasure is listed once (review jia L3).
#[test]
fn same_declaration_in_two_holders_is_listed_once() {
    let (g, declaration) = admin2_grant_and_declaration("9");
    let digest = digest_of(&g);
    let kw = Kw::ready("decl-same-twice");
    a1_then_later_a2(&kw, &g, &declaration, &declaration);
    let b = kw.container_dir("B");
    let (placeholder, erasure) = erasure_of(&declaration, "decl-9");
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let lines = erasure_lines(&kw, &digest);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("declaration {} erased", digest_of(&declaration))),
        "{lines:?}"
    );
}

/// A declaration file of a holder other than the original check 1 reads cannot be read
/// (review yi, low 1): G is held by A1 (d1) and the later A2 (d2), and is derived. When A1's
/// stored d1 file is deleted, or changed, derivation refuses with KWW-3002 naming it, carrying
/// with KWW-1005, and the view says `derivable: no [KWW-3002 ...]` and lists no erasure: it falls
/// back to the grant, evidence and revocation targets, so even an attested erasure of d2 (the
/// readable holder's) is not listed while d1 cannot be read. Restoring the file restores
/// carrying, and then the erasure of d2 is listed and refuses (KWW-3018).
#[test]
fn unreadable_declaration_of_another_holder_refuses() {
    let g = grant_by(AW_ADMIN2_LABEL, "g-decl-10", "t-decl-10", "7");
    let digest = digest_of(&g);
    let d1 = human_declaration(AW_ADMIN2_LABEL, "2026-11-22T09:02:00.000Z");
    let d2 = human_declaration(AW_ADMIN2_LABEL, "2026-11-23T09:02:00.000Z");
    let kw = Kw::ready("decl-unreadable");
    a1_then_later_a2(&kw, &g, &d1, &d2);
    let derived = kw.derive(&digest);
    assert!(
        derived.status.success(),
        "{}",
        String::from_utf8_lossy(&derived.stderr)
    );
    let file = stored_record(&kw, &digest_of(&d1));
    let original = std::fs::read(&file).unwrap();
    let unreadable = |what: &str| {
        let block = kw.grant_block(&digest);
        assert!(
            block.contains("derivable: no [KWW-3002]"),
            "{what}: {block}"
        );
        assert!(!block.contains("erasure attested"), "{what}: {block}");
        let again = kw.derive(&digest);
        refused_with(&kw, &again, &digest, "[KWW-3002]", what);
        assert!(
            String::from_utf8_lossy(&again.stderr).contains(&digest_of(&d1)),
            "{what}: {}",
            String::from_utf8_lossy(&again.stderr)
        );
        carry_refused(&kw, &format!("carry-{what}"), "[KWW-1005]");
    };
    std::fs::remove_file(&file).unwrap();
    unreadable("deleted");
    std::fs::write(&file, &original).unwrap();
    // Restored: G was derived before, so the carry works again (a second derivation is KWW-3011).
    let restored = carry(&kw, "carry-restored");
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let b = kw.container_dir("B");
    let (placeholder, erasure) = erasure_of(&d2, "decl-10");
    decl_container(
        &b,
        &[placeholder, erasure],
        None,
        "2026-11-24T12:00:00.000Z",
    );
    assert!(kw.import("B", &b).0.starts_with("decision: accepted"));
    let mut changed: Value = serde_json::from_slice(&original).unwrap();
    changed["recorded_at"] = json!("2026-11-22T09:03:00.000Z");
    std::fs::write(&file, aw_bytes(&changed)).unwrap();
    unreadable("changed");
    std::fs::write(&file, &original).unwrap();
    let block = kw.grant_block(&digest);
    assert!(
        block.contains(&format!(
            "erasure attested: declaration {} erased in accepted import",
            digest_of(&d2)
        )),
        "restored: {block}"
    );
    refused_with(&kw, &kw.derive(&digest), &digest, "[KWW-3018]", "restored");
}
