// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Changed weave containers, as a directory and as a zip, records that a trusted key signed
//! although they are odd, and changed sidecars. A container is stored only with the records and
//! the manifest that were signed; a refusal changes nothing but the audit of refusals. See
//! `kw-contract/tests/hostile/mutate.rs` for how to run more of them.

mod common;
#[path = "../../kw-contract/tests/hostile/mutate.rs"]
mod mutate;
mod support;

use common::*;
use kw_bridge_weave::sidecar::{self, BindingStatus};
use kw_bridge_weave::{record, wr};
use kw_kernel::Device;
use kw_weave_intake::error::IntakeError;
use kw_weave_intake::{derive, import, keyset, store::Layout};
use mutate::{LIMITS, Limits, Rng, campaign, check, mutant, mutate_bytes, mutate_value};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use support::*;

const MEMORY: Limits = Limits {
    fixed: 64 << 20,
    ..LIMITS
};

type Files = BTreeMap<String, Vec<u8>>;

fn read_files(root: &Path) -> Files {
    let names = tree(root).into_keys();
    names
        .map(|name| (name.clone(), fs::read(root.join(name)).unwrap()))
        .collect()
}

fn write_files(root: &Path, files: &Files) {
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root).unwrap();
    for (name, bytes) in files {
        let path = root.join(name);
        // A name may be a file and a directory of others; one of them wins.
        if fs::create_dir_all(path.parent().unwrap()).is_ok() {
            let _ = fs::write(path, bytes);
        }
    }
}

/// Everything in the database but the audit of refusals.
fn tables(device: &Device) -> BTreeMap<String, Vec<String>> {
    let conn = device.storage().connection();
    let sql = "SELECT name FROM sqlite_master WHERE type = 'table'";
    let mut names = conn.prepare(sql).unwrap();
    let names = names.query_map([], |row| row.get::<_, String>(0)).unwrap();
    let mut out = BTreeMap::new();
    for name in names.map(Result::unwrap) {
        if name == "weave_intake_audit" || name.starts_with("sqlite_") {
            continue;
        }
        let mut rows = conn.prepare(&format!("SELECT * FROM {name}")).unwrap();
        let columns = rows.column_count();
        let rows = rows.query_map([], |row| {
            let cells =
                (0..columns).map(|index| row.get_ref(index).map(|cell| format!("{cell:?}")));
            Ok(cells.collect::<Result<Vec<_>, _>>()?.join("|"))
        });
        let mut rows: Vec<String> = rows.unwrap().map(Result::unwrap).collect();
        rows.sort();
        out.insert(name, rows);
    }
    out
}

fn stored(device: &Device) -> Vec<PathBuf> {
    let store = Layout::new(device.data_dir()).root.join("store");
    let entries = fs::read_dir(store).unwrap();
    entries.map(|entry| entry.unwrap().path()).collect()
}

struct Bench {
    dir: tempfile::TempDir,
    original: Files,
}

impl Bench {
    /// A device that trusts the owner, and a container that it would accept.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let device = device(&dir.path().join("clean"));
        let layout = Layout::new(device.data_dir());
        layout.ensure().unwrap();
        keyset::add(&layout, &aw_org()).unwrap();
        drop(device);
        let original = read_files(&received().join("container-1"));
        let bench = Self { dir, original };
        bench.reset();
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join("work").join(name)
    }

    fn reset(&self) -> Device {
        let _ = fs::remove_dir_all(self.path("dev"));
        fs::create_dir_all(self.path("")).unwrap();
        copy_dir(&self.dir.path().join("clean"), &self.path("dev"));
        open(&self.path("dev"))
    }

    /// Import what is at `input`, and check what must hold for any answer. True if the device
    /// took it.
    fn import(&self, device: &Device, input: &Path, size: &[u8]) -> bool {
        let before = tables(device);
        let store = stored(device);
        let conn = device.storage().connection();
        let outcome = check(
            size,
            &MEMORY,
            |e: &IntakeError| e.code,
            |_| import::import(conn, device.data_dir(), input, NOW, support::accepted()),
        );
        let outcome = outcome.expect("a foreign container is refused, not an error");
        assert!(outcome.code.is_none_or(mutate::is_code), "{outcome:?}");
        let outside: Vec<_> = tree(&self.path("")).into_keys().collect();
        for name in outside {
            let known = ["dev/", "in/", "in.zip"]
                .iter()
                .any(|at| name.starts_with(at));
            assert!(known, "{name} was written");
        }
        if ["accepted", "pending"].contains(&outcome.decision) {
            let id = outcome.import_id.unwrap();
            let again = import::verify(conn, device.data_dir(), &id).unwrap();
            assert!(again.reproduced());
            return true;
        }
        assert_eq!(outcome.decision, "rejected", "{outcome:?}");
        assert!(outcome.code.is_some());
        assert_eq!(tables(device), before, "{outcome:?}");
        assert_eq!(stored(device), store);
        false
    }
}

/// Change the files of a container.
fn mutate_files(files: &mut Files, rng: &mut Rng) {
    let names: Vec<String> = files.keys().cloned().collect();
    let name = rng.pick(&names).clone();
    let other = files[rng.pick(&names)].clone();
    let bytes = files[&name].clone();
    match rng.below(9) {
        0 => drop(files.remove(&name)),
        1 => drop(files.insert(name, other)),
        2 => {
            files.remove(&name);
            let renamed = [
                name.to_uppercase(),
                format!("{name}.json"),
                name.replace("records", "readable"),
                name.replace(".json", ""),
            ];
            files.insert(rng.pick(&renamed).clone(), bytes);
        }
        3 => {
            let names = [
                "readable/a.txt",
                "previous/manifest.json",
                "records/0.json",
                "records/deep/er/x.json",
                "signatures/other.sig.json",
                ".DS_Store",
                "records/caf\u{e9}.json",
                "extra",
            ];
            files.insert((*rng.pick(&names)).to_owned(), other);
        }
        4 | 5 => {
            let changed = mutate_bytes(&bytes, &[&other], rng);
            files.insert(name, changed);
        }
        _ => {
            let seeds =
                [&bytes, &other].map(|bytes| serde_json::from_slice(bytes).unwrap_or(Value::Null));
            files.insert(name, mutant(&seeds, 0, rng));
        }
    }
}

/// The parts of a container that a signature covers.
fn signed(files: &Files) -> Files {
    let mut files = files.clone();
    files.retain(|name, _| name == "manifest.json" || name.starts_with("records/"));
    files
}

#[test]
fn directories() {
    let bench = Bench::new();
    let mut device = open(&bench.path("dev"));
    let mut accepted = 0;
    campaign("container directory", 30, |rng| {
        let mut files = bench.original.clone();
        for _ in 0..=rng.below(2) {
            mutate_files(&mut files, rng);
        }
        let input = bench.path("in");
        write_files(&input, &files);
        if bench.import(
            &device,
            &input,
            &files.values().flatten().copied().collect::<Vec<_>>(),
        ) {
            assert_eq!(signed(&read_files(&input)), signed(&bench.original));
            accepted += 1;
            device = bench.reset();
        }
    });
    println!("  {accepted} accepted with what was signed unchanged");
}

/// Change the structure of a zip: the fields and the names in its headers.
fn mutate_zip(zip: &mut [u8], rng: &mut Rng) {
    let headers: Vec<usize> = (0..zip.len().saturating_sub(4))
        .filter(|at| zip[*at] == b'P' && zip[at + 1] == b'K' && zip[at + 2] < 7)
        .collect();
    if headers.is_empty() {
        return;
    }
    // The end record is one of many and the most delicate.
    let at = if rng.one_in(4) {
        *headers.last().unwrap()
    } else {
        *rng.pick(&headers)
    };
    let name_at = at + if zip[at + 2] == 1 { 46 } else { 30 };
    match rng.below(4) {
        0 => {
            let names: [&[u8]; 7] = [
                b"../../../escaped",
                b"/escaped",
                b"..\\..\\",
                b"\0",
                b"records/../../x",
                b"./",
                b"C:\\x",
            ];
            let name = rng.pick(&names);
            if name_at + name.len() < zip.len() {
                zip[name_at..name_at + name.len()].copy_from_slice(name);
            }
        }
        // Two members of one name.
        1 => {
            let from = *rng.pick(&headers);
            let from = from + if zip[from + 2] == 1 { 46 } else { 30 };
            if from.max(name_at) + 77 < zip.len() {
                let name = zip[from..from + 77].to_vec();
                zip[name_at..name_at + 77].copy_from_slice(&name);
            }
        }
        _ => {
            let field = (at + 4 + rng.below(42)).min(zip.len() - 1);
            let end = (field + [1, 2, 4][rng.below(3)]).min(zip.len());
            match rng.below(4) {
                0 => zip[field..end].fill(0xff),
                1 => zip[field..end].fill(0),
                2 => zip[field] = zip[field].wrapping_add(1),
                _ => zip[field] = rng.next() as u8,
            }
        }
    }
}

#[test]
fn zips() {
    let bench = Bench::new();
    let mut device = open(&bench.path("dev"));
    let (input, scratch) = (bench.path("in.zip"), bench.dir.path().join("scratch"));
    let mut accepted = 0;
    campaign("container zip", 40, |rng| {
        let mut files = bench.original.clone();
        let structure = !rng.one_in(3);
        if !structure {
            mutate_files(&mut files, rng);
        }
        write_files(&scratch, &files);
        zip_of(&scratch, &input);
        let mut zip = fs::read(&input).unwrap();
        if structure {
            for _ in 0..=rng.below(3) {
                mutate_zip(&mut zip, rng);
            }
            if rng.one_in(4) {
                zip = mutate_bytes(&zip, &[b"PK\x05\x06PK\x01\x02"], rng);
            }
        }
        fs::write(&input, &zip).unwrap();
        if bench.import(&device, &input, &zip) {
            // Its members, read by the code that also reads them for the derivation.
            let conn = device.storage().connection();
            let layout = Layout::new(device.data_dir());
            let sql = "SELECT import_id FROM weave_imports";
            let id: String = conn.query_row(sql, [], |row| row.get(0)).unwrap();
            let original = kw_weave_intake::store::open_original(conn, &layout, &id);
            let original = original.unwrap().unwrap();
            let members = original.members().unwrap();
            for (name, bytes) in signed(&bench.original) {
                assert_eq!(members.member(&name, 1 << 24), Some(bytes), "{name}");
            }
            accepted += 1;
            device = bench.reset();
        }
    });
    println!("  {accepted} accepted with what was signed unchanged");
}

/// A trusted person may sign anything. What is derived from it says the same as the grant.
#[test]
fn odd_grants_with_good_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut device, issuer) = derive_device(root);
    let admin = key(AW_ADMIN1_LABEL);
    let others = [ADMIN1_DECLARATION, EVIDENCE1, EVIDENCE2].map(sample_value);
    let (mut unsigned, mut accepted, mut derived) = (0, 0, 0);
    let mut number = 0;
    campaign("signed grant", 15, |rng| {
        number += 1;
        let mut value = grant(&format!("g-{number}"), &format!("t-{number}"), "7");
        if rng.one_in(3) {
            mutate_value(&mut value, &others, rng);
        } else {
            let part = ["/body", "/body/grant", "/body/grant/scope"][rng.below(3)];
            mutate_value(value.pointer_mut(part).unwrap(), &others, rng);
        }
        let Some(members) = value.as_object_mut() else {
            return;
        };
        members.remove("sigs");
        if record::sign(&mut value, &admin).is_err() || wr::canonical(&value).is_err() {
            unsigned += 1;
            return;
        }
        let input = root.join(format!("in-{number}"));
        aw_container(&input, &[value.clone()], None, "2026-11-23T12:00:00.000Z");
        let before = tables(&device);
        let conn = device.storage().connection();
        let outcome = check(
            b"",
            &MEMORY,
            |e: &IntakeError| e.code,
            |_| import::import(conn, device.data_dir(), &input, NOW, support::accepted()),
        );
        let outcome = outcome.unwrap();
        if outcome.decision != "accepted" {
            assert!(outcome.code.is_some_and(mutate::is_code), "{outcome:?}");
            assert_eq!(tables(&device), before, "{outcome:?}");
            return;
        }
        accepted += 1;
        let before = tables(&device);
        let out = root.join(format!("out-{number}.json"));
        let digest = digest_of(&value);
        let result = check(
            b"",
            &MEMORY,
            |e: &IntakeError| e.code,
            |_| {
                derive::derive(
                    &mut device,
                    &digest,
                    &issuer,
                    &out,
                    NOW,
                    support::accepted(),
                )
            },
        );
        if result.is_err() {
            assert_eq!(tables(&device)["events"], before["events"]);
            assert_eq!(tables(&device)["capabilities"], before["capabilities"]);
            assert!(!out.exists());
            return;
        }
        derived += 1;
        let envelope: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
        let granted = &value["body"]["grant"];
        let scope: Vec<&str> = granted["scope"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_str().unwrap())
            .collect();
        let quantity = envelope["capability"]["maximum_quantity"].as_u64().unwrap();
        for (name, said) in [
            (
                "ticket_ref",
                envelope["capability"]["ticket_ref"].as_str().unwrap(),
            ),
            ("maximum_quantity", &quantity.to_string()),
        ] {
            let prefix = format!("koinoweave.{name}=");
            let mut entries = scope.iter().filter_map(|entry| entry.strip_prefix(&prefix));
            assert_eq!(entries.next(), Some(said));
            assert_eq!(entries.next(), None);
        }
        assert_eq!(envelope["source"]["record_digest"], digest);
        assert_eq!(
            value["actor"],
            json!({"type": "human", "key": AW_ADMIN1_KEY_ID})
        );
        assert_eq!(value["body"]["action"], "grant");
        assert_eq!(envelope["constraints"]["not_before"], granted["valid_from"]);
        assert_eq!(
            envelope["constraints"]["expires_at"],
            granted["valid_until"]
        );
    });
    assert!(device.verify_replay().is_ok());
    println!("  {unsigned} could not be signed, {accepted} accepted, {derived} derived");
}

#[test]
fn sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let samples = repo().join("fixtures/weave-record/j3");
    let input = dir.path().join("in");
    copy_dir(&samples.join("export-plain"), &input);
    let path = sidecar::path_of(&input);
    let original = fs::read(sidecar::path_of(&samples.join("export-plain"))).unwrap();
    let original: Value = serde_json::from_slice(&original).unwrap();
    let other = fs::read(sidecar::path_of(&samples.join("export-carry"))).unwrap();
    let device = device(&dir.path().join("dev"));
    let id = import_at(&device, &input).import_id.unwrap();
    let status = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        let conn = device.storage().connection();
        let status = check(
            bytes,
            &MEMORY,
            |e: &IntakeError| e.code,
            |_| import::binding(conn, device.data_dir(), &input, &id),
        );
        status.unwrap().unwrap()
    };
    let expected = status(original.to_string().as_bytes());
    assert!(
        matches!(expected, BindingStatus::Established { .. }),
        "{expected:?}"
    );
    let seeds = [original, serde_json::from_slice(&other).unwrap()];
    let before = tables(&device);
    let mut established = 0;
    campaign("sidecar beside a container", 200, |rng| {
        let input = mutant(&seeds, usize::from(rng.one_in(5)), rng);
        let said = status(&input);
        if let BindingStatus::Established { .. } = said {
            established += 1;
            assert_eq!(said, expected);
        }
    });
    println!("  {established} say the same as the original");
    assert_eq!(tables(&device), before);
}
