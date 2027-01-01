// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The public vectors of `weave-record/2` at the pinned commit: the report that this crate gets is
//! the expected one byte for byte, and `kw weave2 import` takes a container if and only if that
//! report allows it.
//!
//! Run with `KW_WEAVE_2_VECTORS=<the vectors-v2 directory of hyphaweave b8f313a>`:
//! `cargo test -p kw-weave-intake --test vectors_2 -- --ignored`.

mod common;
mod support;

use hyphaweave_verify_2::ContainerInput;
use kw_weave_intake::v2::{Policy, import};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use support::{copy_dir, device, open};

/// Before the evaluation time of every case, so that one counts.
const PAST: i64 = 0;

fn json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// The record files for `--context` (section 11.1): `*.json` directly in the directory.
fn context(dir: &Path) -> Vec<Vec<u8>> {
    let paths = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path());
    paths
        .filter(|path| path.is_file() && path.extension().is_some_and(|name| name == "json"))
        .map(|path| fs::read(path).unwrap())
        .collect()
}

#[derive(Debug, Default, PartialEq)]
struct Counts {
    usage: usize,
    reports: usize,
    imports: usize,
    accepted: usize,
    /// Valid, but they continue a container that the device does not have.
    no_predecessor: usize,
}

fn run(root: &Path, case: &Value, bare: &Path, counts: &mut Counts) {
    let id = case["id"].as_str().unwrap();
    let dir = root.join(id);
    let input = dir.join(case["input"].as_str().unwrap());
    let policy = fs::read(dir.join(case["policy"].as_str().unwrap())).unwrap();
    let context = case["context"]
        .as_str()
        .map(|name| context(&dir.join(name)));
    let context = context.unwrap_or_default();
    let usage = case["exit_code"] == 2;
    let is_container = case["target"] == "container";

    let ask = |context: &[Vec<u8>]| {
        let judge = Policy::parse(&policy)?.at(PAST, context)?;
        if !is_container {
            return judge.record(&fs::read(&input).unwrap());
        }
        judge.container(&if input.is_dir() {
            ContainerInput::Directory(input.clone())
        } else {
            ContainerInput::Zip(fs::read(&input).unwrap())
        })
    };
    let verdict = match ask(&context) {
        Err(error) => {
            assert!(usage, "{id}: {error}");
            counts.usage += 1;
            return;
        }
        Ok(verdict) => verdict,
    };
    assert!(!usage, "{id}: expected a usage error");
    let expected = fs::read(dir.join("expected.json")).unwrap();
    assert_eq!(
        verdict.bytes.trim_ascii_end(),
        expected.trim_ascii_end(),
        "{id}: report"
    );
    counts.reports += 1;
    if !is_container {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    copy_dir(bare, tmp.path());
    let device = open(tmp.path());
    let conn = device.storage().connection();
    let policy = Policy::parse(&policy).unwrap();
    let outcome = import::import(conn, device.data_dir(), &input, &policy, PAST).unwrap();
    // The importer has no other context than what it accepted before, which is nothing.
    let verdict = ask(&[]).unwrap();
    let report = &verdict.report;
    let good = verdict.accepted && report["container"]["authenticated"] == true;
    let previous = report["container"]["previous_manifest"]["format"] == "weave-record/2";
    let wanted = if good && !previous {
        "accepted"
    } else {
        "rejected"
    };
    assert_eq!(outcome.decision, wanted, "{id}: {}", outcome.message);
    if good && previous {
        assert_eq!(outcome.code, Some("KWW-2004"), "{id}");
        counts.no_predecessor += 1;
    }
    counts.imports += 1;
    counts.accepted += usize::from(wanted == "accepted");
}

#[test]
#[ignore = "needs KW_WEAVE_2_VECTORS (the vectors-v2 directory of hyphaweave b8f313a)"]
fn reports_and_imports_of_the_public_vectors() {
    let root = PathBuf::from(std::env::var("KW_WEAVE_2_VECTORS").expect("KW_WEAVE_2_VECTORS"));
    let index = json(&root.join("index.json"));
    let cases = index["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 662);
    let bare = tempfile::tempdir().unwrap();
    drop(device(&bare.path().join("dev")));
    let bare = bare.path().join("dev");

    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    let parts: Vec<Counts> = std::thread::scope(|scope| {
        let run_part = |part: usize| {
            let (root, bare) = (&root, &bare);
            move || {
                let mut counts = Counts::default();
                for case in cases.iter().skip(part).step_by(workers) {
                    run(root, case, bare, &mut counts);
                }
                counts
            }
        };
        let threads: Vec<_> = (0..workers)
            .map(|part| scope.spawn(run_part(part)))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    let sum = |member: fn(&Counts) -> usize| parts.iter().map(member).sum();
    let counts = Counts {
        usage: sum(|c| c.usage),
        reports: sum(|c| c.reports),
        imports: sum(|c| c.imports),
        accepted: sum(|c| c.accepted),
        no_predecessor: sum(|c| c.no_predecessor),
    };
    let expected = Counts {
        usage: 12,
        reports: 650,
        imports: 269,
        // Most valid cases get their identity logs as context, which the importer does not have.
        accepted: 3,
        no_predecessor: 0,
    };
    assert_eq!(counts, expected);
}
