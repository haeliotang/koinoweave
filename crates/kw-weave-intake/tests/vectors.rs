// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! G5a (ADR 0007): the import decision on every public container vector of the pinned H1
//! commit. Each case is verified in process with its own arguments (`@keyset`, `@case`,
//! `--tsa-trust`, `--previous`), and the report goes to the same decision function `kw weave
//! import` uses, simulated re-verification included.
//!
//! Run with `KW_WEAVE_VECTORS=<the vectors directory of hyphaweave 7353a1f>`
//! (`git archive 7353a1f vectors`): `cargo test -p kw-weave-intake --test vectors -- --ignored`.

use hyphaweave_verify::{ContainerInput, Verdict, VerifyOptions, operator, verify_container};
use kw_weave_intake::decide::{self, Decision};
use kw_weave_intake::{fsio, keyset, rooted};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The pending set, recomputed against the 7353a1f (v1.0.2) vectors with its Rust and Python
/// verifiers. It is unchanged from 61244db, 0a417e3 (v1.0.0) and 7748caf (v1.0.1): none of the
/// 41 container vectors v1.0.0 adds, the 19 v1.0.1 adds or the 15 v1.0.2 adds is pending.
const PENDING: [&str; 6] = [
    "container/manifest-signer-declared-untrusted",
    "container/self-attested-root-untrusted",
    "key-lifecycle/cosigning-component-settled-on-demand",
    "key-lifecycle/declared-org-cosigned-untrusted-human-container",
    "key-lifecycle/keyset-root-not-invalidated",
    "key-lifecycle/untrusted-owner-cosign",
];

fn resolve(root: &Path, case: &Path, token: &str) -> PathBuf {
    match token {
        "@keyset" => root.join("keys/keyset"),
        "@case" => case.to_path_buf(),
        other => case.join(other),
    }
}

struct Built {
    input: ContainerInput,
    options: VerifyOptions,
    keyset: Vec<keyset::KeyFile>,
    read_root: PathBuf,
    form: fsio::Form,
    tsa: bool,
}

fn build(root: &Path, case: &Path, expected: &Value) -> Result<Built, String> {
    let input_name = expected["input"].as_str().unwrap();
    let input_path = case.join(input_name);
    let input = operator::open_container(&input_path).map_err(|e| e.0)?;
    let (read_root, form) = if input_name.ends_with(".zip") {
        assert_eq!(
            input_name,
            fsio::ZIP_NAME,
            "zip inputs are named container.zip"
        );
        (case.to_path_buf(), fsio::Form::Zip)
    } else {
        (input_path.clone(), fsio::Form::Directory)
    };
    let mut options = VerifyOptions::default();
    let mut keyset = Vec::new();
    let mut tsa = false;
    let args: Vec<&str> = expected["args"]
        .as_array()
        .map(|a| a.iter().map(|t| t.as_str().unwrap()).collect())
        .unwrap_or_default();
    let mut i = 0;
    while i < args.len() {
        let path = resolve(root, case, args[i + 1]);
        match args[i] {
            "--keys" => {
                keyset = keyset::read_dir(&path).map_err(|e| e.message)?;
                options.keyset = keyset.iter().map(|(_, b)| b.clone()).collect();
                options.keyset_supplied = true;
            }
            "--tsa-trust" => {
                options.tsa_trust = vec![operator::read_tsa_trust(&path).map_err(|e| e.0)?];
                tsa = true;
            }
            "--previous" => {
                options.previous = Some(operator::open_previous(&path).map_err(|e| e.0)?)
            }
            other => panic!("unknown vector argument {other}"),
        }
        i += 2;
    }
    Ok(Built {
        input,
        options,
        keyset,
        read_root,
        form,
        tsa,
    })
}

#[test]
#[ignore = "needs KW_WEAVE_VECTORS (the 7353a1f vectors directory)"]
fn g5a_import_decision_on_the_container_vectors() {
    let root = PathBuf::from(std::env::var("KW_WEAVE_VECTORS").expect("KW_WEAVE_VECTORS"));
    let index: Value =
        serde_json::from_slice(&std::fs::read(root.join("index.json")).unwrap()).unwrap();
    let cases: Vec<&Value> = index["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["target"] == "container")
        .collect();
    assert_eq!(cases.len(), 760, "container cases");
    let mut processed = 0;
    let mut h1_valid = Vec::new();
    let mut accepted = Vec::new();
    let mut pending = Vec::new();
    let mut unrooted = Vec::new();
    let mut rejected: BTreeMap<String, usize> = BTreeMap::new();
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let mut notes = Vec::new();
    let mut with_tsa = 0;
    for case in &cases {
        let id = case["id"].as_str().unwrap().to_owned();
        let dir = root.join(&id);
        let expected: Value =
            serde_json::from_slice(&std::fs::read(dir.join("expected.json")).unwrap()).unwrap();
        processed += 1;
        let built = match build(&root, &dir, &expected) {
            Ok(built) => built,
            Err(error) => {
                *rejected
                    .entry("usage error building the case".into())
                    .or_default() += 1;
                notes.push(format!("{id}: usage {error}"));
                continue;
            }
        };
        with_tsa += usize::from(built.tsa);
        let report = match verify_container(built.input.clone(), &built.options) {
            Ok(report) => report,
            Err(error) => {
                *rejected.entry("H1 usage error".into()).or_default() += 1;
                notes.push(format!("{id}: H1 usage {}", error.0));
                continue;
            }
        };
        *verdicts
            .entry(report.verdict.as_str().to_owned())
            .or_default() += 1;
        assert_eq!(
            report.verdict.as_str(),
            expected["verdict"].as_str().unwrap(),
            "{id}: H1 verdict"
        );
        if report.verdict == Verdict::Valid {
            h1_valid.push(id.clone());
        }
        let read = |digest: &str| fsio::read_record(&built.read_root, built.form, digest);
        match decide::decide_with(&report, &built.input, &built.keyset, &built.options, &read) {
            Decision::Accept => {
                accepted.push(id.clone());
                let sigs = fsio::Original::open(&built.read_root, built.form)
                    .members()
                    .and_then(|m| m.member("signatures/manifest.sig.json", 1 << 20));
                if let Err(reason) = rooted::check(&report, &built.keyset, sigs.as_deref(), &read) {
                    notes.push(format!("{id}: signer check: {reason}"));
                    unrooted.push(id.clone());
                }
            }
            Decision::Pending(keys) => {
                notes.push(format!(
                    "{id}: pending, simulated {}",
                    keys.iter()
                        .map(|k| format!("{} ({})", k.key_id, k.key_type))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                pending.push(id.clone());
            }
            Decision::Reject { code, reason } => {
                *rejected.entry(code.to_owned()).or_default() += 1;
                if id == "key-lifecycle/owner-untrusted-device-unknown-algorithm-only"
                    || id == "key-lifecycle/window-not-from-untrusted-declaration"
                {
                    notes.push(format!("{id}: rejected {code}: {reason}"));
                }
            }
        }
    }
    eprintln!(
        "G5a processed {processed}; H1 verdicts {verdicts:?}; cases with --tsa-trust {with_tsa}"
    );
    eprintln!(
        "G5a accepted {}, pending {}, rejected {} {rejected:?}",
        accepted.len(),
        pending.len(),
        rejected.values().sum::<usize>()
    );
    for note in &notes {
        eprintln!("  {note}");
    }
    assert_eq!(processed, 760);
    assert_eq!(
        accepted, h1_valid,
        "accepted must be exactly the H1-valid cases"
    );
    assert_eq!(accepted.len(), 153);
    // ADR 0013 refuses none of them.
    assert_eq!(unrooted, Vec::<String>::new(), "signer check");
    pending.sort();
    assert_eq!(pending, PENDING, "pending set");
    assert_eq!(
        accepted.len() + pending.len() + rejected.values().sum::<usize>(),
        760
    );
}
