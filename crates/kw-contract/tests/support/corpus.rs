// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Runs a corpus in the layout of `fixtures/contract-0.2/README.md`: `manifest.json` in the format
//! `kw-fixture-manifest/2`, and beside it, where present, key states, recovery files, sidecars and
//! vectors.

use crate::support::{code_of, decode, key_rows};
use kw_contract::*;
use kw_crypto::weave::WrPublicKey;
use kw_crypto::{Policy, SecretKey, Suite, Tightening, Usage};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Default)]
pub struct Outcome {
    pub checks: usize,
    /// What another crate has to judge: receipt bundles, prepared composite messages and ledger
    /// events.
    pub skipped: usize,
    pub failures: Vec<String>,
}

impl Outcome {
    fn compare(&mut self, id: &str, expected: Value, got: Value) {
        self.checks += 1;
        if expected != got {
            self.failures
                .push(format!("{id}\n  expected {expected}\n  got      {got}"));
        }
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn items(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

/// The list in one of the corpus files; empty if the file does not exist.
fn load(corpus: &Path, name: &str, format: &str, member: &str) -> Vec<Value> {
    let Ok(bytes) = std::fs::read(corpus.join(name)) else {
        return Vec::new();
    };
    let document = strict::parse_value(&bytes).unwrap();
    assert_eq!(document["format"], format, "{name}");
    let cases = items(&document[member]).to_vec();
    assert!(!cases.is_empty(), "{name}");
    cases
}

/// Import a file; its identity counts as pinned.
fn import(
    registry: &mut IdentityRegistry,
    bytes: &[u8],
    policy: &Policy,
) -> Result<(IdentityId, ImportReport), ContractError> {
    let file = IdentityRecordsFile::parse(bytes)?;
    registry.pin(&file.identity_id);
    let report = registry.import(&file.identity_id, &file.records, policy)?;
    Ok((file.identity_id, report))
}

fn result(outcome: Result<(), ContractError>) -> Value {
    match code_of(outcome) {
        "VALID" => json!({"expected": "VALID"}),
        code => json!({"expected": "INVALID", "error": code}),
    }
}

fn sorted_issues(issues: impl Iterator<Item = (Value, Value)>) -> Value {
    let mut all: Vec<_> = issues
        .map(|(digest, code)| json!({"record_digest": digest, "code": code}))
        .collect();
    all.sort_by_key(|issue| issue.to_string());
    json!(all)
}

pub fn run(corpus: &Path) -> Outcome {
    let mut outcome = Outcome::default();
    let read = |name: &Value| std::fs::read(corpus.join(text(name))).unwrap();
    let key_states = load(
        corpus,
        "key-states.json",
        "kw-key-state-fixtures/1",
        "cases",
    );

    for case in load(corpus, "manifest.json", "kw-fixture-manifest/2", "fixtures") {
        let id = text(&case["id"]);
        let kind = text(&case["kind"]);
        if kind == "receipt-bundle" {
            outcome.skipped += 1;
            continue;
        }
        let mut registry = IdentityRegistry::new();
        let mut policy = Policy::builtin();
        for file in items(&case["identities"]) {
            import(&mut registry, &read(file), &policy).unwrap();
        }
        for suite in items(&case["forbid"]) {
            let suite = Suite::from_id(text(suite)).unwrap();
            policy.tighten(&Tightening::forbid(suite, None));
        }
        let usage = match text(&case["usage"]) {
            "New" => Usage::New,
            "History" => Usage::History,
            other => panic!("{id}: usage {other}"),
        };
        let bytes = read(&case["file"]);

        let mut expected = json!({"expected": case["expected"]});
        for name in ["error", "state", "head"] {
            if let Some(value) = case.get(name) {
                expected[name] = value.clone();
            }
        }
        if let Some(issues) = case.get("issues") {
            let pair = |i: &Value| (i["record_digest"].clone(), i["code"].clone());
            expected["issues"] = sorted_issues(items(issues).iter().map(pair));
        }

        if kind == "identity-records" {
            let got = match import(&mut registry, &bytes, &policy) {
                Err(error) => result(Err(error)),
                Ok((identity, report)) => {
                    let state = registry.chain(&identity).unwrap().state();
                    if let Some(states) = key_states.iter().find(|s| s["id"] == case["id"]) {
                        let keys = json!(key_rows(state.as_ref()));
                        outcome.compare(&format!("{id} keys"), states["keys"].clone(), keys);
                    }
                    let issues = report.issues.iter();
                    json!({
                        "expected": "STATE",
                        "state": state.as_ref().map_or("NONE", |s| s.status.as_str()),
                        "head": state.and_then(|s| s.head),
                        "issues": sorted_issues(
                            issues.map(|i| (json!(i.record_digest), json!(i.error.code_str()))),
                        ),
                    })
                }
            };
            outcome.compare(id, expected, got);
            continue;
        }
        let context = VerifyContext::new(&registry, &policy, usage);
        let got = match kind {
            "capability" => parse_capability(&bytes, &context).map(drop),
            "receipt" => parse_receipt_strict(&bytes, &context).map(drop),
            "ledger-checkpoint" => {
                LedgerCheckpoint::parse(&bytes).and_then(|c| c.verify(&context).map(drop))
            }
            "interop-key-binding" => {
                InteropKeyBinding::parse(&bytes).and_then(|b| b.verify(&context).map(drop))
            }
            other => panic!("{id}: kind {other}"),
        };
        outcome.compare(id, expected, result(got));
    }

    for case in load(
        corpus,
        "recovery-cases.json",
        "kw-recovery-fixtures/1",
        "cases",
    ) {
        let got = match open_recovery_file(&read(&case["file"]), text(&case["passphrase"])) {
            Err(error) => result(Err(error)),
            Ok(opened) => json!({
                "expected": "VALID",
                "identity_id": opened.chain.identity_id(),
                "key_id": opened.recovery_key.public_key().key_id(),
            }),
        };
        outcome.compare(
            text(&case["id"]),
            without(&case, &["id", "file", "passphrase"]),
            got,
        );
    }
    for case in load(
        corpus,
        "sidecar-cases.json",
        "kw-sidecar-fixtures/1",
        "cases",
    ) {
        let got = match check_sidecar(&read(&case["file"])) {
            Err(error) => result(Err(error)),
            Ok(bindings) => json!({"expected": "VALID", "bindings": bindings}),
        };
        outcome.compare(text(&case["id"]), without(&case, &["id", "file"]), got);
    }
    if let Ok(bytes) = std::fs::read(corpus.join("vectors.json")) {
        vectors(corpus, &strict::parse_value(&bytes).unwrap(), &mut outcome);
    }
    outcome
}

fn without(case: &Value, names: &[&str]) -> Value {
    let mut case = case.clone();
    for name in names {
        case.as_object_mut().unwrap().remove(*name);
    }
    case
}

/// The records of the sidecar are the only registry. Returns the number of verified bindings.
fn check_sidecar(bytes: &[u8]) -> Result<usize, ContractError> {
    let sidecar = BindingSidecar::parse(bytes)?;
    let policy = Policy::builtin();
    let mut registry = IdentityRegistry::new();
    let id_of = |record: &Value| {
        let id = record["identity_id"].as_str();
        IdentityId::parse(id.ok_or_else(|| ContractError::schema("identity_id"))?)
    };
    let mut groups: Vec<(IdentityId, Vec<Value>)> = Vec::new();
    for record in sidecar.records {
        let id = id_of(&record)?;
        match groups.iter_mut().find(|(known, _)| *known == id) {
            Some((_, records)) => records.push(record),
            None => groups.push((id, vec![record])),
        }
    }
    for (id, records) in groups {
        registry.pin(&id);
        let report = registry.import(&id, &records, &policy)?;
        if let Some(issue) = report.issues.into_iter().next() {
            return Err(issue.error);
        }
    }
    let context = VerifyContext::new(&registry, &policy, Usage::New);
    for binding in &sidecar.bindings {
        InteropKeyBinding::parse(&canonicalize_bytes(binding)?)?.verify(&context)?;
    }
    Ok(sidecar.bindings.len())
}

fn vectors(corpus: &Path, document: &Value, outcome: &mut Outcome) {
    assert_eq!(document["format"], "kw-contract-vectors/1");
    let read = |item: &Value| std::fs::read(corpus.join(text(&item["file"]))).unwrap();
    let sha256 = |bytes: &[u8]| json!(Digest::of_bytes(bytes).to_hex());
    for item in items(&document["messages"]) {
        let bytes = read(item);
        let value = strict::parse_value(&bytes).unwrap();
        let witness = text(&item["signer"]).starts_with("witnesses/");
        let message = match text(&value["protocol"]) {
            CAPABILITY_PROTOCOL => CapabilityEnvelope::parse(&bytes).unwrap().signing_bytes(),
            RECEIPT_PROTOCOL if witness => ReceiptEnvelope::parse(&bytes)
                .unwrap()
                .draft()
                .signing_bytes(),
            RECEIPT_PROTOCOL => ReceiptEnvelope::parse(&bytes)
                .unwrap()
                .executor_signing_bytes(),
            CHECKPOINT_PROTOCOL => LedgerCheckpoint::parse(&bytes).unwrap().signing_bytes(),
            BINDING_PROTOCOL => InteropKeyBinding::parse(&bytes).unwrap().signing_bytes(),
            other => panic!("{other}"),
        };
        let id = format!("message {} {}", item["file"], item["signer"]);
        outcome.compare(
            &id,
            item["message_sha256"].clone(),
            sha256(&message.unwrap()),
        );
    }
    for item in items(&document["content_digests"]) {
        let bytes = read(item);
        let (content, draft) = if item["draft_digest"].is_null() {
            let capability = CapabilityEnvelope::parse(&bytes).unwrap();
            (capability.content_digest().unwrap(), None)
        } else {
            let receipt = ReceiptEnvelope::parse(&bytes).unwrap();
            let draft = receipt.draft().digest().unwrap();
            (receipt.content_digest().unwrap(), Some(draft))
        };
        let expected = json!([item["content_digest"], item["draft_digest"]]);
        let id = format!("digests {}", item["file"]);
        outcome.compare(&id, expected, json!([content, draft]));
    }
    for item in items(&document["records"]) {
        let file = IdentityRecordsFile::parse(&read(item)).unwrap();
        let index = item["index"].as_u64().unwrap() as usize;
        let checked = CheckedRecord::new(&file.records[index]).unwrap();
        let expected = json!([
            item["identity_id"],
            item["record_digest"],
            item["message_sha256"]
        ]);
        let got = json!([
            checked.record().identity_id,
            checked.digest(),
            sha256(&checked.record().signing_bytes().unwrap())
        ]);
        outcome.compare(&format!("record {} {index}", item["file"]), expected, got);
    }
    for item in items(&document["ed25519_encodings"]) {
        let bytes: Vec<u8> = hex::decode(text(&item["encoding"])).unwrap();
        let accepted = json!(WrPublicKey::from_bytes(&bytes).is_ok());
        outcome.compare(text(&item["encoding"]), item["accepted"].clone(), accepted);
    }
    for (number, item) in items(&document["secret_encodings"]).iter().enumerate() {
        let suite = Suite::from_id(text(&item["suite"])).unwrap();
        let got = match SecretKey::from_secret_bytes(suite, &decode(&item["secret_key"])) {
            Ok(key) => json!({"expected": "VALID", "key_id": key.public_key().key_id()}),
            Err(error) => json!({"expected": "INVALID", "error": error.code()}),
        };
        let expected = without(item, &["suite", "secret_key"]);
        outcome.compare(&format!("secret encoding {number}"), expected, got);
    }
    outcome.skipped += items(&document["composite_messages"]).len();
    outcome.skipped += items(&document["events"]).len();
}
