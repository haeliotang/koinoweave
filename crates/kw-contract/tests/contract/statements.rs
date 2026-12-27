// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-005, the binding sidecar and the identity-records carrier.

use crate::support::*;
use kw_contract::*;
use kw_crypto::{Policy, Suite, Usage};
use serde_json::{Value, json};

#[test]
fn checkpoint_roundtrip_and_comparison() {
    let w = world();
    let checkpoint = w.checkpoint();
    let text = checkpoint.to_canonical().unwrap();
    assert_eq!(
        LedgerCheckpoint::parse(text.as_bytes()).unwrap(),
        checkpoint
    );
    checkpoint.verify(&w.context()).unwrap();
    let (first, head) = (checkpoint.first_event_hash, checkpoint.head_hash);
    let other = Digest::of_bytes(b"other");
    use CheckpointOutcome::{Match, Mismatch, OtherLedger};
    assert_eq!(checkpoint.compare(&first, Some(&head)), Match);
    assert_eq!(checkpoint.compare(&first, Some(&other)), Mismatch);
    assert_eq!(checkpoint.compare(&first, None), Mismatch);
    assert_eq!(checkpoint.compare(&other, Some(&head)), OtherLedger);
}

#[test]
fn a_checkpoint_of_an_unknown_suite_can_be_parsed_to_judge_it() {
    let w = world();
    let mut value = serde_json::to_value(w.checkpoint()).unwrap();
    value["signature"]["suite"] = "other-suite".into();
    let bytes = value.to_string().into_bytes();
    assert_eq!(code_of(LedgerCheckpoint::parse(&bytes)), "KW-8001");
    let checkpoint = LedgerCheckpoint::parse_to_check(&bytes).unwrap();
    let error = checkpoint.verify(&w.context()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::SuiteUnknown);
    // Everything else is still checked.
    value["identity_id"] = w.issuer.id().as_str().into();
    let bytes = value.to_string().into_bytes();
    assert_eq!(code_of(LedgerCheckpoint::parse_to_check(&bytes)), "KW-1211");
    value["seq"] = 0.into();
    let bytes = value.to_string().into_bytes();
    assert_eq!(code_of(LedgerCheckpoint::parse_to_check(&bytes)), "KW-1001");
}

#[test]
fn only_a_signature_nobody_can_judge_is_not_verifiable() {
    for code in ErrorCode::ALL {
        let expected = if ["KW-1006", "KW-8001", "KW-8002"].contains(&code.as_str()) {
            CheckpointOutcome::NotVerifiable
        } else {
            CheckpointOutcome::Mismatch
        };
        assert_eq!(CheckpointOutcome::of_failure(*code), expected, "{code:?}");
    }
}

#[test]
fn checkpoint_creation_checks_its_input() {
    let w = world();
    let create = |seq, key| {
        LedgerCheckpoint::create(
            w.executor.signer(),
            Digest::of_bytes(b"1"),
            seq,
            Digest::of_bytes(b"2"),
            time("2026-11-08T13:00:00Z"),
            key,
            &w.policy,
        )
    };
    assert_eq!(code_of(create(1, &w.executor.key)), "VALID");
    assert_eq!(code_of(create(0, &w.executor.key)), "KW-1001");
    assert_eq!(
        code_of(create(1, &new_key(Suite::MlDsa65Ed25519))),
        "KW-8004"
    );
}

#[test]
fn sidecar_roundtrip() {
    let w = world();
    let binding = w.binding();
    let records: Vec<_> = w
        .executor
        .chain
        .export_records()
        .iter()
        .map(|c| c.record().clone())
        .collect();
    let bytes = BindingSidecar::encode(std::slice::from_ref(&binding), &records).unwrap();
    assert!(bytes.starts_with(b"[{") && bytes.ends_with(b"}]"));
    let sidecar = BindingSidecar::parse(&bytes).unwrap();

    let mut registry = IdentityRegistry::new();
    registry.pin(w.executor.id());
    let report = registry
        .import(w.executor.id(), &sidecar.records, &Policy::builtin())
        .unwrap();
    assert_eq!((report.added.len(), report.issues.len()), (1, 0));
    let item = canonicalize_bytes(&sidecar.bindings[0]).unwrap();
    let context = VerifyContext::new(&registry, &w.policy, Usage::New);
    let verified = InteropKeyBinding::parse(&item)
        .unwrap()
        .verify(&context)
        .unwrap();
    assert_eq!(verified.wr_key, *w.wr_key.public_key());

    let foreign = br#"[{"protocol":"kw-capability"}]"#;
    assert_eq!(code_of(BindingSidecar::parse(foreign)), "KW-1002");
    for bad in ["{}", "[1]", "[{}]", "[] []"] {
        assert_eq!(
            code_of(BindingSidecar::parse(bad.as_bytes())),
            "KW-1001",
            "{bad}"
        );
    }
}

#[test]
fn identity_records_file() {
    let w = world();
    let good = w.executor.file();
    let file = IdentityRecordsFile::parse(&good).unwrap();
    assert_eq!(
        (&file.identity_id, file.records.len()),
        (w.executor.id(), 1)
    );
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut value: Value = serde_json::from_slice(&good).unwrap();
        change(&mut value);
        code_of(IdentityRecordsFile::parse(
            &serde_json::to_vec(&value).unwrap(),
        ))
    };
    let bad: [&dyn Fn(&mut Value); 7] = [
        &|v| v["format"] = json!("kw-identity-records/2"),
        &|v| v["format"] = json!(1),
        &|v| v["records"] = json!([]),
        &|v| v["records"] = json!([1]),
        &|v| v["records"] = json!(vec![json!({}); 4097]),
        &|v| v["identity_id"] = json!("x"),
        &|v| v["extra"] = json!(1),
    ];
    for change in bad {
        assert_eq!(changed(change), "KW-5007");
    }
    assert_eq!(
        changed(&|v| v["records"] = json!(vec![json!({}); 4096])),
        "VALID"
    );
    assert_eq!(code_of(IdentityRecordsFile::parse(b"[]")), "KW-1001");
    let large = [good.clone(), vec![b' '; MAX_CARRIER_BYTES]].concat();
    assert_eq!(code_of(IdentityRecordsFile::parse(&large)), "KW-1001");
}

/// The owner is the signer, also for values that were never parsed.
#[test]
fn verify_does_not_trust_a_value_that_was_not_parsed() {
    let w = world();
    let context = w.context();
    let mut checkpoint = w.checkpoint();
    assert_eq!(code_of(checkpoint.verify(&context)), "VALID");
    checkpoint.identity_id = w.issuer.id().clone();
    assert_eq!(code_of(checkpoint.verify(&context)), "KW-1211");
    let mut binding = w.binding();
    assert_eq!(code_of(binding.verify(&context)), "VALID");
    binding.identity_id = w.issuer.id().clone();
    assert_eq!(code_of(binding.verify(&context)), "KW-1211");
}
