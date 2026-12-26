// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

use crate::support::{Identity, code_of, new_key, time, world};
use kw_contract::*;
use kw_crypto::{Policy, Suite, Tightening, Usage};

fn bytes(receipt: &ReceiptEnvelope) -> Vec<u8> {
    serde_json::to_vec(receipt).unwrap()
}

/// Complete a draft with chosen witness values, as a careless executor would.
fn complete_with(draft: &ReceiptDraft, values: &[String]) -> ReceiptEnvelope {
    let w = world();
    draft
        .complete(
            values,
            time("2026-11-08T12:03:10Z"),
            &w.executor.key,
            &w.policy,
        )
        .unwrap()
}

/// Flip the first character of a base64 value.
fn tampered(value: &str) -> String {
    let first = if value.starts_with('A') { "B" } else { "A" };
    format!("{first}{}", &value[1..])
}

#[test]
fn full_roundtrip_with_witnesses() {
    let w = world();
    let receipt = w.receipt();
    let verified = parse_receipt(&bytes(&receipt), &w.context()).unwrap();
    assert!(verified.all_witnesses_verified());
    assert_eq!(verified.verified_witness_count(), 2);
    assert_eq!(verified.witness_count(), 2);
    assert_eq!(verified.quantity(), 2);
    assert_eq!(verified.executor.key, *w.executor.key.public_key());
    assert_eq!(verified.content_digest, receipt.content_digest().unwrap());
    let stored = verified.canonical_envelope.as_bytes();
    let again = parse_receipt_strict(stored, &w.context()).unwrap();
    assert_eq!(again.content_digest, verified.content_digest);
}

#[test]
fn receipts_without_witnesses_are_valid() {
    let w = world();
    let mut draft = w.draft();
    draft.witnesses.clear();
    let verified = parse_receipt_strict(&bytes(&w.complete(&draft)), &w.context()).unwrap();
    assert!(verified.witness_checks.is_empty());
    assert!(verified.all_witnesses_verified());
}

#[test]
fn a_changed_member_is_kw1005() {
    let w = world();
    let mut receipt = w.receipt();
    receipt.resource.quantity = 3;
    assert_eq!(
        code_of(parse_receipt(&bytes(&receipt), &w.context())),
        "KW-1005"
    );
    let mut receipt = w.receipt();
    receipt.signature.signed_at = time("2026-11-08T12:03:11Z");
    assert_eq!(
        code_of(parse_receipt(&bytes(&receipt), &w.context())),
        "KW-1005"
    );
}

/// 0.1 reported a bad witness and accepted the receipt. 0.2 refuses it: a witness whose key is
/// known must verify.
#[test]
fn a_bad_witness_refuses_the_receipt() {
    let w = world();
    let draft = w.draft();
    let mut values = w.witness_values(&draft);
    values[0] = tampered(&values[0]);
    let receipt = complete_with(&draft, &values);
    assert_eq!(
        code_of(parse_receipt(&bytes(&receipt), &w.context())),
        "KW-3004"
    );
    assert_eq!(
        code_of(parse_receipt_strict(&bytes(&receipt), &w.context())),
        "KW-1005"
    );
    // The outcome of each witness is still available, for reconciliation.
    let checks = receipt.check_witnesses(&w.context()).unwrap();
    assert_eq!(
        checks
            .iter()
            .map(WitnessCheck::verified)
            .collect::<Vec<_>>(),
        [false, true]
    );
}

#[test]
fn an_unknown_witness_is_stored_as_unverified() {
    let w = world();
    let receipt = w.receipt();
    let mut registry = IdentityRegistry::new();
    registry.insert(w.executor.chain.clone()).unwrap();
    registry.insert(w.witness1.chain.clone()).unwrap();
    let context = VerifyContext::new(&registry, &w.policy, Usage::New);
    let verified = parse_receipt(&bytes(&receipt), &context).unwrap();
    assert_eq!(verified.verified_witness_count(), 1);
    assert!(verified.witness_checks[1].is_unknown());
    assert_eq!(
        code_of(parse_receipt_strict(&bytes(&receipt), &context)),
        "KW-1006"
    );
}

/// The witness failures other than an unknown key all refuse an import with `KW-3004`.
#[test]
fn every_witness_code() {
    let w = world();
    let judge = |change: &dyn Fn(&mut ReceiptDraft)| {
        let mut draft = w.draft();
        draft.witnesses.truncate(1);
        let values = w.witness_values(&draft);
        change(&mut draft);
        let text = bytes(&complete_with(&draft, &values));
        (
            code_of(parse_receipt(&text, &w.context())),
            code_of(parse_receipt_strict(&text, &w.context())),
        )
    };
    assert_eq!(judge(&|_| {}), ("VALID", "VALID"));
    assert_eq!(
        judge(&|d| d.witnesses[0].key_epoch = 9),
        ("VALID", "KW-1006")
    );
    let other = KeyRef::new(w.witness1.id().clone(), 0, w.witness2.key.public_key());
    assert_eq!(
        judge(&|d| d.witnesses[0].key_id = other.key_id.clone()),
        ("KW-3004", "KW-8004")
    );
    assert_eq!(
        judge(&|d| d.witnesses[0].suite = Suite::MlDsa65Ed25519.id().to_owned()),
        ("KW-3004", "KW-8004")
    );
    assert_eq!(judge(&|d| d.resource.quantity = 1), ("KW-3004", "KW-1005"));

    let forbidden = Policy::with_tightenings(&[Tightening::forbid(Suite::MlDsa87EcdsaP384, None)]);
    let context = VerifyContext::new(&w.registry, &forbidden, Usage::New);
    let text = bytes(&w.receipt());
    assert_eq!(code_of(parse_receipt(&text, &context)), "KW-3004");
    assert_eq!(code_of(parse_receipt_strict(&text, &context)), "KW-8002");
}

#[test]
fn duplicate_signers_are_kw1011() {
    let w = world();
    let mut draft = w.draft();
    draft.witnesses[1].identity_id = draft.witnesses[0].identity_id.clone();
    draft.witnesses[1].key_epoch = 5;
    assert_eq!(code_of(draft.check()), "KW-1011");
    let mut draft = w.draft();
    draft.witnesses[1] = draft.signature.clone();
    assert_eq!(code_of(draft.check()), "KW-1011");
}

/// Witnesses sign for one executor key; another executor cannot take their signatures over.
#[test]
fn witness_signatures_are_bound_to_the_executor() {
    let w = world();
    let draft = w.draft();
    let values = w.witness_values(&draft);
    let mut stolen = draft.clone();
    stolen.signature = w.issuer.signer();
    let receipt = stolen
        .complete(
            &values,
            time("2026-11-08T12:03:10Z"),
            &w.issuer.key,
            &w.policy,
        )
        .unwrap();
    assert_eq!(
        code_of(parse_receipt(&bytes(&receipt), &w.context())),
        "KW-3004"
    );
}

#[test]
fn signing_layers() {
    let w = world();
    let draft = w.draft();
    let receipt = w.complete(&draft);
    assert_eq!(receipt.draft(), draft);
    assert_eq!(receipt.draft().digest().unwrap(), draft.digest().unwrap());
    let message = String::from_utf8(draft.signing_bytes().unwrap()).unwrap();
    for signer in [&w.witness1, &w.witness2, &w.executor] {
        assert!(message.contains(signer.id().as_str()));
        assert!(message.contains(signer.signer().key_id.as_str()));
    }
    assert!(!message.contains("signed_at") && !message.contains("\"value\""));
    let executor = String::from_utf8(receipt.executor_signing_bytes().unwrap()).unwrap();
    assert!(executor.contains("signed_at"));
    assert!(executor.contains(&receipt.witnesses[0].value));
    assert!(!executor.contains(&receipt.signature.value));

    // Other witness signature bytes: another executor message, the same content digest.
    let mut other = receipt.clone();
    other.witnesses[0].value = tampered(&other.witnesses[0].value);
    assert_ne!(
        other.executor_signing_bytes().unwrap(),
        receipt.executor_signing_bytes().unwrap()
    );
    assert_eq!(
        other.content_digest().unwrap(),
        receipt.content_digest().unwrap()
    );
    other.signature.signed_at = time("2026-11-08T12:03:11Z");
    assert_ne!(
        other.content_digest().unwrap(),
        receipt.content_digest().unwrap()
    );
    assert_eq!(other.draft(), draft);
}

#[test]
fn draft_storage_and_misuse() {
    let w = world();
    let draft = w.draft();
    let stored = draft.signing_bytes().unwrap();
    assert_eq!(ReceiptDraft::parse(&stored).unwrap(), draft);
    assert_eq!(
        code_of(ReceiptDraft::parse(&bytes(&w.complete(&draft)))),
        "KW-1001"
    );

    let values = w.witness_values(&draft);
    draft.verify_witness(0, &values[0], &w.context()).unwrap();
    assert_eq!(
        code_of(draft.verify_witness(1, &values[0], &w.context())),
        "KW-1005"
    );
    assert_eq!(
        code_of(draft.verify_witness(9, &values[0], &w.context())),
        "KW-1001"
    );

    // Not a witness, not the witness' key, not the executor's key, one value too few.
    let id = w.issuer.id();
    assert_eq!(
        code_of(draft.sign_witness(id, &w.issuer.key, &w.policy)),
        "KW-8004"
    );
    let id = w.witness1.id();
    assert_eq!(
        code_of(draft.sign_witness(id, &w.witness2.key, &w.policy)),
        "KW-8004"
    );
    let at = time("2026-11-08T12:03:10Z");
    let other = new_key(Suite::MlDsa65Ed25519);
    let wrong_key = draft.complete(&values, at.clone(), &other, &w.policy);
    assert_eq!(code_of(wrong_key), "KW-8004");
    let too_few = draft.complete(&values[..1], at, &w.executor.key, &w.policy);
    assert_eq!(code_of(too_few), "KW-1001");
}

#[test]
fn privacy_members_are_signed() {
    let w = world();
    let mut draft = w.draft();
    draft.privacy = Some(PrivacyRecord {
        disclosure_policy: DisclosurePolicy::None,
        nullifier_scope: Some("event-2026-11-07".to_owned()),
        nullifier_hash: Some(Digest::of_bytes(b"nullifier")),
    });
    let receipt = w.complete(&draft);
    let verified = parse_receipt_strict(&bytes(&receipt), &w.context()).unwrap();
    assert_eq!(verified.receipt.privacy, draft.privacy);
    let mut changed = receipt;
    changed.privacy = None;
    assert_eq!(
        code_of(parse_receipt(&bytes(&changed), &w.context())),
        "KW-1005"
    );
}

/// A key whose record does not list the purpose is refused whatever it signed.
#[test]
fn a_witness_key_cannot_execute() {
    let w = world();
    let mut draft = w.draft();
    draft.witnesses.clear();
    let executor: &Identity = &w.witness2;
    draft.signature = executor.signer();
    let receipt = draft
        .complete(&[], time("2026-11-08T12:03:10Z"), &executor.key, &w.policy)
        .unwrap();
    assert_eq!(
        code_of(parse_receipt(&bytes(&receipt), &w.context())),
        "KW-8011"
    );
}

/// Two entries of one witness, properly signed: only the structural checks stop them, also for a
/// value that was never parsed.
#[test]
fn verify_does_not_trust_a_value_that_was_not_parsed() {
    let w = world();
    let mut receipt = w.receipt();
    assert_eq!(code_of(receipt.clone().verify(&w.context())), "VALID");
    receipt.witnesses[1] = receipt.witnesses[0].clone();
    assert_eq!(code_of(receipt.check_witnesses(&w.context())), "KW-1011");
    assert_eq!(
        code_of(receipt.draft().verify_witness(0, "AAAA", &w.context())),
        "KW-1011"
    );
    assert_eq!(code_of(receipt.verify(&w.context())), "KW-1011");
    let mut old = w.receipt();
    old.version = "0.1.0".to_owned();
    assert_eq!(code_of(old.verify(&w.context())), "KW-1003");
}
