// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

use crate::support::{code_of, new_key, sign_value, world};
use kw_contract::*;
use kw_crypto::{Policy, Purpose, Status, Suite, Tightening, Usage};
use serde_json::json;

fn bytes(envelope: &CapabilityEnvelope) -> Vec<u8> {
    serde_json::to_vec(envelope).unwrap()
}

#[test]
fn sign_and_parse_roundtrip() {
    let w = world();
    let envelope = w.capability();
    let verified = parse_capability(&bytes(&envelope), &w.context()).unwrap();
    assert_eq!(verified.content_digest, envelope.content_digest().unwrap());
    assert_eq!(verified.maximum_quantity(), 10);
    assert_eq!(verified.minimum_witnesses(), 2);
    assert_eq!(verified.maximum_offline_uses(), 2);
    assert_eq!(verified.issuer_id(), w.issuer.id());
    assert_eq!(verified.signer.key, *w.issuer.key.public_key());
    assert_eq!(verified.assurance(), SourceAssurance::PostQuantum);
    let window = ["2026-11-07T00:00:00Z", "2026-11-14T00:00:00Z"]
        .map(|t| Timestamp::parse(t).unwrap().unix_seconds());
    assert_eq!(verified.validity_window_unix(), (window[0], window[1]));
    assert_eq!(verified.policy_digest(), envelope.authority.policy_digest);
}

#[test]
fn canonical_storage_form_reverifies() {
    let w = world();
    let pretty = serde_json::to_vec_pretty(&w.capability()).unwrap();
    let verified = parse_capability(&pretty, &w.context()).unwrap();
    let again = parse_capability(verified.canonical_envelope.as_bytes(), &w.context()).unwrap();
    assert_eq!(verified.content_digest, again.content_digest);
    assert_eq!(verified.canonical_envelope, again.canonical_envelope);
}

#[test]
fn unknown_identity_or_epoch_is_kw1006() {
    let w = world();
    let envelope = w.capability();
    let empty = IdentityRegistry::new();
    let nobody = VerifyContext::new(&empty, &w.policy, Usage::New);
    assert_eq!(
        code_of(parse_capability(&bytes(&envelope), &nobody)),
        "KW-1006"
    );
    let mut envelope = w.unsigned_capability();
    envelope.signature.signer.key_epoch = 1;
    sign_capability(&mut envelope, &w.issuer.key, &w.policy).unwrap();
    assert_eq!(
        code_of(parse_capability(&bytes(&envelope), &w.context())),
        "KW-1006"
    );
}

#[test]
fn a_changed_member_is_kw1005() {
    let w = world();
    let mut envelope = w.capability();
    envelope.capability.maximum_quantity = 11;
    assert_eq!(
        code_of(parse_capability(&bytes(&envelope), &w.context())),
        "KW-1005"
    );
}

#[test]
fn the_message_excludes_only_the_signature_value() {
    let w = world();
    let mut envelope = w.capability();
    let (message, digest) = (
        envelope.signing_bytes().unwrap(),
        envelope.content_digest().unwrap(),
    );
    let text = String::from_utf8(message.clone()).unwrap();
    for part in [
        "key_epoch",
        "key_id",
        "suite",
        envelope.envelope_id.as_str(),
    ] {
        assert!(text.contains(part));
    }
    assert!(!text.contains(&envelope.signature.value));
    // A second, different signature over the same content is the same capability.
    let first = envelope.signature.value.clone();
    sign_capability(&mut envelope, &w.issuer.key, &w.policy).unwrap();
    assert_ne!(first, envelope.signature.value);
    assert_eq!(envelope.signing_bytes().unwrap(), message);
    assert_eq!(envelope.content_digest().unwrap(), digest);
    // Signed members do count.
    envelope.signature.signer.key_epoch = 1;
    assert_ne!(envelope.content_digest().unwrap(), digest);
}

#[test]
fn absent_optional_members_stay_absent() {
    let w = world();
    let mut envelope = w.unsigned_capability();
    envelope.constraints.minimum_witnesses = None;
    envelope.constraints.allow_pending_review = None;
    envelope.constraints.time_policy = None;
    sign_capability(&mut envelope, &w.issuer.key, &w.policy).unwrap();
    let value = serde_json::to_value(&envelope).unwrap();
    let constraints = value["constraints"].as_object().unwrap();
    assert_eq!(constraints.len(), 3);
    let verified = parse_capability(&bytes(&envelope), &w.context()).unwrap();
    let constraints = &verified.envelope.constraints;
    assert_eq!(constraints.effective_minimum_witnesses(), 0);
    assert!(constraints.effective_allow_pending_review());
    assert_eq!(constraints.effective_time_policy(), TimePolicy::Strict);
}

#[test]
fn signing_refuses_other_keys_and_invalid_content() {
    let w = world();
    let mut envelope = w.unsigned_capability();
    let other = new_key(Suite::MlDsa87EcdsaP384);
    assert_eq!(
        code_of(sign_capability(&mut envelope, &other, &w.policy)),
        "KW-8004"
    );
    envelope.capability.maximum_quantity = 0;
    assert_eq!(
        code_of(sign_capability(&mut envelope, &w.issuer.key, &w.policy)),
        "KW-1001"
    );
    let forbidden = Policy::with_tightenings(&[Tightening::forbid(Suite::MlDsa87EcdsaP384, None)]);
    let mut envelope = w.unsigned_capability();
    assert_eq!(
        code_of(sign_capability(&mut envelope, &w.issuer.key, &forbidden)),
        "KW-8002"
    );
}

/// A value that was deserialized, not parsed, gets the same checks: the issuer is the signer.
#[test]
fn verify_does_not_trust_a_value_that_was_not_parsed() {
    let w = world();
    let judge = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut document = serde_json::to_value(w.unsigned_capability()).unwrap();
        change(&mut document);
        sign_value(&mut document, &w.issuer.key, Purpose::CapabilityIssue);
        let envelope: CapabilityEnvelope = serde_json::from_value(document).unwrap();
        code_of(envelope.verify(&w.context()))
    };
    assert_eq!(judge(&|_| {}), "VALID");
    let other = json!(w.executor.id());
    assert_eq!(
        judge(&|d| d["authority"]["issuer_id"] = other.clone()),
        "KW-1211"
    );
    assert_eq!(
        judge(&|d| d["source"]["contract_version"] = json!("weave-record/1")),
        "KW-1001"
    );
    assert_eq!(judge(&|d| d["protocol"] = json!("kw-other")), "KW-1002");
    assert_eq!(judge(&|d| d["version"] = json!("0.1.0")), "KW-1003");
}

#[test]
fn a_failed_signing_leaves_no_signature() {
    let w = world();
    let good = w.capability();
    let refused = |change: &dyn Fn(&mut CapabilityEnvelope), key, policy| {
        let mut envelope = good.clone();
        change(&mut envelope);
        let code = code_of(sign_capability(&mut envelope, key, policy));
        assert_eq!(envelope.signature.value, "");
        code
    };
    let key = &w.issuer.key;
    let assurance =
        |e: &mut CapabilityEnvelope| e.source.assurance = SourceAssurance::ClassicalOnly;
    assert_eq!(refused(&assurance, key, &w.policy), "KW-1001");
    let issuer = |e: &mut CapabilityEnvelope| e.authority.issuer_id = w.executor.id().clone();
    assert_eq!(refused(&issuer, key, &w.policy), "KW-1211");
    assert_eq!(refused(&|_| {}, &w.executor.key, &w.policy), "KW-8004");
    let forbidden = Policy::with_tightenings(&[Tightening::forbid(key.suite(), None)]);
    assert_eq!(refused(&|_| {}, key, &forbidden), "KW-8002");
}

/// Policy and usage: the table of `signatures-0.2.md` section 7 as an artifact sees it.
#[test]
fn policy_and_usage() {
    let w = world();
    let envelope = bytes(&w.capability());
    let judge = |status, usage| {
        let lowered = Tightening {
            suite: Suite::MlDsa87EcdsaP384,
            purpose: None,
            status,
        };
        let policy = Policy::with_tightenings(&[lowered]);
        code_of(parse_capability(
            &envelope,
            &VerifyContext::new(&w.registry, &policy, usage),
        ))
    };
    assert_eq!(judge(Status::HistoryOnly, Usage::New), "KW-8002");
    assert_eq!(judge(Status::HistoryOnly, Usage::History), "VALID");
    assert_eq!(judge(Status::Forbidden, Usage::New), "KW-8002");
    assert_eq!(judge(Status::Forbidden, Usage::History), "KW-8002");
    // The usage for identity records never lets an artifact through.
    assert_eq!(judge(Status::Preferred, Usage::VouchedHistory), "KW-8002");
}

#[test]
fn assurance_rules_apply_together() {
    let w = world();
    let judge = |system, version: &str, assurance| {
        let mut envelope = w.unsigned_capability();
        envelope.source.system = system;
        envelope.source.contract_version = version.to_owned();
        envelope.source.assurance = assurance;
        code_of(sign_capability(&mut envelope, &w.issuer.key, &w.policy))
    };
    use SourceAssurance::{ClassicalOnly, NotEstablished, PostQuantum};
    use SourceSystem::{AuthorizedLocalIssuer, Axioweave, Test};
    for (system, version, allowed) in [
        (Axioweave, "weave-record/1", &[ClassicalOnly][..]),
        (
            Axioweave,
            "aw001-0.3",
            &[PostQuantum, ClassicalOnly, NotEstablished],
        ),
        (AuthorizedLocalIssuer, "local/1", &[PostQuantum]),
        (AuthorizedLocalIssuer, "weave-record/1", &[]),
        (Test, "aw001-0.3", &[NotEstablished]),
        (Test, "weave-record/1", &[]),
    ] {
        for assurance in SourceAssurance::ALL {
            let expected = if allowed.contains(assurance) {
                "VALID"
            } else {
                "KW-1001"
            };
            assert_eq!(
                judge(system, version, *assurance),
                expected,
                "{system} {version}"
            );
        }
    }
}

/// The registry is asked by identity and epoch; an error of the registry itself is passed on.
#[test]
fn registry_errors_are_passed_on() {
    struct Broken;
    impl KeyRegistry for Broken {
        fn keys_at(&self, _: &IdentityId, _: u32) -> Result<Vec<RegisteredKey>, ContractError> {
            Err(ContractError::new(ErrorCode::StorageIo, "gone"))
        }
    }
    let w = world();
    let context = VerifyContext::new(&Broken, &w.policy, Usage::New);
    assert_eq!(
        code_of(parse_capability(&bytes(&w.capability()), &context)),
        "KW-4001"
    );
    let receipt = w.receipt();
    assert_eq!(code_of(receipt.check_witnesses(&context)), "KW-4001");
}

#[test]
fn a_0_1_envelope_is_refused_by_version() {
    let w = world();
    let mut old = serde_json::to_value(w.capability()).unwrap();
    old["version"] = json!("0.1.0");
    old["signature"] = json!({"algorithm": "Ed25519", "value": "x"});
    let text = serde_json::to_vec(&old).unwrap();
    assert_eq!(code_of(parse_capability(&text, &w.context())), "KW-1003");
}
