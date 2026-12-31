// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The input-to-code table of `validation-0.2.md` section 4, applied to all four artifact kinds.
//! Documents are changed as JSON and signed again, so that the code never comes from a broken
//! signature by accident.

use crate::support::*;
use kw_contract::*;
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Purpose, SecretKey, Suite};
use serde_json::{Value, json};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Capability,
    Receipt,
    Checkpoint,
    Binding,
}

const KINDS: [Kind; 4] = [
    Kind::Capability,
    Kind::Receipt,
    Kind::Checkpoint,
    Kind::Binding,
];

impl Kind {
    fn sample(self) -> Value {
        let w = world();
        match self {
            Self::Capability => serde_json::to_value(w.capability()),
            Self::Receipt => serde_json::to_value(w.receipt()),
            Self::Checkpoint => serde_json::to_value(w.checkpoint()),
            Self::Binding => serde_json::to_value(w.binding()),
        }
        .unwrap()
    }

    fn signer(self) -> (&'static SecretKey, Purpose) {
        let w = world();
        match self {
            Self::Capability => (&w.issuer.key, Purpose::CapabilityIssue),
            Self::Receipt => (&w.executor.key, Purpose::ReceiptExecute),
            Self::Checkpoint => (&w.executor.key, Purpose::LedgerCheckpoint),
            Self::Binding => (&w.executor.key, Purpose::InteropKeyBinding),
        }
    }

    fn judge_bytes(self, bytes: &[u8]) -> &'static str {
        let context = world().context();
        match self {
            Self::Capability => code_of(parse_capability(bytes, &context)),
            Self::Receipt => code_of(parse_receipt_strict(bytes, &context)),
            Self::Checkpoint => {
                code_of(LedgerCheckpoint::parse(bytes).and_then(|c| c.verify(&context)))
            }
            Self::Binding => {
                code_of(InteropKeyBinding::parse(bytes).and_then(|b| b.verify(&context)))
            }
        }
    }

    fn judge(self, document: &Value) -> &'static str {
        self.judge_bytes(&serde_json::to_vec(document).unwrap())
    }

    /// Change, sign again, judge.
    fn with(self, change: impl Fn(&mut Value)) -> &'static str {
        let mut document = self.sample();
        change(&mut document);
        let (key, purpose) = self.signer();
        sign_value(&mut document, key, purpose);
        self.judge(&document)
    }

    /// Change without signing again.
    fn altered(self, change: impl Fn(&mut Value)) -> &'static str {
        let mut document = self.sample();
        change(&mut document);
        self.judge(&document)
    }
}

/// Replace the member at a JSON pointer.
fn set(pointer: &'static str, value: Value) -> impl Fn(&mut Value) {
    move |document| *document.pointer_mut(pointer).expect(pointer) = value.clone()
}

fn insert(pointer: &'static str, name: &'static str) -> impl Fn(&mut Value) {
    move |document| {
        let object = document.pointer_mut(pointer).unwrap();
        object
            .as_object_mut()
            .unwrap()
            .insert(name.to_owned(), json!(1));
    }
}

fn remove(pointer: &'static str, name: &'static str) -> impl Fn(&mut Value) {
    move |document| {
        let object = document.pointer_mut(pointer).unwrap();
        assert!(object.as_object_mut().unwrap().remove(name).is_some());
    }
}

#[test]
fn samples_are_valid_also_pretty_printed() {
    for kind in KINDS {
        assert_eq!(kind.with(|_| {}), "VALID", "{kind:?}");
        let pretty = serde_json::to_vec_pretty(&kind.sample()).unwrap();
        assert_eq!(kind.judge_bytes(&pretty), "VALID", "{kind:?}");
    }
}

#[test]
fn p1_bytes() {
    for kind in KINDS {
        let good = serde_json::to_string(&kind.sample()).unwrap();
        let padded = |len: usize| format!("{good}{}", " ".repeat(len - good.len()));
        assert_eq!(kind.judge_bytes(padded(262_144).as_bytes()), "VALID");
        let duplicate = good.replacen('{', "{\"version\":\"0.2.0\",", 1);
        let escaped = good.replacen('{', "{\"\\u0076ersion\":\"0.2.0\",", 1);
        for bad in [
            padded(262_145),
            String::new(),
            good[..good.len() - 1].to_owned(),
            format!("\u{feff}{good}"),
            format!("{good}{{}}"),
            format!("[{good}]"),
            duplicate,
            escaped,
        ] {
            assert_eq!(kind.judge_bytes(bad.as_bytes()), "KW-1001", "{kind:?}");
        }
    }
    let good = serde_json::to_string(&Kind::Capability.sample()).unwrap();
    for number in ["10.0", "1e1", "010"] {
        let bad = good.replace(
            "\"maximum_quantity\":10",
            &format!("\"maximum_quantity\":{number}"),
        );
        assert_ne!(bad, good);
        assert_eq!(Kind::Capability.judge_bytes(bad.as_bytes()), "KW-1001");
    }
}

#[test]
fn p2_p3_protocol_and_version() {
    for kind in KINDS {
        assert_eq!(kind.with(remove("", "protocol")), "KW-1001");
        assert_eq!(kind.with(set("/protocol", json!(2))), "KW-1001");
        assert_eq!(kind.with(set("/protocol", json!("kw-other"))), "KW-1002");
        assert_eq!(kind.with(remove("", "version")), "KW-1001");
        assert_eq!(kind.with(set("/version", Value::Null)), "KW-1001");
        for version in ["0.1.0", "0.2.1", "0.2", "1.0.0", "0.2.0 "] {
            assert_eq!(kind.with(set("/version", json!(version))), "KW-1003");
        }
        // Before the schema, and protocol before version.
        let foreign = json!({"protocol": "kw-other", "version": "0.1.0", "x": 1});
        assert_eq!(kind.judge(&foreign), "KW-1002");
        let protocol = kind.sample()["protocol"].clone();
        let old = json!({"protocol": protocol, "version": "0.1.0", "x": 1});
        assert_eq!(kind.judge(&old), "KW-1003");
    }
    // A document of one kind given as another kind.
    let capability = serde_json::to_vec(&Kind::Capability.sample()).unwrap();
    assert_eq!(Kind::Receipt.judge_bytes(&capability), "KW-1002");
}

/// Every object of every kind: an extra member and each missing mandatory member are refused.
#[test]
fn p4_member_sets() {
    fn objects(value: &Value, at: String, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                out.push(at.clone());
                for (name, inner) in map {
                    objects(inner, format!("{at}/{name}"), out);
                }
            }
            Value::Array(items) => {
                for (i, inner) in items.iter().enumerate() {
                    objects(inner, format!("{at}/{i}"), out);
                }
            }
            _ => {}
        }
    }
    let optional = [
        "minimum_witnesses",
        "allow_pending_review",
        "time_policy",
        "privacy",
    ];
    for kind in KINDS {
        let sample = kind.sample();
        let mut pointers = Vec::new();
        objects(&sample, String::new(), &mut pointers);
        for pointer in pointers {
            let mut extra = sample.clone();
            let object = extra.pointer_mut(&pointer).unwrap();
            object["surprise"] = json!(true);
            assert_eq!(kind.judge(&extra), "KW-1001", "{kind:?} {pointer}");
            for name in sample
                .pointer(&pointer)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
            {
                let mut changed = sample.clone();
                let object = changed.pointer_mut(&pointer).unwrap();
                // Null instead of the value: never allowed, not even for optional members.
                object[name.as_str()] = Value::Null;
                assert_eq!(kind.judge(&changed), "KW-1001", "{kind:?} {pointer}/{name}");
                let object = changed.pointer_mut(&pointer).unwrap();
                object.as_object_mut().unwrap().remove(name);
                // Without an optional member only the signature is wrong.
                let expected = if optional.contains(&name.as_str()) {
                    "KW-1005"
                } else {
                    "KW-1001"
                };
                assert_eq!(kind.judge(&changed), expected, "{kind:?} {pointer}/{name}");
            }
        }
    }
}

#[test]
fn p4_values() {
    let digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let upper = digest.replacen("000000", "ABCDEF", 1);
    let capability: &[(&str, Value)] = &[
        (
            "/envelope_id",
            json!("B1E5C1A2-4F3D-4A6B-9C7E-8D2F0A1B3C4D"),
        ),
        (
            "/envelope_id",
            json!("b1e5c1a2-4f3d-1a6b-9c7e-8d2f0a1b3c4d"),
        ),
        ("/source/system", json!("other")),
        ("/source/system", json!({"axioweave": null})),
        ("/source/contract_version", json!("")),
        ("/source/contract_version", json!("x".repeat(65))),
        ("/source/record_digest", json!(upper)),
        ("/source/record_digest", json!(format!("{digest}\n"))),
        ("/source/assurance", json!("STRONG")),
        ("/source/assurance", json!("CLASSICAL_ONLY")),
        ("/authority/issuer_id", json!("issuer-1")),
        ("/capability/ticket_ref", json!("")),
        ("/capability/ticket_ref", json!("a b")),
        ("/capability/ticket_ref", json!("a\n")),
        ("/capability/ticket_ref", json!("a".repeat(257))),
        ("/capability/action", json!("release_resource")),
        ("/capability/maximum_quantity", json!(0)),
        ("/capability/maximum_quantity", json!(1_000_000_001)),
        ("/capability/maximum_quantity", json!("10")),
        ("/capability/maximum_quantity", json!(-1)),
        ("/constraints/maximum_offline_uses", json!(0)),
        ("/constraints/maximum_offline_uses", json!(1_000_001)),
        ("/constraints/minimum_witnesses", json!(11)),
        ("/constraints/allow_pending_review", json!(1)),
        ("/constraints/time_policy", json!("LAX")),
        ("/constraints", json!([])),
        ("/signature/key_epoch", json!(4_294_967_296u64)),
        ("/signature/key_epoch", json!(-1)),
        ("/signature/key_id", json!("kwk2-00")),
        ("/signature/suite", json!("")),
        ("/signature/suite", json!("a_b")),
        ("/signature/suite", json!("a".repeat(65))),
    ];
    for (pointer, value) in capability {
        assert_eq!(
            Kind::Capability.with(set(pointer, value.clone())),
            "KW-1001",
            "{pointer} {value}"
        );
    }
    for time in [
        "2026-11-07T00:00:00+00:00",
        "2026-11-07T00:00:00z",
        "2026-11-07T00:00:00.1234567890Z",
        "2026-11-07T00:00:60Z",
        "2026-02-30T00:00:00Z",
        "0000-01-01T00:00:00Z",
        "2026-11-07T00:00:00Z\n",
    ] {
        let bad = Kind::Capability.with(set("/constraints/not_before", json!(time)));
        assert_eq!(bad, "KW-1001", "{time}");
    }
    let receipt = Kind::Receipt.sample();
    let parent = receipt["causality"]["parent_event_digests"][0].clone();
    let many: Vec<_> = (0..65u32)
        .map(|n| json!(Digest::of_bytes(&n.to_le_bytes())))
        .collect();
    let witness = receipt["witnesses"][0].clone();
    let mut signed_witness = witness.clone();
    signed_witness["signed_at"] = json!("2026-11-07T00:00:00Z");
    for (pointer, value) in [
        ("/causality/parent_event_digests", json!([parent, parent])),
        ("/causality/parent_event_digests", json!(many)),
        ("/witnesses", json!(vec![witness; 11])),
        ("/witnesses/0", signed_witness),
        ("/resource/quantity", json!(0)),
        ("/execution/status", json!("DONE")),
        (
            "/privacy",
            json!({"disclosure_policy": "MINIMAL", "nullifier_scope": ""}),
        ),
        (
            "/privacy",
            json!({"disclosure_policy": "MINIMAL", "nullifier_scope": "x".repeat(129)}),
        ),
    ] {
        assert_eq!(
            Kind::Receipt.with(set(pointer, value)),
            "KW-1001",
            "{pointer}"
        );
    }
    // 64 pass the structure check; only the witness signatures no longer fit.
    assert_eq!(
        Kind::Receipt.with(set("/causality/parent_event_digests", json!(many[..64]))),
        "KW-1005"
    );
    for seq in [json!(0), json!(9_223_372_036_854_775_808u64)] {
        assert_eq!(Kind::Checkpoint.with(set("/seq", seq)), "KW-1001");
    }
    assert_eq!(Kind::Checkpoint.with(set("/seq", json!(i64::MAX))), "VALID");
    for (pointer, value) in [
        ("/role", json!("witness")),
        ("/wr_key_id", json!("ed25519:00")),
        ("/wr_public_key", json!("AAAA")),
        ("/wr_proof", json!("AAAA")),
    ] {
        assert_eq!(
            Kind::Binding.with(set(pointer, value)),
            "KW-1001",
            "{pointer}"
        );
    }
    // Members of the 0.1 signature blocks.
    let old = insert("/signature", "algorithm");
    assert_eq!(Kind::Capability.with(old), "KW-1001");
    assert_eq!(
        Kind::Capability.with(insert("/authority", "key_id")),
        "KW-1001"
    );
}

#[test]
fn p4_signature_values() {
    for kind in KINDS {
        let value = kind.sample()["signature"]["value"]
            .as_str()
            .unwrap()
            .to_owned();
        for bad in [
            String::new(),
            value[..value.len() - 1].to_owned(),
            format!("{value}\n"),
            format!(" {value}"),
            "-_-_".to_owned(),
            "AB==".to_owned(),
            "A".repeat(21_636),
        ] {
            assert_eq!(kind.altered(set("/signature/value", json!(bad))), "KW-1001");
        }
        // Well-formed, but no length of any suite.
        for wrong in ["AAAA".to_owned(), "A".repeat(21_632)] {
            assert_eq!(
                kind.altered(set("/signature/value", json!(wrong))),
                "KW-1005"
            );
        }
    }
    assert_eq!(
        Kind::Receipt.altered(set("/witnesses/1/value", json!(""))),
        "KW-1001"
    );
}

#[test]
fn p5_suites() {
    for suite in ["Ed25519", "id-mldsa87-ecdsa-p384-sha512", "ML-DSA-87"] {
        for kind in KINDS {
            assert_eq!(kind.with(set("/signature/suite", json!(suite))), "KW-8001");
        }
        assert_eq!(
            Kind::Receipt.with(set("/witnesses/1/suite", json!(suite))),
            "KW-8001"
        );
    }
    // Before P6 and P7, after P4.
    let both = |document: &mut Value| {
        document["signature"]["suite"] = json!("unknown");
        document["authority"]["issuer_id"] = json!(world().executor.id());
    };
    assert_eq!(Kind::Capability.with(both), "KW-8001");
    let structure = |document: &mut Value| {
        document["signature"]["suite"] = json!("unknown");
        document["capability"]["maximum_quantity"] = json!(0);
    };
    assert_eq!(Kind::Capability.with(structure), "KW-1001");
}

#[test]
fn p6_p7_cross_member_rules() {
    let w = world();
    let repeat = |document: &mut Value| document["witnesses"][1] = document["witnesses"][0].clone();
    assert_eq!(Kind::Receipt.with(repeat), "KW-1011");
    let executor = set("/witnesses/0/identity_id", json!(w.executor.id()));
    assert_eq!(Kind::Receipt.with(executor), "KW-1011");
    let other = json!(w.witness1.id());
    assert_eq!(
        Kind::Capability.with(set("/authority/issuer_id", other.clone())),
        "KW-1211"
    );
    assert_eq!(
        Kind::Checkpoint.with(set("/identity_id", other.clone())),
        "KW-1211"
    );
    assert_eq!(Kind::Binding.with(set("/identity_id", other)), "KW-1211");
}

#[test]
fn p9_registry() {
    let w = world();
    let nobody = format!("kwi2-{}", "0".repeat(64));
    for kind in KINDS {
        let unknown = |document: &mut Value| {
            document["signature"]["identity_id"] = json!(nobody);
            for pointer in ["/identity_id", "/authority/issuer_id"] {
                if let Some(owner) = document.pointer_mut(pointer) {
                    *owner = json!(nobody);
                }
            }
        };
        assert_eq!(kind.with(unknown), "KW-1006");
        assert_eq!(kind.with(set("/signature/key_epoch", json!(1))), "KW-1006");
        let foreign = json!(w.witness1.signer().key_id);
        assert_eq!(kind.with(set("/signature/key_id", foreign)), "KW-8004");
        let suite = json!(Suite::SlhDsaSha2_192s.id());
        assert_eq!(kind.with(set("/signature/suite", suite)), "KW-8004");
    }
    // A witness identity without the purposes of the other kinds.
    let witness = &w.witness2;
    for kind in [Kind::Checkpoint, Kind::Binding] {
        let mut document = kind.sample();
        document["identity_id"] = json!(witness.id());
        document["signature"] =
            serde_json::to_value(SignatureBlock::unsigned(witness.signer())).unwrap();
        sign_value(&mut document, &witness.key, kind.signer().1);
        assert_eq!(kind.judge(&document), "KW-8011");
    }
}

/// Signature bytes: halves, lengths, purposes and the DER rules, through the whole pipeline.
#[test]
fn p9_cryptography() {
    let kind = Kind::Capability; // ML-DSA-87 with P-384
    const PQ: usize = 4627;
    let bytes = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut document = kind.sample();
        let mut value = decode(&document["signature"]["value"]);
        change(&mut value);
        document["signature"]["value"] = encode(&value);
        kind.judge(&document)
    };
    assert_eq!(bytes(&|_| {}), "VALID");
    type Change<'a> = &'a dyn Fn(&mut Vec<u8>);
    let bad: [Change; 7] = [
        &|v| v[0] ^= 1,
        &|v| *v.last_mut().unwrap() ^= 1,
        &|v| v.push(0),
        &|v| v.truncate(PQ),
        &|v| {
            v.drain(..PQ);
        },
        &|v| v.rotate_left(PQ),
        &|v| v.truncate(1),
    ];
    for change in bad {
        assert_eq!(bytes(change), "KW-1005");
    }
    // s replaced by n - s is valid: signature bytes identify nothing.
    let other_s = |v: &mut Vec<u8>| {
        let der = v.split_off(PQ);
        v.extend(with_negated_s(&der));
    };
    assert_eq!(bytes(&other_s), "VALID");

    // Halves of two valid signatures over different messages do not combine.
    let first = decode(&kind.sample()["signature"]["value"]);
    let mixed = |v: &mut Vec<u8>| v[..PQ].copy_from_slice(&first[..PQ]);
    assert_eq!(bytes(&mixed), "KW-1005");

    // Made for another purpose.
    for kind in KINDS {
        for purpose in OPERATIONAL_PURPOSES {
            let mut document = kind.sample();
            sign_value(&mut document, kind.signer().0, purpose);
            let expected = if purpose == kind.signer().1 {
                "VALID"
            } else {
                "KW-1005"
            };
            assert_eq!(kind.judge(&document), expected, "{kind:?} {purpose}");
        }
    }
}

/// Re-encode an ECDSA P-384 signature with s replaced by n - s.
fn with_negated_s(der: &[u8]) -> Vec<u8> {
    const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                     581a0db248b0a77aecec196accc52973";
    let n: Vec<u8> = (0..48)
        .map(|i| u8::from_str_radix(&N[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let r_len = usize::from(der[3]);
    let r = &der[2..4 + r_len];
    let s = &der[6 + r_len..];
    let mut padded = [0u8; 49];
    padded[49 - s.len()..].copy_from_slice(s);
    let mut negated = vec![0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let digit = i16::from(n[i]) - i16::from(padded[i + 1]) - borrow;
        borrow = i16::from(digit < 0);
        negated[i] = digit.rem_euclid(256) as u8;
    }
    while negated.len() > 1 && negated[0] == 0 {
        negated.remove(0);
    }
    if negated[0] >= 0x80 {
        negated.insert(0, 0);
    }
    let mut body = r.to_vec();
    body.extend([2, negated.len() as u8]);
    body.extend(negated);
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

#[test]
fn binding_checks_after_p9() {
    let kind = Kind::Binding;
    let identity_point = {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        encode(&bytes)
    };
    assert_eq!(kind.with(set("/wr_public_key", identity_point)), "KW-8003");
    let other = WrSecretKey::generate().unwrap();
    let other_id = json!(other.public_key().key_id().as_str());
    assert_eq!(kind.with(set("/wr_key_id", other_id.clone())), "KW-8004");
    let swapped = |document: &mut Value| {
        document["wr_public_key"] = encode(other.public_key().as_bytes());
        document["wr_key_id"] = other_id.clone();
    };
    assert_eq!(kind.with(swapped), "KW-1005");
    assert_eq!(kind.with(set("/role", json!("issuer"))), "KW-1005"); // wr_proof covers it
    // The composite signature covers wr_proof.
    let proof = kind.sample()["wr_proof"].clone();
    let resigned = |document: &mut Value| {
        let key = &world().wr_key;
        let mut statement = document.clone();
        statement.as_object_mut().unwrap().remove("wr_proof");
        statement.as_object_mut().unwrap().remove("signature");
        statement["issued_at"] = json!("2026-11-08T13:00:01Z");
        let message = canonicalize_bytes(&statement).unwrap();
        document["wr_proof"] = encode(&key.sign_binding(&message).unwrap());
        assert_ne!(document["wr_proof"], proof);
    };
    assert_eq!(kind.altered(resigned), "KW-1005");
}
