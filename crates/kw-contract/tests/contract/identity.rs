// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! KW-004 with real signatures. The rules themselves are tested on many more sets, with stand-in
//! signatures, in `src/chain/tests.rs`.

use crate::support::*;
use kw_contract::*;
use kw_crypto::{Policy, Purpose, SecretKey, Status, Suite, Tightening, Usage};
use serde_json::{Value, json};
use std::sync::OnceLock;

const ALL: &[Purpose] = &OPERATIONAL_PURPOSES;

/// The records and keys of one identity that starts on the small suite `S`:
/// `G(S) <- R1(S) <- C(T, algorithm-failure)`, `G <- Rx(S)`, `C <- R2(S)`, `G <- V`, `G <- V!`.
struct Story {
    genesis: IdentityRecord,
    r1: IdentityRecord,
    rx: IdentityRecord,
    c: IdentityRecord,
    r2: IdentityRecord,
    stop: IdentityRecord,
    revoke: IdentityRecord,
    k0: SecretKey,
    k1: SecretKey,
    kc: SecretKey,
    recovery: SecretKey,
}

fn now() -> Timestamp {
    time("2026-06-01T00:00:00Z")
}

fn story() -> &'static Story {
    static STORY: OnceLock<Story> = OnceLock::new();
    STORY.get_or_init(|| {
        let policy = Policy::builtin();
        let until = || time("2026-07-01T00:00:00Z");
        let start = Identity::create(SMALL, ALL);
        let genesis = start.chain.records()[0].record().clone();
        let (k0, recovery) = (start.key, start.recovery);
        let (k1, kx, kc, k2) = (
            new_key(SMALL),
            new_key(SMALL),
            new_key(LARGE),
            new_key(SMALL),
        );
        let mut chain = start.chain;
        let g = genesis.digest().unwrap();
        let rotate = |chain: &IdentityChain, old: &SecretKey, new: &SecretKey| {
            chain
                .rotate(old, new, ALL, until(), now(), &policy)
                .unwrap()
        };
        let rx = rotate(&chain, &k0, &kx);
        let reason = RevokeReason::Other;
        let stop = chain
            .revoke_operational(&k0, reason, now(), &policy)
            .unwrap();
        let revoke = chain
            .revoke_final(&recovery, &g, reason, now(), &policy)
            .unwrap();
        let r1 = rotate(&chain, &k0, &k1);
        let parent = add(&mut chain, &r1);
        let plan = RecoverPlan {
            parent,
            new_key: &kc,
            purposes: ALL,
            new_recovery_key: None,
            reason: RecoverReason::AlgorithmFailure,
            compromised_epochs: &[],
            issued_at: now(),
        };
        let c = chain.recover(&recovery, &plan, &policy).unwrap();
        add(&mut chain, &c);
        let r2 = rotate(&chain, &kc, &k2);
        Story {
            genesis,
            r1,
            rx,
            c,
            r2,
            stop,
            revoke,
            k0,
            k1,
            kc,
            recovery,
        }
    })
}

fn values(records: &[&IdentityRecord]) -> Vec<Value> {
    records.iter().map(|r| r.to_value().unwrap()).collect()
}

fn import(chain: &mut IdentityChain, records: &[Value], policy: &Policy) -> Vec<&'static str> {
    let report = chain.import(records, policy, &no_other_identities).unwrap();
    report.issues.iter().map(|i| i.error.code_str()).collect()
}

fn empty() -> IdentityChain {
    IdentityChain::new(story().genesis.identity_id.clone())
}

fn without_small() -> Policy {
    Policy::with_tightenings(&[Tightening::forbid(SMALL, None)])
}

#[test]
fn a_story_with_real_signatures() {
    let s = story();
    let policy = Policy::builtin();
    let mut chain = empty();
    assert_eq!(
        import(&mut chain, &values(&[&s.genesis, &s.r1]), &policy),
        [""; 0]
    );
    let state = chain.state().unwrap();
    assert_eq!(state.status, IdentityStatus::Active);
    assert_eq!(state.current_key().unwrap().key, *s.k1.public_key());
    assert_eq!(chain.current_signer().unwrap().key_epoch, 1);
    import(&mut chain, &values(&[&s.rx]), &policy);
    assert_eq!(code_of(chain.current_signer()), "KW-8008");
    import(&mut chain, &values(&[&s.stop, &s.c]), &policy);
    let state = chain.state().unwrap();
    assert_eq!(state.head, Some(s.c.digest().unwrap()));
    assert_eq!(chain.current_signer().unwrap().key_epoch, 65_536);
    // The small suite failed: every key of it is out, ancestors and superseded ones.
    let bad = state
        .keys
        .iter()
        .filter(|k| k.state == KeyState::Compromised);
    assert_eq!(bad.count(), 3);
    import(&mut chain, &values(&[&s.revoke]), &policy);
    assert_eq!(code_of(chain.current_signer()), "KW-8010");
    // Rebuilt from storage it is the same.
    let stored: Vec<_> = chain
        .records()
        .iter()
        .map(|c| c.record().to_value().unwrap())
        .collect();
    assert_eq!(
        IdentityChain::load(chain.identity_id().clone(), &stored).unwrap(),
        chain
    );
}

/// All orders of a set with a fork, a stop, a recover and a late rotate, one record at a time and
/// as one file.
#[test]
fn all_permutations_with_real_signatures() {
    let s = story();
    let policy = Policy::builtin();
    let records = values(&[&s.genesis, &s.r1, &s.rx, &s.stop, &s.c]);
    let mut expected = empty();
    import(&mut expected, &records, &policy);
    assert_eq!(expected.state().unwrap().status, IdentityStatus::Active);
    let mut order: Vec<usize> = (0..records.len()).collect();
    let mut closed = 0;
    permute(&mut order, 0, &mut |order| {
        let shuffled: Vec<_> = order.iter().map(|i| records[*i].clone()).collect();
        let mut chain = empty();
        assert!(import(&mut chain, &shuffled, &policy).is_empty());
        assert_eq!(chain, expected);
        let mut chain = empty();
        let parent_closed = shuffled
            .iter()
            .all(|r| import(&mut chain, std::slice::from_ref(r), &policy).is_empty());
        if parent_closed {
            closed += 1;
            assert_eq!(chain.state(), expected.state());
        }
    });
    // Genesis first, C after R1: 4!/2.
    assert_eq!(closed, 12);
}

fn permute(items: &mut Vec<usize>, from: usize, visit: &mut impl FnMut(&[usize])) {
    if from == items.len() {
        return visit(items);
    }
    for i in from..items.len() {
        items.swap(from, i);
        permute(items, from + 1, visit);
        items.swap(from, i);
    }
}

/// Policy examples 12 to 15 of the specification.
#[test]
fn a_forbidden_suite_is_accepted_only_when_vouched_for() {
    let s = story();
    let policy = without_small();
    let mut chain = empty();
    let refused = import(&mut chain, &values(&[&s.genesis, &s.r1]), &policy);
    assert_eq!(refused, ["KW-8002", "KW-8002"]);
    assert!(chain.is_empty());

    let vouched = values(&[&s.genesis, &s.r1, &s.c]);
    assert!(import(&mut chain, &vouched, &policy).is_empty());
    let state = chain.state().unwrap();
    assert_eq!(state.current_key().unwrap().key, *s.kc.public_key());

    // R1 and Rx are S records; the branch Rx is not an ancestor of C and is refused.
    assert_eq!(import(&mut chain, &values(&[&s.rx]), &policy), ["KW-8002"]);
    assert_eq!(import(&mut chain, &values(&[&s.r2]), &policy), ["KW-8002"]);
    assert_eq!(chain.state().unwrap().head, Some(s.c.digest().unwrap()));

    // An artifact of a vouched key stays refused.
    let context = VerifyContext::new(&chain, &policy, Usage::New);
    let old = KeyRef::new(chain.identity_id().clone(), 0, s.k0.public_key());
    let checkpoint = LedgerCheckpoint::create(
        old,
        Digest::of_bytes(b"1"),
        1,
        Digest::of_bytes(b"1"),
        now(),
        &s.k0,
        &Policy::builtin(),
    )
    .unwrap();
    assert_eq!(code_of(checkpoint.verify(&context)), "KW-8002");
    let entry = state.key(0, &s.k0.public_key().key_id()).unwrap();
    assert_eq!(code_of(entry.state.check_signed_at(&now())), "KW-8009");

    // A chain accepted before the tightening stays valid, also when it is loaded again.
    let mut before = empty();
    import(
        &mut before,
        &values(&[&s.genesis, &s.r1]),
        &Policy::builtin(),
    );
    assert!(import(&mut before, &values(&[&s.genesis]), &policy).is_empty());
    assert_eq!(before.state().unwrap().status, IdentityStatus::Active);
}

/// A `rotate` never vouches, whoever signed it: only the recovery key outranks a suite that may be
/// broken. S -> L -> L, where the last record is by L alone.
#[test]
fn a_rotation_does_not_vouch_for_a_forbidden_suite() {
    let builtin = Policy::builtin();
    let start = Identity::create(SMALL, ALL);
    let (first, second) = (new_key(LARGE), new_key(LARGE));
    let mut chain = start.chain;
    for (old, new) in [(&start.key, &first), (&first, &second)] {
        let until = time("2026-07-01T00:00:00Z");
        let record = chain.rotate(old, new, ALL, until, now(), &builtin).unwrap();
        add(&mut chain, &record);
    }
    let records: Vec<Value> = chain
        .records()
        .iter()
        .map(|checked| checked.record().to_value().unwrap())
        .collect();
    let mut fresh = IdentityChain::new(chain.identity_id().clone());
    // The last one is permitted by itself, but its parent was refused.
    assert_eq!(
        import(&mut fresh, &records, &without_small()),
        ["KW-8002", "KW-8002", "KW-8007"]
    );
    assert!(fresh.is_empty());
    assert_eq!(import(&mut fresh, &records, &builtin), [""; 0]);
}

/// Replay judges recorded records as history: a retired suite passes, a forbidden one does not.
#[test]
fn recorded_records_of_a_retired_suite_are_history() {
    let s = story();
    let records = values(&[&s.genesis, &s.r1]);
    let retired = Policy::with_tightenings(&[Tightening {
        suite: SMALL,
        purpose: None,
        status: Status::HistoryOnly,
    }]);
    assert_eq!(import(&mut empty(), &records, &retired), ["KW-8002"; 2]);
    let codes = |policy: &Policy| -> Vec<&str> {
        let mut registry = IdentityRegistry::new();
        let id = &s.genesis.identity_id;
        registry.pin(id);
        let report = registry.import_recorded(id, &records, policy).unwrap();
        report.issues.iter().map(|i| i.error.code_str()).collect()
    };
    assert_eq!(codes(&retired), [""; 0]);
    assert_eq!(codes(&without_small()), ["KW-8002"; 2]);
}

/// A vouching record must itself be permitted, and it must be valid.
#[test]
fn an_invalid_or_forbidden_recover_vouches_for_nothing() {
    let s = story();
    let both = Policy::with_tightenings(&[
        Tightening::forbid(SMALL, None),
        Tightening::forbid(Suite::SlhDsaSha2_192s, None),
    ]);
    let chain = values(&[&s.genesis, &s.r1, &s.c]);
    assert_eq!(import(&mut empty(), &chain, &both), ["KW-8002"; 3]);
    let mut tampered = chain.clone();
    let mut signature = decode(&tampered[2]["signatures"][0]["value"]);
    signature[100] ^= 1;
    tampered[2]["signatures"][0]["value"] = encode(&signature);
    assert_eq!(
        import(&mut empty(), &tampered, &without_small()),
        ["KW-8002", "KW-8002", "KW-1005"]
    );
}

/// Section 3 of `validation-0.2.md`, document part, on a rotate record.
#[test]
fn document_checks() {
    let s = story();
    let policy = Policy::builtin();
    let mut held = empty();
    import(&mut held, &values(&[&s.genesis]), &policy);
    let base = values(&[&s.r1])[0].clone();
    let judge = |record: &Value| {
        let report = held
            .clone()
            .import(std::slice::from_ref(record), &policy, &no_other_identities)
            .unwrap();
        report.issues.first().map_or(("VALID", true), |issue| {
            (issue.error.code_str(), issue.record_digest.is_some())
        })
    };
    assert_eq!(judge(&base), ("VALID", true));
    let with = |change: &dyn Fn(&mut Value)| {
        let mut record = base.clone();
        change(&mut record);
        judge(&record)
    };
    let schema = ("KW-1001", false);
    type Change = Box<dyn Fn(&mut Value)>;
    let changes: Vec<(Change, (&str, bool))> = vec![
        (Box::new(|r| *r = json!(1)), schema),
        (
            Box::new(|r| r["protocol"] = json!("kw-capability")),
            ("KW-1002", false),
        ),
        (Box::new(|r| r["protocol"] = json!(null)), schema),
        (
            Box::new(|r| r["version"] = json!("0.1.0")),
            ("KW-1003", false),
        ),
        (Box::new(|r| r["type"] = json!("rotates")), schema),
        (Box::new(|r| r["type"] = json!("revoke")), schema),
        (Box::new(|r| r["extra"] = json!(1)), schema),
        (Box::new(|r| r["body"]["extra"] = json!(1)), schema),
        (Box::new(|r| r["body"]["key"]["epoch"] = json!(1)), schema),
        (
            Box::new(|r| r["body"]["reason"] = json!("device-loss")),
            schema,
        ),
        (Box::new(|r| r["seq"] = json!(0)), schema),
        (Box::new(|r| r["previous_digest"] = json!(null)), schema),
        (
            Box::new(|r| r["body"]["accept_until"] = json!("2026-02-30T00:00:00Z")),
            schema,
        ),
        (Box::new(|r| r["body"]["purposes"] = json!([])), schema),
        (
            Box::new(|r| r["body"]["purposes"] = json!(["capability-issue"])),
            schema,
        ),
        (
            Box::new(|r| r["body"]["purposes"] = json!(["identity-control", "capability-issue"])),
            schema,
        ),
        (
            Box::new(|r| r["body"]["purposes"] = json!(["identity-control", "identity-control"])),
            schema,
        ),
        (
            Box::new(|r| r["body"]["purposes"] = json!(["identity-control", "identity-recovery"])),
            schema,
        ),
        (Box::new(|r| r["signatures"] = json!([])), schema),
        (
            Box::new(|r| r["signatures"][0]["purpose"] = json!("capability-issue")),
            schema,
        ),
        (
            Box::new(|r| r["signatures"][0]["value"] = json!("")),
            schema,
        ),
        (
            Box::new(|r| r["body"]["key"]["public_key"] = json!("A")),
            schema,
        ),
        (
            Box::new(|r| r["body"]["key"]["suite"] = json!("Ed25519")),
            ("KW-8001", false),
        ),
        (
            Box::new(|r| r["signatures"][1]["suite"] = json!("Ed25519")),
            ("KW-8001", false),
        ),
        (
            Box::new(|r| r["body"]["key"]["public_key"] = json!("AAAA")),
            ("KW-8003", false),
        ),
        (
            // Of small order in the Ed25519 half.
            Box::new(|r| {
                let mut key = decode(&r["body"]["key"]["public_key"]);
                key[1952..].fill(0);
                r["body"]["key"]["public_key"] = encode(&key);
            }),
            ("KW-8003", false),
        ),
        (
            Box::new(|r| {
                r["body"]["key"] =
                    json!({"suite": "SLH-DSA-SHA2-192s", "public_key": encode(&[1; 48])})
            }),
            ("KW-8007", false),
        ),
        (
            Box::new(|r| {
                r["signatures"].as_array_mut().unwrap().swap(0, 1);
            }),
            ("KW-8007", false),
        ),
        (
            Box::new(|r| {
                r["signatures"].as_array_mut().unwrap().pop();
            }),
            ("KW-8007", false),
        ),
        (
            Box::new(|r| {
                let first = r["signatures"][0].clone();
                r["signatures"].as_array_mut().unwrap().push(first);
            }),
            ("KW-8007", false),
        ),
        (
            Box::new(|r| r["body"]["epoch"] = json!(2)),
            ("KW-8007", true),
        ),
        (
            Box::new(|r| r["signatures"][0]["suite"] = json!("SLH-DSA-SHA2-192s")),
            ("KW-8004", true),
        ),
        (
            Box::new(|r| r["signatures"][0]["key_id"] = r["signatures"][1]["key_id"].clone()),
            ("KW-8004", true),
        ),
        (
            Box::new(|r| r["issued_at"] = json!("2026-06-01T00:00:01Z")),
            ("KW-1005", true),
        ),
        (
            Box::new(|r| r["signatures"][0]["value"] = json!("AAAA")),
            ("KW-1005", true),
        ),
        (
            Box::new(|r| {
                let swap = r["signatures"][0]["value"].clone();
                r["signatures"][0]["value"] = r["signatures"][1]["value"].clone();
                r["signatures"][1]["value"] = swap;
            }),
            ("KW-1005", true),
        ),
    ];
    for (number, (change, expected)) in changes.iter().enumerate() {
        assert_eq!(with(change), *expected, "case {number}");
    }
    // A compressed P-384 point.
    let mut large = values(&[&s.c])[0].clone();
    let mut key = decode(&large["body"]["key"]["public_key"]);
    key[2592] = 2;
    large["body"]["key"]["public_key"] = encode(&key);
    assert_eq!(judge(&large), ("KW-8003", false));
    // Over the size limit as KW-CJ: a value may be long, but not three of them.
    let mut big = values(&[&s.genesis])[0].clone();
    let entry = big["signatures"][0].clone();
    big["signatures"].as_array_mut().unwrap().push(entry);
    for i in 0..3 {
        big["signatures"][i]["value"] = json!("A".repeat(21_632));
    }
    assert_eq!(judge(&big), schema);
}

/// The list of compromised epochs is bounded before anything is computed from it.
#[test]
fn compromised_epochs_are_bounded_and_ascending() {
    let s = story();
    let with = |epochs: Vec<u32>| {
        let mut record = values(&[&s.c]);
        record[0]["body"]["compromised_epochs"] = json!(epochs);
        import(&mut empty(), &record, &Policy::builtin())
    };
    // Well-formed, but its parent is not held.
    assert_eq!(with((0..256).collect()), ["KW-8007"]);
    assert_eq!(with((0..257).collect()), ["KW-1001"]);
    assert_eq!(with(vec![1, 0]), ["KW-1001"]);
    assert_eq!(with(vec![1, 1]), ["KW-1001"]);
}

/// What an attacker with the operational key can make: a signature by the wrong key never helps.
#[test]
fn signatures_are_by_the_keys_in_force() {
    let s = story();
    let policy = Policy::builtin();
    let mut held = empty();
    import(&mut held, &values(&[&s.genesis, &s.r1]), &policy);
    let judge = |record: &Value| import(&mut held.clone(), std::slice::from_ref(record), &policy);
    // A new rotate after R1, signed by K0 instead of K1.
    let mut chain = empty();
    import(&mut chain, &values(&[&s.genesis, &s.r1]), &policy);
    let fresh = new_key(SMALL);
    let until = time("2026-07-01T00:00:00Z");
    let good = chain
        .rotate(&s.k1, &fresh, ALL, until.clone(), now(), &policy)
        .unwrap();
    let mut record = good.to_value().unwrap();
    assert!(judge(&record).is_empty());
    sign_record(&mut record, &[&s.k0, &fresh]);
    assert_eq!(judge(&record), ["KW-8004"]);
    sign_record(&mut record, &[&s.k1, &s.k0]);
    assert_eq!(judge(&record), ["KW-8004"]);
    // The makers refuse wrong keys themselves.
    let made = chain.rotate(&s.k0, &fresh, ALL, until.clone(), now(), &policy);
    assert_eq!(code_of(made), "KW-8004");
    let made = chain.rotate(&s.k1, &s.k0, ALL, until.clone(), now(), &policy);
    assert_eq!(code_of(made), "KW-8007");
    let made = chain.rotate(
        &s.k1,
        &fresh,
        &[Purpose::ReceiptExecute],
        until,
        now(),
        &policy,
    );
    assert_eq!(code_of(made), "KW-1001");
    let g = s.genesis.digest().unwrap();
    // A composite key cannot make a recovery signature at all.
    let made = chain.revoke_final(&s.k0, &g, RevokeReason::Other, now(), &policy);
    assert_eq!(code_of(made), "KW-8002");
}

/// A `recover` that changes the recovery key: afterwards only the new one counts.
#[test]
fn a_new_recovery_key_replaces_the_old_one() {
    let s = story();
    let policy = Policy::builtin();
    let mut chain = empty();
    import(&mut chain, &values(&[&s.genesis]), &policy);
    let (key, new_recovery) = (new_key(SMALL), new_key(Suite::SlhDsaSha2_192s));
    let plan = RecoverPlan {
        parent: s.genesis.digest().unwrap(),
        new_key: &key,
        purposes: ALL,
        new_recovery_key: Some(&new_recovery),
        reason: RecoverReason::DeviceLoss,
        compromised_epochs: &[],
        issued_at: now(),
    };
    let record = chain.recover(&s.recovery, &plan, &policy).unwrap();
    assert_eq!(record.signatures.len(), 3);
    assert!(record.to_canonical().unwrap().len() <= MAX_IDENTITY_RECORD_BYTES);
    let head = add(&mut chain, &record);
    let revoke = |key| {
        let made = chain.revoke_final(key, &head, RevokeReason::Other, now(), &policy);
        code_of(made)
    };
    assert_eq!(revoke(&s.recovery), "KW-8004");
    assert_eq!(revoke(&new_recovery), "VALID");
    assert_eq!(chain.recovery_base(), Some(head));
}

#[test]
fn registry_pins_and_keeps_keys_apart() {
    let s = story();
    let policy = Policy::builtin();
    let mut registry = IdentityRegistry::new();
    let id = s.genesis.identity_id.clone();
    let records = values(&[&s.genesis, &s.r1]);
    assert_eq!(code_of(registry.import(&id, &records, &policy)), "KW-1006");
    registry.pin(&id);
    assert_eq!(
        registry.import(&id, &records, &policy).unwrap().added.len(),
        2
    );
    assert_eq!(
        registry.import(&id, &records, &policy).unwrap().known.len(),
        2
    );
    assert_eq!(registry.keys_at(&id, 1).unwrap()[0].key, *s.k1.public_key());
    assert!(registry.keys_at(&id, 2).unwrap().is_empty());

    // Another identity with the recovery key or the operational key of this one.
    let genesis = |key: &SecretKey, recovery: &SecretKey| {
        IdentityChain::create_genesis(key, recovery, ALL, now(), &policy).unwrap()
    };
    let other = genesis(&new_key(SMALL), &s.recovery);
    registry.pin(&other.identity_id);
    let report = registry
        .import(&other.identity_id, &values(&[&other]), &policy)
        .unwrap();
    assert_eq!(report.issues[0].error.code_str(), "KW-8007");
    let mut foreign = IdentityChain::new(other.identity_id.clone());
    add(&mut foreign, &other);
    let mut registry = IdentityRegistry::new();
    registry.insert(foreign).unwrap();
    let mut chain = empty();
    import(&mut chain, &records, &policy);
    assert_eq!(code_of(registry.insert(chain)), "KW-8007");

    // A record of another identity in the wrong file.
    assert_eq!(
        import(&mut empty(), &values(&[&other]), &policy),
        ["KW-8007"]
    );
}

#[test]
fn proof_of_possession_is_not_transferable() {
    let s = story();
    let policy = Policy::builtin();
    let mut held = empty();
    import(&mut held, &values(&[&s.genesis]), &policy);
    // K0's owner announces a key it does not hold, with a proof copied from another record.
    let mut record = values(&[&s.r1])[0].clone();
    record["body"]["accept_until"] = json!("2026-08-01T00:00:00Z");
    let proof = record["signatures"][1].clone();
    sign_record(&mut record, &[&s.k0, &s.k0]);
    record["signatures"][1] = proof;
    assert_eq!(import(&mut held, &[record], &policy), ["KW-1005"]);
}
