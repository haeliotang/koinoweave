// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Import and derivation of `weave-record/2` (ADR 0015). Every container is judged by the external
//! verifier, here as in `kw`.

mod common;
mod support;
#[path = "support/v2.rs"]
mod v2;

use kw_bridge_weave::v2::record::KeyPurpose;
use kw_contract::{CapabilityEnvelope, SourceAssurance};
use kw_crypto::weave2::{Weave2SecretKey, Weave2Suite};
use kw_weave_intake::error::codes;
use kw_weave_intake::issuer::{self, Registration};
use kw_weave_intake::v2::{derive, import, judge};
use serde_json::{Value, json};
use std::fs;
use support::code_of;
use v2::*;

/// The grant of the default world and its evidence, received in the container `one`.
fn received(world: &World, grant: &Grant) -> (Value, Value, Value) {
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(grant, &evidence);
    let manifest = world.receive("one", &[&evidence, &grant], None);
    (grant, evidence, manifest)
}

fn count(world: &World, sql: &str) -> i64 {
    let conn = world.device.storage().connection();
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn capabilities(world: &World) -> i64 {
    count(world, "SELECT count(*) FROM capabilities")
}

#[test]
fn a_grant_becomes_one_capability() {
    let mut world = World::new();
    let (grant, _, manifest) = received(&world, &Grant::default());
    let again = world.import(&world.path("one"));
    assert_eq!((again.decision, again.exit), ("duplicate", 0));
    assert!(manifest["records"].as_array().unwrap().len() == 4);

    let policy = policy(&world.policy);
    let views = derive::list(&world.device, &policy, NOW_MS).unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(
        (views[0].verdict.as_str(), &views[0].derived_as),
        ("valid", &None)
    );

    let derived = world.derive(&grant).unwrap();
    let bytes = fs::read(world.path("kw001.json")).unwrap();
    let capability = CapabilityEnvelope::parse(&bytes).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let source = value
        .pointer("/capability/source")
        .or(value.pointer("/source"))
        .unwrap();
    assert_eq!(source["contract_version"], "weave-record/2");
    assert_eq!(
        source["record_digest"],
        derive::source_digest(&digest(&grant))
    );
    assert_eq!(
        source["assurance"],
        serde_json::to_value(SourceAssurance::PostQuantum).unwrap()
    );
    assert_eq!(
        capability.content_digest().unwrap().to_prefixed_hex(),
        derived.capability_digest
    );
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains(TICKET) && text.contains("2026-12-19T23:59:59Z"),
        "{text}"
    );
    assert_eq!(derived.issuer_wr_key_id, world.grantee.0);

    fs::remove_file(world.path("kw001.json")).unwrap();
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_ALREADY_DERIVED);
    assert_eq!(capabilities(&world), 1);
}

/// What the grant itself says decides, and nothing is signed or stored on a refusal.
#[test]
fn a_grant_that_does_not_fit_is_refused() {
    let cases: [(&str, Grant); 7] = [
        (
            codes::DERIVE_KINDS_ACTIONS,
            Grant {
                kinds: json!(["koinoweave.receipt"]),
                ..Default::default()
            },
        ),
        (
            codes::DERIVE_KINDS_ACTIONS,
            Grant {
                actions: json!(["accept"]),
                ..Default::default()
            },
        ),
        (
            codes::DERIVE_WINDOW,
            Grant {
                valid_until: Value::Null,
                ..Default::default()
            },
        ),
        (
            codes::DERIVE_WINDOW,
            Grant {
                valid_until: json!("2026-11-24T00:00:00.000Z"),
                ..Default::default()
            },
        ),
        (
            codes::DERIVE_WINDOW,
            Grant {
                valid_until: json!("2026-11-25T00:00:00.500Z"),
                ..Default::default()
            },
        ),
        (
            codes::DERIVE_WINDOW,
            Grant {
                recorded_at: "2026-11-26T00:00:00.000Z",
                ..Default::default()
            },
        ),
        (
            codes::DERIVE_SCOPE,
            Grant {
                ticket: "no spaces allowed",
                ..Default::default()
            },
        ),
    ];
    for (index, (code, case)) in cases.into_iter().enumerate() {
        let mut world = World::new();
        let (grant, ..) = received(&world, &case);
        assert_eq!(code_of(world.derive(&grant)), code, "case {index}");
        assert_eq!(capabilities(&world), 0);
        assert!(!world.path("kw001.json").exists());
    }
}

#[test]
fn only_a_grant_of_one_person_for_this_identity_counts() {
    // Somebody else is the grantee.
    let mut world = World::new();
    let own = world.grantee.clone();
    let other = Party::new("agent", KeyPurpose::Record);
    world.grantee = (other.id.clone(), other.inception());
    let (grant, ..) = received(&world, &Grant::default());
    world.grantee = own;
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_GRANTEE);

    // The right name with another inception: somebody made a log under this name.
    let mut world = World::new();
    world.grantee.1 = other.inception();
    let (grant, ..) = received(&world, &Grant::default());
    let error = world.derive(&grant).unwrap_err();
    assert_eq!(error.code, codes::DERIVE_NOT_AUTHORISED, "{error}");

    // An organization grants.
    let mut world = World::with_human(Party::new("organization", KeyPurpose::Record));
    let (grant, ..) = received(&world, &Grant::default());
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_HUMAN_ROOT);

    // Two people sign.
    let mut world = World::new();
    let second = Party::new("human", KeyPurpose::Record);
    let policy = [&world.human, &world.publisher, &second].map(Party::anchor);
    world.policy = policy_of(&policy);
    let evidence = world.evidence("handoff-1");
    let body = world.grant_body(&Grant::default(), &evidence);
    let grant = world
        .human
        .record("weave.grant", "grant-1", body, &[&second]);
    world.receive("one", &[&evidence, &grant, &second.log[0]], None);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_HUMAN_ROOT);
}

#[test]
fn a_grant_needs_its_evidence_in_the_same_container() {
    let mut world = World::new();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    world.receive("one", &[&grant], None);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_EVIDENCE);
    // It comes later, with the grant.
    world.receive("two", &[&grant, &evidence], None);
    world.derive(&grant).unwrap();

    // Evidence of another kind.
    let mut world = World::new();
    let mut evidence = world.evidence("handoff-1");
    evidence["kind"] = "axioweave.note".into();
    let grant = world.grant(&Grant::default(), &evidence);
    world.receive("one", &[&grant, &evidence], None);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_EVIDENCE);
}

/// A revocation counts wherever it comes from and whenever it takes effect inside the window.
#[test]
fn a_revoked_grant_is_refused() {
    for at in [RECORDED, "2026-12-01T00:00:00.000Z"] {
        let mut world = World::new();
        let (grant, ..) = received(&world, &Grant::default());
        let revocation = world.revocation(&grant, at);
        // In a container without the grant the revocation has nothing to refer to.
        world.receive("two", &[&grant, &revocation], None);
        assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_REVOKED, "{at}");
        let views = derive::list(&world.device, &policy(&world.policy), NOW_MS).unwrap();
        assert_eq!(views[0].revoked_by, [digest(&revocation)]);
    }
    // After the window it changes nothing.
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let revocation = world.revocation(&grant, UNTIL);
    world.receive("two", &[&grant, &revocation], None);
    world.derive(&grant).unwrap();
}

/// A revocation by somebody who did not make the grant is no revocation.
#[test]
fn a_revocation_by_a_stranger_does_not_count() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let stranger = Party::new("human", KeyPurpose::Record);
    world.policy = policy_of(&[&world.human, &world.publisher, &stranger].map(Party::anchor));
    let body = world.revocation(&grant, RECORDED)["body"].clone();
    let forged = stranger.record("weave.grant", "revocation-9", body, &[]);
    world
        .container(&[&grant, &forged, &stranger.log[0]], None)
        .write(&world.path("two"));
    assert_eq!(
        world.import(&world.path("two")).code,
        Some(codes::IMPORT_INVALID)
    );
    world.derive(&grant).unwrap();
}

#[test]
fn an_erased_grant_or_evidence_is_refused() {
    for erase_evidence in [false, true] {
        let mut world = World::new();
        let (grant, evidence, _) = received(&world, &Grant::default());
        let target = if erase_evidence { &evidence } else { &grant };
        let body = json!({
            "basis": null, "erased": reference(target), "executed_at": null,
            "reason": "retention-expired", "reason_note": null,
        });
        let erasure = world.human.record("weave.erasure", "erasure-1", body, &[]);
        let placeholder = json!({
            "attestation": reference(&erasure),
            "digest": digest(target),
            "format": "weave-record/2",
            "id": target["id"],
            "kind": "weave.erased",
            "origin": target["origin"],
        });
        world.receive("two", &[&erasure, &placeholder], None);
        assert_eq!(
            code_of(world.derive(&grant)),
            codes::DERIVE_ERASURE_ATTESTED
        );
    }
}

#[test]
fn a_ticket_and_an_id_are_used_once() {
    let mut world = World::new();
    let (first, evidence, _) = received(&world, &Grant::default());
    let second = world.grant(
        &Grant {
            id: "grant-2",
            ..Default::default()
        },
        &evidence,
    );
    world.receive("two", &[&evidence, &second], None);
    assert_eq!(code_of(world.derive(&first)), codes::DERIVE_TICKET_REUSED);
    assert_eq!(code_of(world.derive(&second)), codes::DERIVE_TICKET_REUSED);

    // The same person under another origin, which nobody checks.
    let mut world = World::new();
    let (first, evidence, _) = received(&world, &Grant::default());
    world.human.publisher = None;
    let moved = world.grant(&Grant::default(), &evidence);
    assert_ne!(moved["origin"], first["origin"]);
    world.receive("two", &[&evidence, &moved], None);
    assert_eq!(code_of(world.derive(&first)), codes::DERIVE_TICKET_REUSED);

    let mut world = World::new();
    let (first, evidence, _) = received(&world, &Grant::default());
    let same_id = world.grant(
        &Grant {
            ticket: "AXW-HANDOFF-9",
            ..Default::default()
        },
        &evidence,
    );
    world.receive("two", &[&evidence, &same_id], None);
    assert_eq!(code_of(world.derive(&first)), codes::DERIVE_ID_BYTES_DIFFER);
    assert_eq!(
        code_of(world.derive(&same_id)),
        codes::DERIVE_ID_BYTES_DIFFER
    );
}

/// The ticket was derived from a grant of the retired version, where the publisher had another
/// name.
#[test]
fn a_ticket_of_the_retired_version_is_used_up() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let conn = world.device.storage().connection();
    conn.execute(
        "INSERT INTO weave_grant_derivations (grant_digest, grant_origin_project, \
         grant_origin_instance, grant_id, ticket_ref, envelope_id, capability_digest, \
         issuer_identity_id, issuer_wr_key_id, derived_at_unix) \
         VALUES (?1, 'axioweave', 'ed25519:00', 'old', ?2, 'e', 'c', 'i', 'k', 0)",
        [&format!("sha256:{}", "0".repeat(64)), TICKET],
    )
    .unwrap();
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_TICKET_REUSED);
}

/// The same while the derivation in the other version is interrupted. This one is made with the new
/// version, and then told as one of the other.
#[test]
fn a_ticket_of_an_interrupted_derivation_in_the_other_version_is_used_up() {
    let mut world = World::new();
    let (grant, evidence, _) = received(&world, &Grant::default());
    let nowhere = world.derive_by("issuer", "missing/kw001.json", &grant, NOW_MS);
    assert!(nowhere.is_err());
    let conn = world.device.storage().connection();
    for sql in [
        "UPDATE weave_intake_audit SET detail = json_set(detail, '$.instance', 'ed25519:00') \
         WHERE action = 'derive-start'",
        "DELETE FROM weave_intake_audit WHERE action = 'weave2-import'",
    ] {
        assert_eq!(conn.execute(sql, []).unwrap(), 1, "{sql}");
    }
    let other = Grant {
        id: "other",
        ..Default::default()
    };
    let other = world.grant(&other, &evidence);
    world.receive("two", &[&evidence, &other], None);
    let refused = world.derive(&other).unwrap_err();
    assert_eq!(refused.code, codes::DERIVE_TICKET_REUSED);
    assert!(refused.message.contains("interrupted"), "{refused}");
}

/// The person's key was stolen and the person recovered. The old log alone would still make the
/// thief's grant good; the newer one, received with something else, does not.
#[test]
fn a_recovery_received_elsewhere_ends_the_old_key() {
    let recovery = Weave2SecretKey::generate(Weave2Suite::SlhDsa).unwrap();
    let human = Party::with_recovery("human", KeyPurpose::Record, &recovery.key_id());
    let mut world = World::with_human(human);
    let (grant, ..) = received(&world, &Grant::default());
    world.human.recover(&recovery, RECORDED);
    world.receive("two", &[], None);
    let error = world.derive(&grant).unwrap_err();
    assert_eq!(error.code, codes::DERIVE_NOT_VALID_NOW, "{error}");

    // A grant by the new key is good.
    let evidence = world.evidence("handoff-2");
    let grant = world.grant(
        &Grant {
            id: "grant-2",
            ticket: "AXW-HANDOFF-2",
            ..Default::default()
        },
        &evidence,
    );
    world.receive("three", &[&evidence, &grant], None);
    world.derive(&grant).unwrap();
}

/// A planned rotation does not touch what the key before it signed.
#[test]
fn a_rotation_keeps_older_grants() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    world.human.rotate();
    world.publisher.rotate();
    world.receive("two", &[], None);
    world.derive(&grant).unwrap();
}

#[test]
fn trust_comes_only_from_the_policy_of_the_command() {
    let mut world = World::new();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    let dir = world.path("one");
    world.container(&[&evidence, &grant], None).write(&dir);
    let good = world.policy.clone();

    world.policy = policy_of(&[world.human.anchor()]);
    assert_eq!(world.import(&dir).code, Some(codes::IMPORT_UNVERIFIABLE));
    world.policy = policy_of(&[world.publisher.anchor()]);
    assert_eq!(world.import(&dir).code, Some(codes::IMPORT_UNVERIFIABLE));
    world.policy = good.clone();
    world.policy["suites"]["mldsa65-ed25519-sha512"] =
        json!({"cutoff": "2026-11-24T00:00:00.000Z", "state": "deprecated"});
    assert_eq!(world.import(&dir).code, Some(codes::IMPORT_UNVERIFIABLE));
    assert_eq!(
        count(
            &world,
            "SELECT count(*) FROM weave_intake_audit WHERE decision = 'accepted'"
        ),
        0
    );

    // Accepted once; later the operator does not trust the person any more.
    world.policy = good;
    assert_eq!(world.import(&dir).decision, "accepted");
    world.policy = policy_of(&[world.publisher.anchor()]);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_VALID_NOW);
}

/// An instant in the past in the policy file would switch the end of the grant off.
#[test]
fn an_old_evaluation_time_does_not_turn_back_the_clock() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    world.policy["evaluation_time"] = json!("2026-11-22T00:00:00.000Z");
    // Only the verifier's own time decides about a cutoff. At the time in the file it is ahead.
    let approved = world.policy["suites"].clone();
    world.policy["suites"]["mldsa65-ed25519-sha512"] =
        json!({"cutoff": "2026-11-24T00:00:00.000Z", "state": "deprecated"});
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_VALID_NOW);
    world.policy["suites"] = approved;
    let after = NOW_MS + 40 * DAY_MS;
    assert_eq!(
        code_of(world.derive_at(&grant, after)),
        codes::DERIVE_WINDOW
    );
    world.policy["evaluation_time"] = json!("2027-06-01T00:00:00.000Z");
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_WINDOW);
}

#[test]
fn damaged_and_foreign_containers_are_refused_as_a_whole() {
    let world = World::new();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    let good = world.path("good");
    world.container(&[&evidence, &grant], None).write(&good);
    let copy = |name: &str| {
        let dir = world.path(name);
        support::copy_dir(&good, &dir);
        dir
    };
    let grant_file = format!("records/{}.json", &digest(&grant)["sha384:".len()..]);

    let changed = copy("changed");
    let text = fs::read_to_string(changed.join(&grant_file)).unwrap();
    fs::write(
        changed.join(&grant_file),
        text.replace("quantity=3", "quantity=9"),
    )
    .unwrap();
    let missing = copy("missing");
    fs::remove_file(missing.join(&grant_file)).unwrap();
    let extra = copy("extra");
    fs::write(extra.join("records/x.json"), "{}").unwrap();
    let readable = copy("readable");
    fs::create_dir(readable.join("readable")).unwrap();
    fs::write(readable.join("readable/index.html"), "<p>").unwrap();
    let old = common::received().join("container-1");
    for dir in [&changed, &missing, &extra, &readable, &old] {
        let outcome = world.import(dir);
        assert_eq!(
            (outcome.decision, outcome.code, outcome.exit),
            ("rejected", Some(codes::IMPORT_INVALID), 1),
            "{}: {}",
            dir.display(),
            outcome.message
        );
    }
    let store = world.path("dev/weave/intake-2/store");
    assert_eq!(fs::read_dir(store).unwrap().count(), 0);
    assert_eq!(world.import(&good).decision, "accepted");
}

/// Neither importer takes the format of the other, and neither tries.
#[test]
fn the_retired_importer_refuses_the_new_format() {
    let world = World::new();
    let dir = world.path("one");
    world.container(&[], None).write(&dir);
    let outcome = support::import_at(&world.device, &dir);
    assert_eq!(outcome.decision, "rejected", "{}", outcome.message);
}

#[test]
fn chains_are_followed_by_manifest_digest() {
    let world = World::new();
    let write = |name: &str, id: &str, previous: Option<&Value>| {
        let evidence = world.evidence(id);
        world
            .container(&[&evidence], previous)
            .write(&world.path(name))
    };
    let first = write("first", "h-1", None);
    let second = write("second", "h-2", Some(&first));
    write("third", "h-3", Some(&second));
    write("fork", "h-4", Some(&first));
    write("head", "h-5", None);
    let import = |name: &str| world.import(&world.path(name));

    assert_eq!(
        import("second").code,
        Some(codes::IMPORT_PREDECESSOR_MISSING)
    );
    assert_eq!(import("first").chain.as_deref(), Some("first"));
    assert!(import("second").chain.unwrap().starts_with("extends "));
    assert!(import("third").chain.unwrap().starts_with("extends "));
    let fork = import("fork");
    assert_eq!(
        (fork.decision, fork.code, fork.exit),
        ("accepted", Some(codes::IMPORT_FORK), 4)
    );
    assert_eq!(import("head").chain.as_deref(), Some("new chain head"));
}

/// What was accepted may have had a revocation in it. Without it nothing is decided.
#[test]
fn a_lost_original_stops_every_decision() {
    for lose in [true, false] {
        let mut world = World::new();
        let (grant, ..) = received(&world, &Grant::default());
        let store = world.path("dev/weave/intake-2/store");
        let original = fs::read_dir(&store)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let other = world.path("other");
        world.container(&[], None).write(&other);
        if lose {
            fs::rename(&original, world.path("gone")).unwrap();
        } else {
            let file = original.join("manifest.json");
            fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            fs::write(&file, "{}").unwrap();
        }
        let policy = policy(&world.policy);
        assert_eq!(code_of(world.derive(&grant)), codes::VERIFY_NOT_REPRODUCED);
        assert_eq!(
            code_of(world.try_import(&other)),
            codes::VERIFY_NOT_REPRODUCED
        );
        assert_eq!(
            code_of(derive::list(&world.device, &policy, NOW_MS)),
            codes::VERIFY_NOT_REPRODUCED
        );
    }
}

#[test]
fn an_accepted_original_is_judged_again() {
    let world = World::new();
    received(&world, &Grant::default());
    let conn = world.device.storage().connection();
    let id = import::accepted(conn).unwrap()[0].import_id.clone();
    let verify = |value: &Value| {
        import::verify(conn, world.device.data_dir(), &id, &policy(value), NOW_MS).unwrap()
    };
    assert!(verify(&world.policy).accepted);
    assert!(!verify(&policy_of(&[])).accepted);
    let unknown = import::verify(
        conn,
        world.device.data_dir(),
        "nothing",
        &policy(&world.policy),
        NOW_MS,
    );
    assert_eq!(code_of(unknown), codes::VERIFY_UNKNOWN);
}

/// A zip is taken in as it is.
#[test]
fn a_zip_is_accepted() {
    let mut world = World::new();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    world
        .container(&[&evidence, &grant], None)
        .write(&world.path("one"));
    let zip = world.path("one.zip");
    common::zip_of(&world.path("one"), &zip);
    let outcome = world.import(&zip);
    assert_eq!(outcome.decision, "accepted", "{}", outcome.message);
    world.derive(&grant).unwrap();
}

#[test]
fn a_policy_file_is_read_strictly() {
    let world = World::new();
    let text = kw_bridge_weave::wr::canonical(&world.policy).unwrap();
    for bad in [
        "{}".to_owned(),
        text.replace("weave-policy/1", "weave-policy/9"),
        text.replace("\"version\":1", "\"version\":1,\"version\":1"),
        text.replace("\"tsa\":[]", "\"tsa\":[],\"more\":1"),
    ] {
        assert_ne!(bad, text);
        assert_eq!(
            code_of(judge::Policy::parse(bad.as_bytes())),
            codes::POLICY_REFUSED
        );
    }
}

/// Until the last row is written an admitted capability is known by its first one only.
#[test]
fn an_interrupted_derivation_uses_up_the_grant_for_every_issuer() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let registration = Registration {
        label: "second",
        accept_classical_provenance: false,
        weave_2: true,
        valid_until: None,
        declaration_out: None,
    };
    let second = world.path("issuer2");
    issuer::init(
        &mut world.device,
        &second,
        support::SUITE,
        None,
        &support::MemoryRecovery::default(),
        &registration,
        NOW_MS / 1000,
    )
    .unwrap();

    let nowhere = world.derive_by("issuer", "missing/kw001.json", &grant, NOW_MS);
    assert!(nowhere.is_err());
    assert_eq!(capabilities(&world), 1);
    let other = world.derive_by("issuer2", "other.json", &grant, NOW_MS);
    assert_eq!(code_of(other), codes::DERIVE_ALREADY_DERIVED);
    assert!(!world.path("other.json").exists());
    // The first issuer finishes, and signs nothing again.
    world.derive(&grant).unwrap();
    assert_eq!(capabilities(&world), 1);
}

#[test]
fn a_revocation_within_the_last_second_counts() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let revocation = world.revocation(&grant, "2026-12-19T23:59:59.001Z");
    world.receive("two", &[&grant, &revocation], None);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_REVOKED);
}

/// The key of the revocation is cut off later, so neither now nor at the end is the grant revoked.
#[test]
fn a_revocation_that_counts_only_for_a_while_is_enough() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    world.human.rotate();
    let revocation = world.revocation(&grant, "2026-12-01T00:00:00.000Z");
    world.human.rotate_out("2026-12-10T00:00:00.000Z");
    world.receive("two", &[&grant, &revocation], None);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_REVOKED);
}

/// A container is accepted or refused as a whole. What its signers take back counts all the same.
#[test]
fn a_refused_container_still_takes_away() {
    // A revocation beside a record that nobody can judge.
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let revocation = world.revocation(&grant, RECORDED);
    let stranger = Party::new("human", KeyPurpose::Record);
    let note = stranger.record("axioweave.note", "n", json!({}), &[]);
    let message = world.refused("two", &[&grant, &revocation, &note, &stranger.log[0]]);
    assert!(message.contains("1 signed"), "{message}");
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_REVOKED);
    let views = derive::list(&world.device, &policy(&world.policy), NOW_MS).unwrap();
    assert_eq!(views[0].revoked_by, [digest(&revocation)]);
    // The same news is kept once, and the log of a stranger never.
    let message = world.refused("three", &[&grant, &revocation, &note, &stranger.log[0]]);
    assert!(!message.contains("signed identity"), "{message}");
    let kept = "SELECT count(*) FROM weave_intake_audit WHERE action = 'weave2-kept'";
    assert_eq!(count(&world, kept), 1);

    // An erasure.
    let mut world = World::new();
    let (grant, evidence, _) = received(&world, &Grant::default());
    let erasure = world.human.record(
        "weave.erasure",
        "e",
        json!({
            "basis": null, "erased": reference(&evidence), "executed_at": null,
            "reason": "retention-expired", "reason_note": null,
        }),
        &[],
    );
    world.refused("two", &[&evidence, &erasure, &note, &stranger.log[0]]);
    assert_eq!(
        code_of(world.derive(&grant)),
        codes::DERIVE_ERASURE_ATTESTED
    );

    // A fork of the log.
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    world.human.fork();
    world.refused("two", &[]);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_VALID_NOW);
}

/// The new log and the old grant come together, as in every complete export.
#[test]
fn a_recovery_beside_the_old_grant_ends_it() {
    let recovery = Weave2SecretKey::generate(Weave2Suite::SlhDsa).unwrap();
    let human = Party::with_recovery("human", KeyPurpose::Record, &recovery.key_id());
    let mut world = World::with_human(human);
    let (grant, evidence, _) = received(&world, &Grant::default());
    world.human.recover(&recovery, RECORDED);
    world.refused("two", &[&evidence, &grant]);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_VALID_NOW);
}

/// What a refused container brings gives nothing: here the new key of the granter.
#[test]
fn a_refused_container_gives_nothing() {
    let mut world = World::new();
    world.human.rotate();
    let evidence = world.evidence("handoff-1");
    let grant = world.grant(&Grant::default(), &evidence);
    let stranger = Party::new("human", KeyPurpose::Record);
    let note = stranger.record("axioweave.note", "n", json!({}), &[]);
    world.refused("one", &[&evidence, &grant, &note, &stranger.log[0]]);
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_GRANT_UNKNOWN);
}

#[test]
fn a_pinned_head_has_to_be_in_the_log() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    let mut later = Party::new("human", KeyPurpose::Record);
    later.rotate();
    let human = world.human.anchor()["identity"].clone();
    for anchor in world.policy["anchors"].as_array_mut().unwrap() {
        if anchor["identity"] == human {
            anchor["head"] = json!(later.head());
        }
    }
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_VALID_NOW);
}

#[test]
fn a_policy_that_allows_no_verdict_gives_nothing() {
    let mut world = World::new();
    let (grant, ..) = received(&world, &Grant::default());
    world.policy["digest_cutoff"] = json!("2026-12-10T00:00:00.000Z");
    assert_eq!(code_of(world.derive(&grant)), codes::DERIVE_NOT_AUTHORISED);
    assert_eq!(capabilities(&world), 0);
}

#[test]
fn a_stray_file_does_not_stop_imports() {
    let world = World::new();
    received(&world, &Grant::default());
    for dir in ["store", "staging"] {
        let file = format!("dev/weave/intake-2/{dir}/.DS_Store");
        fs::write(world.path(&file), "x").unwrap();
    }
    assert_eq!(world.import(&world.path("one")).decision, "duplicate");
}

/// Every interrupted import is repeated to the same end.
#[cfg(feature = "test-hooks")]
mod crash {
    use super::*;
    use std::path::Path;

    /// Runs in a process of its own; see `support::crash`.
    #[test]
    fn child() {
        let Some(root) = std::env::var_os("KW_CHILD_ROOT") else {
            return;
        };
        let root = Path::new(&root);
        let read = |name: &str| serde_json::from_slice(&fs::read(root.join(name)).unwrap());
        let policy_value: Value = read("policy.json").unwrap();
        let device = support::device(&root.join("dev"));
        let conn = device.storage().connection();
        let out = root.join("one");
        import::import(
            conn,
            device.data_dir(),
            &out,
            &policy(&policy_value),
            NOW_MS,
        )
        .unwrap();
    }

    #[test]
    fn an_interrupted_import_is_repeated() {
        for (point, decision) in [
            ("I-staged", "accepted"),
            ("I-before-rename", "accepted"),
            ("I-after-rename", "accepted"),
            ("I-after-commit", "duplicate"),
        ] {
            let mut world = World::new();
            let evidence = world.evidence("handoff-1");
            let grant = world.grant(&Grant::default(), &evidence);
            let container = world.container(&[&evidence, &grant], None);
            container.write(&world.path("one"));
            let bytes = serde_json::to_vec(&world.policy).unwrap();
            fs::write(world.path("policy.json"), bytes).unwrap();
            support::crash(world.root(), "import", point);
            if decision == "accepted" {
                let early = world.derive(&grant);
                assert_eq!(code_of(early), codes::DERIVE_GRANT_UNKNOWN, "{point}");
            }
            let again = world.import(&world.path("one"));
            assert_eq!(again.decision, decision, "{point}");
            let store = fs::read_dir(world.path("dev/weave/intake-2/store")).unwrap();
            assert_eq!(store.count(), 1, "{point}");
            world.derive(&grant).unwrap();
        }
    }
}
