// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which capabilities this device lets itself use, and when that ends.

mod common;

use common::*;
use kw_contract::{SourceAssurance, TimePolicy};
use kw_crypto::{Purpose, SecretKey, Suite, Tightening};
use kw_kernel::{AdmissionOutcome, CapabilityStatus, Device, FixedClock, IssuerTerms, PeerRole};

fn trusting(clock: &FixedClock, terms: IssuerTerms) -> (tempfile::TempDir, Device) {
    let (dir, mut device) = bare_device(0, clock);
    device
        .add_trusted_issuer(issuer().id(), &issuer().file(), terms)
        .unwrap();
    device
        .record_time_anchor("anchor", clock_now(clock), 0)
        .unwrap();
    (dir, device)
}

fn clock_now(clock: &FixedClock) -> i64 {
    kw_kernel::Clock::now_unix(clock)
}

/// S-01, IDS-05: a revocation reaches capabilities that were admitted before it.
#[test]
fn revoked_trust_stops_prepare_and_commit() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let envelope = capability(|_| {});
    let digest = admit(&mut device, &envelope);
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();

    device
        .revoke_trusted_issuer(issuer().id(), "key lost")
        .unwrap();
    assert_eq!(authority(&device, &digest), "REVOKED");
    let view = device.get_capability(&digest).unwrap().unwrap();
    assert_eq!(
        view.status,
        CapabilityStatus::Admitted,
        "status is separate"
    );
    assert_eq!(
        code(device.commit_delivery(&proposal.proposal_id, vec![])),
        "KW-1210"
    );
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-1210"
    );
    assert!(device.list_receipts().unwrap().is_empty());
    device.cancel_delivery(&proposal.proposal_id).unwrap();
    assert_eq!(device.list_stock().unwrap()[0].reserved, 0);

    // The known envelope stays a no-op, a new one is refused.
    let again = device.import_capability(&json(&envelope)).unwrap();
    assert_eq!(again.outcome, AdmissionOutcome::AlreadyIngested);
    assert_eq!(
        code(device.import_capability(&json(&capability(|_| {})))),
        "KW-1210"
    );
    assert_replays(&device);
}

/// S-02: adding an issuer again never lifts its revocation, and never changes its terms.
#[test]
fn trust_is_written_once() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    let events_before = event_count(&device);
    trust_issuer(&mut device);
    assert_eq!(event_count(&device), events_before, "the same terms: no-op");

    let mut wider = terms();
    wider.accept_classical_provenance = true;
    let add = |device: &mut Device, terms| {
        device.add_trusted_issuer(issuer().id(), &issuer().file(), terms)
    };
    assert_eq!(code(add(&mut device, wider)), "KW-6001");

    device
        .revoke_trusted_issuer(issuer().id(), "first")
        .unwrap();
    let row = device.list_trusted_issuers().unwrap().remove(0);
    assert_eq!(code(add(&mut device, terms())), "KW-1210");
    clock.advance(10);
    device
        .revoke_trusted_issuer(issuer().id(), "again")
        .unwrap();
    assert_eq!(device.list_trusted_issuers().unwrap(), [row]);
    assert_eq!(events(&device, "trust_issuer_revoked").len(), 1);
    assert_eq!(
        code(device.revoke_trusted_issuer(witness1().id(), "unknown")),
        "KW-1207"
    );
    assert_replays(&device);
}

/// S-06, IDS-12: both bounds of the trust window count.
#[test]
fn trust_window_is_enforced_on_both_sides() {
    let clock = FixedClock::new(NOW);
    let window = |from, until| IssuerTerms {
        valid_from_unix: from,
        valid_until_unix: until,
        ..terms()
    };
    for (from, until) in [(Some(NOW + 1000), None), (None, Some(NOW - 1000))] {
        let (_dir, mut device) = trusting(&clock, window(from, until));
        assert_eq!(
            code(device.import_capability(&json(&capability(|_| {})))),
            "KW-1210"
        );
    }
    // Uncertain: the bound lies within the assessed interval.
    let (_dir, mut device) = trusting(&clock, window(Some(NOW), None));
    let strict = device
        .import_capability(&json(&capability(|_| {})))
        .unwrap();
    assert_eq!(strict.outcome, AdmissionOutcome::Quarantined);
    let decision = &events(&device, "capability_quarantined")[0]["decision"];
    assert_eq!(decision["reason_code"], "KW-1104");
    let degraded = capability(|e| e.constraints.time_policy = Some(TimePolicy::AllowDegraded));
    admit(&mut device, &degraded);

    assert_eq!(
        code(device.add_trusted_issuer(
            witness1().id(),
            &witness1().file(),
            window(Some(NOW), Some(NOW - 1))
        )),
        "KW-1001"
    );
}

/// S-09, IDS-12: turning the wall clock back does not extend trust. The anchor bounds the time,
/// and a clock before the anchor gives no time at all.
#[test]
fn the_wall_clock_does_not_authorize() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = trusting(
        &clock,
        IssuerTerms {
            valid_until_unix: Some(NOW + 100),
            ..terms()
        },
    );
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let digest = admit(&mut device, &capability(|_| {}));

    // A better anchor says that the wall clock is an hour slow. The wall clock still reads a
    // moment inside the trust window.
    device.record_time_anchor("radio", NOW + 3600, 0).unwrap();
    assert_eq!(authority(&device, &digest), "SUSPENDED");
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-1210"
    );
    clock.set(NOW - 500);
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-1103"
    );
    assert_replays(&device);
}

/// SUSPENDED is not final: the authority state follows the assessed time.
#[test]
fn authority_returns_with_the_time_anchor() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    // Uncertainty of a month: the window of a week can no longer be established.
    device.record_time_anchor("bad", NOW, 30 * DAY).unwrap();
    assert_eq!(authority(&device, &digest), "SUSPENDED");
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-1104"
    );
    device.record_time_anchor("good", NOW, 0).unwrap();
    assert_eq!(authority(&device, &digest), "ACTIVE");
    deliver(&mut device, &digest, 1, &[]);

    // Without an event the stored state is old; a delivery judges for itself, and
    // `recheck_capabilities` brings the rows up to date.
    clock.advance(30 * DAY);
    assert_eq!(authority(&device, &digest), "ACTIVE");
    let changed = device.recheck_capabilities().unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].authority_state, "SUSPENDED");
    assert!(device.recheck_capabilities().unwrap().is_empty());
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-1102"
    );
    assert_replays(&device);
}

/// The state found at prepare stays although the operation fails.
#[test]
fn a_refused_delivery_records_the_authority_state() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    clock.advance(30 * DAY);
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-1102"
    );
    assert_eq!(authority(&device, &digest), "SUSPENDED");
    let changed = events(&device, "capability_authority_changed");
    assert_eq!(changed.last().unwrap()["reason_code"], "KW-1102");
    assert_replays(&device);
}

/// M-03: limits come from the signed envelope, whatever the columns say.
#[test]
fn limits_are_read_from_the_signed_envelope() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let strict = capability(|e| {
        e.constraints.minimum_witnesses = Some(2);
        e.constraints.allow_pending_review = Some(false);
        e.constraints.maximum_offline_uses = 1;
    });
    let digest = admit(&mut device, &strict);
    sql(
        &device,
        "UPDATE capabilities SET minimum_witnesses = 0, allow_pending_review = 1,
             maximum_quantity = 1000, maximum_offline_uses = 100, expires_at_unix = 4000000000",
    );
    let mut prepare = |quantity, witnesses: &[&Identity]| {
        code(device.prepare_delivery(request(&digest, quantity, witnesses)))
    };
    assert_eq!(prepare(1, &[]), "KW-3005");
    assert_eq!(prepare(11, &[witness1(), witness2()]), "KW-1201");
    clock.advance(8 * DAY);
    assert_eq!(prepare(1, &[witness1(), witness2()]), "KW-1102");
    let replay = device.verify_replay().unwrap();
    assert!(!replay.projections_match, "replay must see the columns too");
}

/// M-03: a changed envelope does not verify.
#[test]
fn a_changed_stored_envelope_is_not_used() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    sql(
        &device,
        "UPDATE capabilities SET canonical_json =
             replace(canonical_json, '\"maximum_quantity\":10', '\"maximum_quantity\":99')",
    );
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 50, &[]))),
        "KW-1005"
    );
    assert_eq!(authority(&device, &digest), "SUSPENDED");

    // Another capability that is genuine, put into this row.
    let other = capability(|e| e.capability.maximum_quantity = 99);
    let text = kw_contract::canonicalize(&serde_json::to_value(&other).unwrap()).unwrap();
    device
        .storage()
        .connection()
        .execute("UPDATE capabilities SET canonical_json = ?1", [text])
        .unwrap();
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 50, &[]))),
        "KW-4002"
    );
    assert_eq!(code(device.reconcile()), "KW-4002");
}

/// KW-1212: weaker provenance needs its own decision, and neither kind implies the other.
#[test]
fn source_assurance_is_accepted_one_by_one() {
    let clock = FixedClock::new(NOW);
    let classical = || {
        capability(|e| {
            e.source.system = kw_contract::SourceSystem::Axioweave;
            e.source.contract_version = "weave-record/1".to_owned();
            e.source.assurance = SourceAssurance::ClassicalOnly;
        })
    };
    let (_dir, mut device) = trusting(
        &clock,
        IssuerTerms {
            accept_unestablished_provenance: false,
            ..terms()
        },
    );
    for envelope in [classical(), capability(|_| {})] {
        assert_eq!(code(device.import_capability(&json(&envelope))), "KW-1212");
    }
    admit(
        &mut device,
        &capability(|e| {
            e.source.system = kw_contract::SourceSystem::AuthorizedLocalIssuer;
            e.source.assurance = SourceAssurance::PostQuantum;
        }),
    );
    let (_dir, mut device) = trusting(&clock, terms());
    assert_eq!(
        code(device.import_capability(&json(&classical()))),
        "KW-1212"
    );
}

/// accept_until limits the first acceptance only, and uncertainty about it quarantines in every
/// time mode.
#[test]
fn a_retired_key_is_accepted_until_its_date() {
    let clock = FixedClock::new(NOW);
    let old = issuer().signer();
    let by_old =
        |_: ()| capability(|e| e.constraints.time_policy = Some(TimePolicy::AllowDegraded));
    let (_dir, mut device) = station(0, &clock);
    let accepted = admit(&mut device, &by_old(()));
    let (chain, new_key) = issuer().rotated(NOW + 1000);
    device
        .import_identity_records(&records_file(&chain))
        .unwrap();
    admit(&mut device, &by_old(()));
    let new_signer = chain.current_signer().unwrap();
    assert_ne!(new_signer, old);
    admit(&mut device, &capability_by(new_signer, &new_key, |_| {}));

    clock.advance(1000);
    let uncertain = device.import_capability(&json(&by_old(()))).unwrap();
    assert_eq!(uncertain.outcome, AdmissionOutcome::Quarantined);
    let decision = &events(&device, "capability_quarantined")[0]["decision"];
    assert_eq!(decision["reason_code"], "KW-1104");

    clock.advance(1000);
    assert_eq!(
        code(device.import_capability(&json(&by_old(())))),
        "KW-8009"
    );
    assert!(device.reevaluate_quarantined().unwrap().is_empty());
    // Accepted in time: still good.
    deliver(&mut device, &accepted, 1, &[]);
    assert_eq!(authority(&device, &accepted), "ACTIVE");
    assert_eq!(
        authority(&device, &uncertain.capability.content_digest),
        "SUSPENDED"
    );
    assert_replays(&device);
}

/// A compromised key, a stopped identity and a revoked one, seen by capabilities already held.
#[test]
fn identity_events_reach_admitted_capabilities() {
    let clock = FixedClock::new(NOW);
    let cases = [
        (records_file(&issuer().recovered().0), "REVOKED", "KW-8009"),
        (records_file(&issuer().revoked()), "REVOKED", "KW-8010"),
        (records_file(&issuer().stopped()), "SUSPENDED", "KW-8010"),
    ];
    for (file, state, import_code) in cases {
        let (_dir, mut device) = station(0, &clock);
        let digest = admit(&mut device, &capability(|_| {}));
        device.import_identity_records(&file).unwrap();
        assert_eq!(authority(&device, &digest), state);
        assert!(device.prepare_delivery(request(&digest, 1, &[])).is_err());
        assert_eq!(
            code(device.import_capability(&json(&capability(|_| {})))),
            import_code
        );
        assert_replays(&device);
    }
}

/// A fork suspends; a later recovery that keeps no old key revokes.
#[test]
fn a_fork_is_a_conflict() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    for _ in 0..2 {
        let (branch, _) = issuer().rotated(NOW + DAY);
        device
            .import_identity_records(&records_file(&branch))
            .unwrap();
    }
    assert_eq!(device.list_trusted_issuers().unwrap()[0].state, "CONFLICT");
    assert_eq!(authority(&device, &digest), "SUSPENDED");
    assert_eq!(
        code(device.import_capability(&json(&capability(|_| {})))),
        "KW-8008"
    );
    device
        .import_identity_records(&records_file(&issuer().recovered().0))
        .unwrap();
    assert_eq!(device.list_trusted_issuers().unwrap()[0].state, "ACTIVE");
    assert_eq!(authority(&device, &digest), "REVOKED");
    assert_replays(&device);
}

/// Tightening suspends what depends on the suite, for ever, also where trust ends later.
#[test]
fn crypto_policy_applies_to_stored_capabilities() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let forbid = Tightening::forbid(SUITE, Some(Purpose::CapabilityIssue));
    assert!(device.tighten_crypto_policy(&forbid).unwrap());
    assert!(!device.tighten_crypto_policy(&forbid).unwrap());
    assert_eq!(events(&device, "crypto_policy_tightened").len(), 1);
    assert_eq!(authority(&device, &digest), "SUSPENDED");
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-8002"
    );
    assert_eq!(
        code(device.import_capability(&json(&capability(|_| {})))),
        "KW-8002"
    );
    // The final state is found although the signature is refused before.
    device.revoke_trusted_issuer(issuer().id(), "gone").unwrap();
    assert_eq!(authority(&device, &digest), "REVOKED");
    assert_replays(&device);
}

/// Forbidding the suite of the device's own key stops its deliveries before stock is bound.
#[test]
fn forbidding_the_own_suite_stops_signing() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    let forbid = Tightening::forbid(SUITE, Some(Purpose::ReceiptExecute));
    device.tighten_crypto_policy(&forbid).unwrap();
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-8002"
    );
    assert_eq!(
        code(device.commit_delivery(&proposal.proposal_id, vec![])),
        "KW-8002"
    );
    assert!(device.list_receipts().unwrap().is_empty());
    assert_eq!(device.list_stock().unwrap()[0].reserved, 1);
    assert_replays(&device);
}

/// The same content under another signature is the same capability; the same envelope id with
/// other content is not.
#[test]
fn duplicates_are_judged_by_content() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    let first = capability(|_| {});
    let digest = admit(&mut device, &first);
    let stored = |device: &Device| -> String {
        device
            .storage()
            .connection()
            .query_row("SELECT canonical_json FROM capabilities", [], |r| r.get(0))
            .unwrap()
    };
    let before = (stored(&device), event_count(&device));

    let mut resigned = first.clone();
    let policy = kw_crypto::Policy::builtin();
    kw_contract::sign_capability(&mut resigned, &issuer().key, &policy).unwrap();
    assert_ne!(resigned.signature.value, first.signature.value);
    let report = device.import_capability(&json(&resigned)).unwrap();
    assert_eq!(report.outcome, AdmissionOutcome::AlreadyIngested);
    assert_eq!(report.capability.content_digest, digest);
    assert_eq!((stored(&device), event_count(&device)), before);

    let mut unsigned = first.clone();
    unsigned.signature.value = resigned.signature.value.chars().rev().collect();
    assert!(
        device.import_capability(&json(&unsigned)).is_err(),
        "the signature is checked before the duplicate"
    );
    let reused = capability(|e| {
        e.envelope_id.clone_from(&first.envelope_id);
        e.capability.maximum_quantity = 9;
    });
    assert_eq!(code(device.import_capability(&json(&reused))), "KW-1209");
}

/// M-10: refused input leaves an event of bounded size.
#[test]
fn rejection_events_are_bounded() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    let name = "x".repeat(100_000);
    let mut envelope = serde_json::to_value(capability(|_| {})).unwrap();
    envelope[&name] = 1.into();
    assert_eq!(code(device.import_capability(&json(&envelope))), "KW-1001");
    let big = "x".repeat(100_000);
    assert!(device.prepare_delivery(request(&big, 1, &[])).is_err());
    for event in kw_storage::list_events(device.storage().connection()).unwrap() {
        if event.kind.ends_with("_rejected") {
            assert!(event.payload_json.len() < 2000, "{}", event.kind);
        }
    }
    assert_eq!(events(&device, "capability_rejected").len(), 1);
    assert_eq!(events(&device, "delivery_rejected").len(), 1);
}

/// The device's own identity is an issuer only by the explicit command.
#[test]
fn own_identity_as_issuer_is_explicit() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let own = device.identity_id().to_owned();
    let file = device.export_own_identity().unwrap().remove(0);
    assert_eq!(
        code(device.add_trusted_issuer(&own, &file, terms())),
        "KW-6001"
    );
    device.trust_own_identity_as_issuer(terms()).unwrap();
    device.trust_own_identity_as_issuer(terms()).unwrap();
    let issuers = device.list_trusted_issuers().unwrap();
    assert_eq!(issuers.len(), 1);
    assert_eq!(issuers[0].identity_id, own);
    assert_eq!(
        issuers[0].key_id.as_deref(),
        Some(device.key_ref().key_id.as_str())
    );
    assert_replays(&device);
}

/// Pinning needs records of exactly the given identity, and all of them good.
#[test]
fn pinning_checks_the_id_against_the_genesis() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let id = issuer().id();
    assert_eq!(
        code(device.add_trusted_issuer(id, &witness1().file(), terms())),
        "KW-8007"
    );
    // The file claims the id, its records belong to another identity.
    let mut file: serde_json::Value = serde_json::from_slice(&witness1().file()).unwrap();
    file["identity_id"] = id.into();
    assert_eq!(
        code(device.add_trusted_issuer(id, &json(&file), terms())),
        "KW-8007"
    );
    // Records without the genesis they build on.
    let (chain, _) = issuer().rotated(NOW);
    let mut file: serde_json::Value = serde_json::from_slice(&records_file(&chain)).unwrap();
    file["records"].as_array_mut().unwrap().remove(0);
    assert_eq!(
        code(device.add_trusted_issuer(id, &json(&file), terms())),
        "KW-8007"
    );
    assert_eq!(
        code(device.add_trusted_issuer(id, &records_file(&issuer().revoked()), terms())),
        "KW-8010"
    );
    assert_eq!(
        code(device.import_identity_records(&issuer().file())),
        "KW-1006",
        "importing never pins"
    );
    assert!(device.list_trusted_issuers().unwrap().is_empty());
    assert_eq!(event_count(&device), 1);
}

/// S-07: one key belongs to one identity.
#[test]
fn a_key_of_another_identity_is_refused() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    // A second identity made with the issuer's operational key.
    let recovery = SecretKey::generate(Suite::SlhDsaSha2_192s).unwrap();
    let genesis = kw_contract::IdentityChain::create_genesis(
        &issuer().key,
        &recovery,
        &kw_contract::OPERATIONAL_PURPOSES,
        ts(NOW),
        &kw_crypto::Policy::builtin(),
    )
    .unwrap();
    let mut twin = kw_contract::IdentityChain::new(genesis.identity_id.clone());
    add(&mut twin, &genesis);
    let result = device.add_peer(
        twin.identity_id().as_str(),
        &records_file(&twin),
        "twin",
        &[kw_kernel::PeerRole::Witness],
    );
    assert_eq!(code(result), "KW-8007");
    assert!(device.list_peers().unwrap().is_empty());
}

/// R3-7: KW-001 never admits an empty window, however uncertain the time is.
#[test]
fn an_empty_window_is_never_admitted() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let (_other, mut without_anchor) = bare_device(1, &clock);
    trust_issuer(&mut without_anchor);
    device.record_time_anchor("wide", NOW, 3600).unwrap();
    for policy in [TimePolicy::AllowDegraded, TimePolicy::Strict] {
        let empty = json(&capability(|e| {
            e.constraints.not_before = ts(NOW + 600);
            e.constraints.expires_at = ts(NOW - 600);
            e.constraints.time_policy = Some(policy);
        }));
        assert_eq!(code(device.import_capability(&empty)), "KW-1102");
        assert_eq!(code(without_anchor.import_capability(&empty)), "KW-1102");
    }
}

/// A peer is registered once: a second registration neither revives nor changes it, and does not
/// look as if it had.
#[test]
fn a_peer_is_written_once() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let add = |device: &mut Device, label: &str, roles: &[PeerRole]| {
        device.add_peer(witness1().id(), &witness1().file(), label, roles)
    };
    let before = event_count(&device);
    add(&mut device, "witness", &[PeerRole::Witness]).unwrap();
    assert_eq!(
        code(add(&mut device, "other", &[PeerRole::Witness])),
        "KW-6001"
    );
    let both = [PeerRole::Executor, PeerRole::Witness];
    assert_eq!(code(add(&mut device, "witness", &both)), "KW-6001");
    let executor = [PeerRole::Executor];
    assert_eq!(code(add(&mut device, "witness", &executor)), "KW-6001");
    assert_eq!(event_count(&device), before);

    device.revoke_peer(witness1().id(), None, "left").unwrap();
    let revoked = event_count(&device);
    assert_eq!(
        code(add(&mut device, "witness", &[PeerRole::Witness])),
        "KW-1210"
    );
    assert_eq!(event_count(&device), revoked);
}

/// REVOKED is final, so it must not follow from content that was put into the row later.
#[test]
fn a_changed_row_does_not_revoke_its_capability() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let (recovered, _) = witness1().recovered();
    device
        .import_identity_records(&records_file(&recovered))
        .unwrap();
    // By a compromised key, and with a signature that does not verify.
    let mut other = capability_by(witness1().signer(), &witness1().key, |_| {});
    let genuine = capability_by(witness1().signer(), &witness1().key, |_| {});
    other.signature.value = genuine.signature.value;
    let text = kw_contract::canonicalize(&serde_json::to_value(&other).unwrap()).unwrap();
    let conn = device.storage().connection();
    let changed = conn.execute("UPDATE capabilities SET canonical_json = ?1", [text]);
    assert_eq!(changed.unwrap(), 1);
    device.recheck_capabilities().unwrap();
    assert_eq!(authority(&device, &digest), "SUSPENDED");
}
