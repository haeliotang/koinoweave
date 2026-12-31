// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rulings R1 to R5 for generation 0.2: whose number an artifact id is, and what a refused
//! artifact leaves behind. The tampering with these events is in `tamper.rs`.

mod common;

use common::*;
use kw_contract::{CapabilityEnvelope, ReceiptDraft, ReceiptEnvelope, new_uuid_v4};
use kw_kernel::{
    CapabilityStatus, Conflict, Device, FixedClock, ImportReport, PeerRole, ReconciliationReport,
};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Station 0 with one capability and [`peer`] as an executor.
fn coordinator(clock: &FixedClock) -> (TempDir, Device, CapabilityEnvelope) {
    let (dir, mut device) = station(0, clock);
    let envelope = capability(|e| e.constraints.maximum_offline_uses = 5);
    admit(&mut device, &envelope);
    pin(&mut device, peer());
    (dir, device, envelope)
}

fn pin(device: &mut Device, identity: &Identity) {
    let roles = [PeerRole::Executor];
    device
        .add_peer(identity.id(), &identity.file(), "executor", &roles)
        .unwrap();
}

fn receipt_by(
    executor: &Identity,
    envelope: &CapabilityEnvelope,
    edit: impl FnOnce(&mut ReceiptDraft),
) -> ReceiptEnvelope {
    let digest = envelope.content_digest().unwrap();
    foreign_receipt(&executor.signer(), &executor.key, &digest, &[], NOW, edit)
}

fn digest_of(receipt: &ReceiptEnvelope) -> String {
    receipt.content_digest().unwrap().to_prefixed_hex()
}

fn capability_digest(envelope: &CapabilityEnvelope) -> String {
    envelope.content_digest().unwrap().to_prefixed_hex()
}

fn import(device: &mut Device, receipts: &[&ReceiptEnvelope]) -> ImportReport {
    device
        .import_receipt_bundle(&bundle(&[], &[], receipts))
        .unwrap()
}

fn codes(report: &ImportReport) -> Vec<&str> {
    report.issues.iter().map(|issue| &*issue.code).collect()
}

fn conflicts(report: &ReconciliationReport, capability: &str) -> Vec<Conflict> {
    let entry = |e: &&kw_kernel::CapabilityReconciliation| e.capability_digest == capability;
    let entry = report.capabilities.iter().find(entry).unwrap();
    entry.conflicts.clone()
}

fn status(device: &Device, digest: &str) -> CapabilityStatus {
    device.get_capability(digest).unwrap().unwrap().status
}

fn sorted<const N: usize>(mut digests: [String; N]) -> [String; N] {
    digests.sort();
    digests
}

/// R1: nobody can take the number of somebody else's receipt.
#[test]
fn two_executors_may_use_one_receipt_id() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, issuer());
    let capability = capability_digest(&envelope);

    // The own number is taken by others before the commit, and the operation id too.
    let proposal = device
        .prepare_delivery(request(&capability, 1, &[]))
        .unwrap();
    let same = |draft: &mut ReceiptDraft| {
        draft.receipt_id.clone_from(&proposal.receipt_id);
        draft.operation_id.clone_from(&proposal.operation_id);
    };
    let theirs = [
        receipt_by(peer(), &envelope, same),
        receipt_by(issuer(), &envelope, same),
    ];
    let report = import(&mut device, &[&theirs[0], &theirs[1]]);
    assert_eq!((report.receipts_imported, codes(&report).len()), (2, 0));
    let own = device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    assert_eq!(own.receipt_id, proposal.receipt_id);
    assert_eq!(own.executor_identity_id, device.identity_id());
    // A second commit gives back the own receipt and not one of the others.
    let again = device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    assert_eq!(again, own);

    // Three receipts for one operation, although there is only one receipt id.
    let all = sorted([
        own.receipt_digest.clone(),
        digest_of(&theirs[0]),
        digest_of(&theirs[1]),
    ]);
    let report = device.reconcile().unwrap().report;
    assert_eq!(report.receipts_observed, 3);
    let found = conflicts(&report, &capability);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind.as_str(), "DUPLICATE_OPERATION");
    assert_eq!(
        (found[0].observed, &*found[0].receipt_digests),
        (3, &all[..])
    );
    assert_replays(&device);

    // All three travel, and each can be selected.
    let (_dir2, mut other) = ready_device(1, &clock);
    add_station(&mut other, &device);
    pin(&mut other, peer());
    pin(&mut other, issuer());
    let one = device.export_receipt_bundle(Some(&all[..1])).unwrap();
    let one: Value = serde_json::from_str(&one.bundle_json).unwrap();
    assert_eq!(one["receipts"].as_array().unwrap().len(), 1);
    let report = other
        .import_receipt_bundle(exported(&device).as_bytes())
        .unwrap();
    assert_eq!((report.receipts_imported, codes(&report).len()), (3, 0));
    assert_eq!(
        conflicts(&other.reconcile().unwrap().report, &capability),
        found
    );
    assert_replays(&other);
}

/// R2: the second receipt is refused, and everybody sees that there is one.
#[test]
fn a_reused_receipt_id_becomes_a_conflict() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device, first) = coordinator(&clock);
    let second = capability(|_| {});
    let third = capability(|_| {});
    let unknown = capability(|_| {});
    for envelope in [&second, &third] {
        admit(&mut device, envelope);
    }
    let id = new_uuid_v4().unwrap();
    let numbered = |envelope, quantity| {
        receipt_by(peer(), envelope, |draft| {
            draft.receipt_id.clone_from(&id);
            draft.resource.quantity = quantity;
        })
    };
    let accepted = numbered(&first, 1);
    let refused = numbered(&second, 7);
    let about_unknown = numbered(&unknown, 2);
    assert_eq!(import(&mut device, &[&accepted]).receipts_imported, 1);
    let before = event_count(&device);
    let report = import(&mut device, &[&refused, &about_unknown, &refused]);
    assert_eq!(codes(&report), ["KW-3013"; 3]);
    assert_eq!(report.receipts_imported, 0);
    // Once for each receipt, in this import and in every other.
    assert_eq!(codes(&import(&mut device, &[&refused])), ["KW-3013"]);
    assert_eq!(event_count(&device), before + 2);

    let evidence = &events(&device, "receipt_rejected")[0];
    let expected = json!({
        "receipt_digest": digest_of(&refused),
        "capability_digest": capability_digest(&second),
        "executor_identity_id": peer().id(),
        "receipt_id": id,
        "quantity": 7,
        "error_code": "KW-3013",
        "detail": evidence["detail"],
        "stored_receipt_digest": digest_of(&accepted),
        "origin_identity_hint": peer().id(),
        "own_capability_digest": null,
        "canonical_json": evidence["canonical_json"],
    });
    assert_eq!(*evidence, expected);
    // The signed receipt itself, so that anybody can verify it.
    let signed = evidence["canonical_json"].as_str().unwrap();
    assert_eq!(ReceiptEnvelope::parse(signed.as_bytes()).unwrap(), refused);

    // It survives a restart, before and after the reconciliation.
    drop(device);
    let mut device = open(&dir, &clock);
    let summary = device.reconcile().unwrap();
    let report = &summary.report;
    let pair = sorted([digest_of(&accepted), digest_of(&refused)]);
    let other = sorted([digest_of(&accepted), digest_of(&about_unknown)]);
    let of = |digest: &str| {
        let mut found: Vec<_> = conflicts(report, digest)
            .into_iter()
            .map(|conflict| {
                assert_eq!(conflict.kind.as_str(), "RECEIPT_ID_REUSE");
                assert_eq!(conflict.severity, kw_kernel::Severity::Critical);
                assert_eq!(kw_kernel::conflict_code(conflict.kind), "KW-3013");
                conflict.receipt_digests
            })
            .collect();
        found.sort();
        found
    };
    let mut both = vec![pair.to_vec(), other.to_vec()];
    both.sort();
    assert_eq!(of(&capability_digest(&first)), both);
    assert_eq!(of(&capability_digest(&second)), [pair.to_vec()]);
    assert_eq!(of(&capability_digest(&unknown)), [other.to_vec()]);
    assert!(conflicts(report, &capability_digest(&third)).is_empty());
    assert_eq!(summary.unaccepted_receipts, []);
    // Only the accepted one is counted.
    assert_eq!(report.receipts_observed, 1);
    let total: u64 = report.capabilities.iter().map(|c| c.total_quantity).sum();
    assert_eq!(total, 1);

    // Both capabilities are stopped here, the third is not.
    for envelope in [&first, &second] {
        let digest = capability_digest(envelope);
        assert_eq!(status(&device, &digest), CapabilityStatus::Conflict);
        let prepared = device.prepare_delivery(request(&digest, 1, &[]));
        assert_eq!(code(prepared), "KW-6001");
    }
    let third = capability_digest(&third);
    assert_eq!(status(&device, &third), CapabilityStatus::Admitted);
    drop(device);
    let mut device = open(&dir, &clock);
    assert_eq!(device.reconcile().unwrap().new_conflict_ids, [""; 0]);
    assert_replays(&device);
}

/// R2: who is not accepted as an executor cannot cause the conflict.
#[test]
fn only_an_accepted_executor_can_reuse_a_receipt_id() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    let id = new_uuid_v4().unwrap();
    let numbered = |quantity| {
        receipt_by(peer(), &envelope, |draft| {
            draft.receipt_id.clone_from(&id);
            draft.resource.quantity = quantity;
        })
    };
    assert_eq!(import(&mut device, &[&numbered(1)]).receipts_imported, 1);
    // The key is stolen, and its owner has recovered.
    let (recovered, _) = peer().recovered();
    device
        .import_identity_records(&records_file(&recovered))
        .unwrap();
    assert_eq!(codes(&import(&mut device, &[&numbered(9)])), ["KW-8009"]);
    let summary = device.reconcile().unwrap();
    let report = &summary.report;
    assert_eq!(report.conflicts_total, 0);
    assert_eq!(summary.unaccepted_receipts.len(), 1);
    assert_replays(&device);
}

/// R3: for each reason of a refusal. The capability stays as it is and can be used.
#[test]
fn an_unaccepted_receipt_is_listed_and_blocks_nothing() {
    type Change = fn(&mut Device);
    let clock = FixedClock::new(NOW);
    let revoke: Change = |device| {
        device
            .revoke_peer(peer().id(), Some(PeerRole::Executor), "left")
            .unwrap();
    };
    let revoke_peer: Change = |device| device.revoke_peer(peer().id(), None, "left").unwrap();
    let recover: Change = |device| import_chain(device, &peer().recovered().0);
    let stop: Change = |device| import_chain(device, &peer().stopped());
    let end: Change = |device| import_chain(device, &peer().revoked());
    let fork: Change = |device| {
        import_chain(device, &peer().rotated(NOW + DAY).0);
        import_chain(device, &peer().rotated(NOW + DAY).0);
    };
    // Its last acceptance is before the receipt was signed.
    let retire: Change = |device| import_chain(device, &peer().rotated(NOW - 1).0);
    for (change, expected) in [
        (revoke, "KW-1210"),
        (revoke_peer, "KW-1210"),
        (recover, "KW-8009"),
        (retire, "KW-8009"),
        (stop, "KW-8010"),
        (end, "KW-8010"),
        (fork, "KW-8008"),
    ] {
        let (_dir, mut device, envelope) = coordinator(&clock);
        change(&mut device);
        let receipt = receipt_by(peer(), &envelope, |draft| draft.resource.quantity = 1000);
        let before = event_count(&device);
        for _ in 0..2 {
            assert_eq!(codes(&import(&mut device, &[&receipt])), [expected]);
        }
        assert_eq!(event_count(&device), before + 1, "{expected}: once");

        let digest = capability_digest(&envelope);
        let summary = device.reconcile().unwrap();
        let report = &summary.report;
        assert_eq!((report.receipts_observed, report.conflicts_total), (0, 0));
        let [listed] = &summary.unaccepted_receipts[..] else {
            panic!("{:?}", summary.unaccepted_receipts);
        };
        assert_eq!(listed.receipt_digest, digest_of(&receipt));
        assert_eq!(listed.capability_digest, digest);
        assert_eq!(listed.executor_identity_id, peer().id());
        assert_eq!(
            (listed.quantity, &*listed.codes),
            (1000, &[expected.to_owned()][..])
        );
        assert_eq!(
            device.status().unwrap().unaccepted_receipts,
            summary.unaccepted_receipts
        );
        let listed = &summary.unaccepted_receipts;
        assert_eq!(report.unaccepted_count, 1);
        assert_eq!(
            report.unaccepted_digest,
            kw_kernel::unaccepted_digest(listed)
        );
        assert_eq!(status(&device, &digest), CapabilityStatus::Admitted);
        deliver(&mut device, &digest, 1, &[]);
        assert_replays(&device);
    }
}

fn import_chain(device: &mut Device, chain: &kw_contract::IdentityChain) {
    let report = device.import_identity_records(&records_file(chain));
    assert_eq!(report.unwrap().issues.len(), 0);
}

/// R3: the holder of a stolen key decides how long the list is. So it must not get into the ledger
/// with every reconciliation, where a long one would exceed the record limit of the weave export.
#[test]
fn a_reconciliation_event_does_not_grow_with_the_unaccepted_receipts() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    import_chain(&mut device, &peer().recovered().0);
    let mut sizes = Vec::new();
    for count in [1, 40] {
        let receipts: Vec<_> = (0..count)
            .map(|_| receipt_by(peer(), &envelope, |_| {}))
            .collect();
        import(&mut device, &receipts.iter().collect::<Vec<_>>());
        let before = device.reconcile().unwrap();
        let after = device.reconcile().unwrap();
        assert_eq!(before.unaccepted_receipts, after.unaccepted_receipts);
        sizes.push(events(&device, "reconciliation_completed").pop().unwrap());
    }
    assert_eq!(device.status().unwrap().unaccepted_receipts.len(), 41);
    let counts: Vec<_> = sizes
        .iter()
        .map(|e| &e["report"]["unaccepted_count"])
        .collect();
    assert_eq!(counts, [1, 41]);
    let [one, many] = &sizes[..] else { panic!() };
    // One more digit.
    assert_eq!(one.to_string().len() + 1, many.to_string().len());
    assert_replays(&device);
}

/// R3: a refusal is no judgement for ever.
#[test]
fn a_receipt_that_is_accepted_later_leaves_the_list() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let envelope = capability(|_| {});
    admit(&mut device, &envelope);
    // Known, but no executor.
    let receipt = receipt_by(issuer(), &envelope, |_| {});
    assert_eq!(codes(&import(&mut device, &[&receipt])), ["KW-1207"]);
    let listed = |device: &Device| device.status().unwrap().unaccepted_receipts;
    assert_eq!(listed(&device)[0].codes, ["KW-1207"]);
    assert_eq!(device.reconcile().unwrap().report.receipts_observed, 0);

    pin(&mut device, issuer());
    assert_eq!(import(&mut device, &[&receipt]).receipts_imported, 1);
    assert_eq!(listed(&device), []);
    let summary = device.reconcile().unwrap();
    let report = &summary.report;
    assert_eq!(report.receipts_observed, 1);
    assert_eq!(summary.unaccepted_receipts, []);
    // The evidence stays in the ledger.
    assert_eq!(events(&device, "receipt_rejected").len(), 1);
    assert_replays(&device);
}

/// R3: a second reason is a second event, but one entry.
#[test]
fn a_receipt_refused_for_two_reasons_is_listed_once() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    let receipt = receipt_by(peer(), &envelope, |_| {});
    let role = Some(PeerRole::Executor);
    device.revoke_peer(peer().id(), role, "left").unwrap();
    assert_eq!(codes(&import(&mut device, &[&receipt])), ["KW-1210"]);
    import_chain(&mut device, &peer().recovered().0);
    assert_eq!(codes(&import(&mut device, &[&receipt])), ["KW-8009"]);
    assert_eq!(events(&device, "receipt_rejected").len(), 2);
    let summary = device.reconcile().unwrap();
    assert_eq!(summary.unaccepted_receipts.len(), 1);
    assert_eq!(summary.unaccepted_receipts[0].codes, ["KW-1210", "KW-8009"]);
    assert_replays(&device);
}

/// The executor signed a wrong value of a known witness: evidence against the executor, because
/// nobody else can exchange the value.
#[test]
fn a_receipt_with_a_bad_witness_value_is_kept_as_evidence() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    let digest = envelope.content_digest().unwrap();
    let witnesses = [witness1(), witness2()];
    let (signer, key) = (peer().signer(), &peer().key);
    let good = foreign_receipt(&signer, key, &digest, &witnesses, NOW, |_| {});
    let mut exchanged = good.clone();
    exchanged.witnesses[0].value = good.witnesses[1].value.clone();
    assert_eq!(codes(&import(&mut device, &[&exchanged])), ["KW-1005"]);
    assert!(events(&device, "receipt_rejected").is_empty());

    let values = vec![good.witnesses[1].value.clone(); 2];
    let policy = kw_crypto::Policy::builtin();
    let bad = good.draft().complete(&values, ts(NOW), key, &policy);
    let bad = bad.unwrap();
    // The values are no part of what identifies a receipt.
    assert_eq!(digest_of(&bad), digest_of(&good));
    assert_eq!(codes(&import(&mut device, &[&bad, &bad])), ["KW-3004"; 2]);
    assert_eq!(events(&device, "receipt_rejected").len(), 1);
    let summary = device.reconcile().unwrap();
    let report = &summary.report;
    assert_eq!(summary.unaccepted_receipts[0].codes, ["KW-3004"]);
    assert_eq!(report.conflicts_total, 0);
    assert_replays(&device);
    assert_eq!(import(&mut device, &[&good]).receipts_imported, 1);
    let summary = device.reconcile().unwrap();
    assert_eq!(summary.unaccepted_receipts, []);
    assert_replays(&device);
}

/// R4: what nobody signed leaves one event, however much of it there is.
#[test]
fn junk_in_a_bundle_is_one_event() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    let good = receipt_by(peer(), &envelope, |_| {});
    let mut bad = serde_json::to_value(receipt_by(peer(), &envelope, |_| {})).unwrap();
    bad["resource"]["quantity"] = 9.into();
    let unknown = receipt_by(witness1(), &envelope, |_| {});
    let mut stranger = serde_json::to_value(&unknown).unwrap();
    stranger["signature"]["identity_id"] = format!("kwi2-{:064}", 7).into();
    let mut bad_capability = serde_json::to_value(capability(|_| {})).unwrap();
    bad_capability["capability"]["maximum_quantity"] = 9.into();

    let mut receipts = vec![json!({}); 500];
    receipts.extend([bad, stranger, serde_json::to_value(&good).unwrap()]);
    let mut capabilities = vec![json!({}); 400];
    capabilities.push(bad_capability);
    let mut input: Value = serde_json::from_slice(&bundle(&[], &[], &[])).unwrap();
    input["receipts"] = receipts.into();
    input["capabilities"] = capabilities.into();
    let input = json(&input);

    let before = event_count(&device);
    let report = device.import_receipt_bundle(&input).unwrap();
    assert_eq!(
        (report.receipts_imported, report.receipts_rejected),
        (1, 502)
    );
    // The report still names each of them.
    assert_eq!(report.issues.len(), 903);
    let positions: Vec<u64> = report.issues.iter().map(|issue| issue.position).collect();
    assert_eq!(positions, (0..401).chain(0..502).collect::<Vec<_>>());
    assert_eq!(event_count(&device), before + 2);
    let recorded = events(&device, "import_items_rejected");
    let expected = json!({
        "input_digest": kw_kernel::Digest::of_bytes(&input).to_prefixed_hex(),
        "origin_identity_hint": peer().id(),
        "count": 903,
        "capabilities": {"KW-1001": 400, "KW-1005": 1},
        "receipts": {"KW-1001": 500, "KW-1005": 1, "KW-1006": 1},
    });
    assert_eq!(recorded, [expected]);
    assert!(events(&device, "receipt_rejected").is_empty());
    assert!(events(&device, "capability_rejected").is_empty());
    let summary = device.reconcile().unwrap();
    assert_eq!(summary.unaccepted_receipts, []);
    assert_replays(&device);

    // An import without such items leaves no such event.
    import(&mut device, &[&good]);
    assert_eq!(events(&device, "import_items_rejected").len(), 1);
}

/// R4 is about bundles: one capability on its own that does not verify is still one event.
#[test]
fn a_single_capability_that_does_not_verify_is_recorded() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, _) = coordinator(&clock);
    let mut bad = capability(|_| {});
    bad.capability.maximum_quantity += 1;
    let mut stranger = capability(|_| {});
    stranger.signature.signer.key_epoch = 7;
    for (envelope, expected) in [(bad, "KW-1005"), (stranger, "KW-1006")] {
        let before = event_count(&device);
        assert_eq!(code(device.import_capability(&json(&envelope))), expected);
        assert_eq!(event_count(&device), before + 1);
        let event = events(&device, "capability_rejected").pop().unwrap();
        assert_eq!(event["error_code"], expected);
        // Nothing in it is known to be true.
        assert_eq!(event["envelope_id"], Value::Null);
        assert_eq!(event["content_digest"], Value::Null);
    }
    assert_replays(&device);
}

/// The database fails in the middle, as in a crash: no half of a refusal is left, and the next
/// import does the rest.
#[test]
fn an_interrupted_refusal_leaves_nothing_or_all() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let envelope = capability(|_| {});
    admit(&mut device, &envelope);
    let refused = receipt_by(witness1(), &envelope, |_| {});
    let mut junk = refused.clone();
    junk.signature.value = "AAAA".to_owned();
    let input = bundle(&[], &[], &[&refused, &junk]);
    let before = event_count(&device);
    let break_at = |device: &mut Device, trigger: &str| {
        let conn = device.storage().connection();
        let trigger = format!(
            "CREATE TEMP TRIGGER crash BEFORE INSERT ON main.{trigger}
                 BEGIN SELECT RAISE(ABORT, 'crash'); END"
        );
        conn.execute_batch(&trigger).unwrap();
        let result = device.import_receipt_bundle(&input);
        let conn = device.storage().connection();
        conn.execute_batch("DROP TRIGGER crash").unwrap();
        assert_replays(device);
        result
    };
    // After the event of the refusal and before its row.
    let report = break_at(&mut device, "refused_receipts").unwrap();
    assert!(codes(&report)[0].starts_with("KW-4"), "{report:?}");
    assert!(events(&device, "receipt_rejected").is_empty());
    assert_eq!(event_count(&device), before + 1);

    // After everything but the common event.
    let at = "events WHEN NEW.kind = 'import_items_rejected'";
    assert!(code(break_at(&mut device, at)).starts_with("KW-4"));
    assert_eq!(events(&device, "receipt_rejected").len(), 1);
    assert_eq!(event_count(&device), before + 2);

    drop(device);
    let mut device = open(&dir, &clock);
    let report = device.import_receipt_bundle(&input).unwrap();
    assert_eq!(codes(&report), ["KW-1207", "KW-1005"]);
    assert_eq!(events(&device, "receipt_rejected").len(), 1);
    assert_eq!(event_count(&device), before + 3);
    assert_replays(&device);
}

/// R5: nobody can take the number of somebody else's envelope.
#[test]
fn two_issuers_may_use_one_envelope_id() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    device
        .add_trusted_issuer(peer().id(), &peer().file(), terms())
        .unwrap();
    let id = new_uuid_v4().unwrap();
    let numbered = |issuer: &Identity, quantity| {
        capability_by(issuer.signer(), &issuer.key, |e| {
            e.envelope_id.clone_from(&id);
            e.capability.maximum_quantity = quantity;
        })
    };
    let (ours, theirs) = (numbered(issuer(), 1), numbered(peer(), 3));
    let digests = [admit(&mut device, &ours), admit(&mut device, &theirs)];
    // The same issuer still cannot use it twice.
    for issuer in [issuer(), peer()] {
        let again = json(&numbered(issuer, 5));
        assert_eq!(code(device.import_capability(&again)), "KW-1209");
        let report = device
            .import_receipt_bundle(&bundle(&[], &[&numbered(issuer, 5)], &[]))
            .unwrap();
        assert_eq!(codes(&report), ["KW-1209"]);
    }
    // The signature is good, so each refusal is an event of its own and none of them is junk.
    let refused = events(&device, "capability_rejected");
    assert_eq!(refused.len(), 4);
    for event in &refused {
        assert_eq!(event["error_code"], "KW-1209");
        assert_eq!(event["envelope_id"], id);
        assert!(!digests.contains(&event["content_digest"].as_str().unwrap().to_owned()));
    }
    assert!(events(&device, "import_items_rejected").is_empty());

    // Each is used by its own limits, and a conflict is about one of them.
    let mut delivered = Vec::new();
    for digest in &digests {
        delivered.push(deliver(&mut device, digest, 1, &[]));
    }
    pin(&mut device, issuer());
    let excess = receipt_by(issuer(), &ours, |_| {});
    assert_eq!(import(&mut device, &[&excess]).receipts_imported, 1);
    let report = device.reconcile().unwrap().report;
    let found = conflicts(&report, &digests[0]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind.as_str(), "OVER_QUANTITY");
    let expected = sorted([delivered[0].receipt_digest.clone(), digest_of(&excess)]);
    assert_eq!(found[0].receipt_digests, expected);
    assert!(conflicts(&report, &digests[1]).is_empty());
    assert_eq!(status(&device, &digests[0]), CapabilityStatus::Conflict);
    let other = status(&device, &digests[1]);
    assert_eq!(other, CapabilityStatus::ReconciledPendingAuthority);
    assert_replays(&device);

    // Both travel in one bundle.
    let (_dir2, mut other) = ready_device(1, &clock);
    other
        .add_trusted_issuer(peer().id(), &peer().file(), terms())
        .unwrap();
    let report = other
        .import_receipt_bundle(exported(&device).as_bytes())
        .unwrap();
    assert_eq!(report.capabilities_imported, 2, "{:?}", report.issues);
    assert_replays(&other);
}
