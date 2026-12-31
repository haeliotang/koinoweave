// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bundles and receipts of other devices: who may execute, who counts as a witness, and what
//! reconciliation makes of it.

mod common;

use common::*;
use kw_contract::{CapabilityEnvelope, Digest, ReceiptEnvelope};
use kw_kernel::{CapabilityStatus, Device, FixedClock, ImportReport, PeerRole};
use tempfile::TempDir;

fn pin(device: &mut Device, identity: &Identity, roles: &[PeerRole]) {
    device
        .add_peer(identity.id(), &identity.file(), "peer", roles)
        .unwrap();
}

/// A device that trusts the issuer and holds one capability asking for one witness.
fn coordinator(clock: &FixedClock) -> (TempDir, Device, CapabilityEnvelope) {
    let (dir, mut device) = ready_device(0, clock);
    let envelope = capability(|e| e.constraints.minimum_witnesses = Some(1));
    admit(&mut device, &envelope);
    (dir, device, envelope)
}

fn receipt(envelope: &CapabilityEnvelope, witnesses: &[&Identity]) -> ReceiptEnvelope {
    let digest = envelope.content_digest().unwrap();
    foreign_receipt(
        &peer().signer(),
        &peer().key,
        &digest,
        witnesses,
        NOW,
        |_| {},
    )
}

fn import(device: &mut Device, receipt: &ReceiptEnvelope) -> ImportReport {
    device
        .import_receipt_bundle(&bundle(&[], &[], &[receipt]))
        .unwrap()
}

fn issue_codes(report: &ImportReport) -> Vec<(&str, &str)> {
    report
        .issues
        .iter()
        .map(|issue| (issue.kind.as_str(), issue.code.as_str()))
        .collect()
}

fn conflicts(device: &mut Device) -> Vec<&'static str> {
    let report = device.reconcile().unwrap().report;
    let kinds = report.capabilities.iter().flat_map(|c| &c.conflicts);
    kinds.map(|conflict| conflict.kind.as_str()).collect()
}

/// S-08, M-05: the receipt of a peer without the executor role is refused, so it cannot use up
/// a capability or freeze it.
#[test]
fn a_witness_cannot_execute() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Witness]);
    let digest = envelope.content_digest().unwrap();
    let everything = foreign_receipt(&peer().signer(), &peer().key, &digest, &[], NOW, |draft| {
        draft.resource.quantity = 1000;
    });
    let report = import(&mut device, &everything);
    assert_eq!(issue_codes(&report), [("receipt", "KW-1207")]);
    assert_eq!((report.receipts_imported, report.receipts_rejected), (0, 1));
    assert_eq!(events(&device, "receipt_rejected").len(), 1);
    assert_eq!(conflicts(&mut device), [] as [&str; 0]);
    let view = device.list_capabilities().unwrap().remove(0);
    assert_eq!(view.status, CapabilityStatus::Admitted);
    assert_replays(&device);
}

/// IDS-05: a revoked executor role and a revoked peer, before and after an import.
#[test]
fn a_revoked_executor_is_refused_and_history_stays() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    let accepted = receipt(&envelope, &[]);
    assert_eq!(import(&mut device, &accepted).receipts_imported, 1);
    device
        .revoke_peer(peer().id(), Some(PeerRole::Executor), "left")
        .unwrap();
    let report = import(&mut device, &receipt(&envelope, &[]));
    assert_eq!(issue_codes(&report), [("receipt", "KW-1210")]);
    // The accepted one is history: known, still observed.
    assert_eq!(import(&mut device, &accepted).receipts_duplicate, 1);
    let summary = device.reconcile().unwrap();
    assert_eq!(summary.report.receipts_observed, 1);

    assert_eq!(
        code(device.add_peer(peer().id(), &peer().file(), "peer", &[PeerRole::Executor])),
        "KW-1210",
        "a revoked role does not come back"
    );
    assert_replays(&device);
}

/// S-05, M-06: only pinned witnesses with the role count; reconciliation looks again.
#[test]
fn witnesses_count_as_they_are_authorized_now() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    pin(&mut device, witness2(), &[PeerRole::Executor]);
    let unknown_and_wrong_role = receipt(&envelope, &[witness1(), witness2()]);
    assert_eq!(
        import(&mut device, &unknown_and_wrong_role).receipts_imported,
        1
    );
    let stored = device.list_receipts().unwrap().remove(0);
    assert_eq!(
        (stored.witness_count, stored.verified_witness_count),
        (2, 0)
    );
    assert_eq!(conflicts(&mut device), ["WITNESS_SHORTFALL"]);
    let view = device.list_capabilities().unwrap().remove(0);
    assert_eq!(view.status, CapabilityStatus::Conflict);

    // Pinned since: it counts without a second import, and the stored count stays as it was.
    pin(&mut device, witness1(), &[PeerRole::Witness]);
    assert_eq!(conflicts(&mut device), [] as [&str; 0]);
    let stored = device.list_receipts().unwrap().remove(0);
    assert_eq!(stored.verified_witness_count, 0);
    assert_replays(&device);

    // An ordinary rotation changes nothing.
    let (rotated, _) = witness1().rotated(NOW + DAY);
    device
        .import_identity_records(&records_file(&rotated))
        .unwrap();
    assert_eq!(conflicts(&mut device), [] as [&str; 0]);

    // A key declared compromised could have signed at any time.
    let (recovered, _) = recover(&rotated, &witness1().recovery, &[0]);
    device
        .import_identity_records(&records_file(&recovered))
        .unwrap();
    assert_eq!(conflicts(&mut device), ["WITNESS_SHORTFALL"]);
    assert_replays(&device);
}

#[test]
fn a_revoked_witness_no_longer_counts() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    pin(&mut device, witness1(), &[PeerRole::Witness]);
    import(&mut device, &receipt(&envelope, &[witness1()]));
    let stored = device.list_receipts().unwrap().remove(0);
    assert_eq!(stored.verified_witness_count, 1);
    assert_eq!(conflicts(&mut device), [] as [&str; 0]);
    device.revoke_peer(witness1().id(), None, "left").unwrap();
    assert_eq!(conflicts(&mut device), ["WITNESS_SHORTFALL"]);
    assert_replays(&device);
}

/// S-03: rotations and recoveries of pinned identities arrive in a bundle, artifacts by old and
/// new keys are judged by them, and replay follows.
#[test]
fn a_rotated_executor_is_followed() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    let digest = envelope.content_digest().unwrap();
    let old = |signed_at| {
        foreign_receipt(
            &peer().signer(),
            &peer().key,
            &digest,
            &[],
            signed_at,
            |_| {},
        )
    };
    assert_eq!(import(&mut device, &old(NOW)).receipts_imported, 1);

    let (rotated, key) = peer().rotated(NOW + 100);
    let new_signer = rotated.current_signer().unwrap();
    let by_new = foreign_receipt(&new_signer, &key, &digest, &[], NOW + 200, |_| {});
    // Without the record the epoch is unknown.
    let report = import(&mut device, &by_new);
    assert_eq!(issue_codes(&report), [("receipt", "KW-1006")]);

    let report = device
        .import_receipt_bundle(&bundle(
            &[&rotated],
            &[],
            &[&by_new, &old(NOW + 100), &old(NOW + 101)],
        ))
        .unwrap();
    assert_eq!(report.identity_records_imported, 1);
    assert_eq!(report.receipts_imported, 2);
    assert_eq!(issue_codes(&report), [("receipt", "KW-8009")]);
    let view = device.list_peers().unwrap().remove(0);
    assert_eq!(view.key_epoch, Some(new_signer.key_epoch));
    assert_replays(&device);

    // The recovery declares the keys compromised: nothing more from them, old receipts stay.
    let (recovered, _) = recover(&rotated, &peer().recovery, &[0]);
    device
        .import_identity_records(&records_file(&recovered))
        .unwrap();
    let report = import(&mut device, &old(NOW));
    assert_eq!(issue_codes(&report), [("receipt", "KW-8009")]);
    assert_eq!(device.reconcile().unwrap().report.receipts_observed, 3);
    assert_replays(&device);
}

/// S-04: a bundle carries identities, but it never pins one, whoever claims to have sent it.
#[test]
fn a_bundle_gives_no_trust() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    device.record_time_anchor("anchor", NOW, 0).unwrap();
    let envelope = capability(|_| {});
    let receipt = receipt(&envelope, &[witness1()]);
    let report = device
        .import_receipt_bundle(&bundle(
            &[&issuer().chain, &peer().chain, &witness1().chain],
            &[&envelope],
            &[&receipt],
        ))
        .unwrap();
    assert_eq!(
        issue_codes(&report),
        [
            ("identity_record", "KW-1006"),
            ("identity_record", "KW-1006"),
            ("identity_record", "KW-1006"),
            ("capability", "KW-1006"),
            ("receipt", "KW-1006"),
        ]
    );
    let count: i64 = device
        .storage()
        .connection()
        .query_row("SELECT count(*) FROM identities", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1, "only the local identity");
    assert!(device.list_peers().unwrap().is_empty());
    assert!(device.list_trusted_issuers().unwrap().is_empty());
}

/// A receipt in the name of this device that this device does not know, as after going back to
/// an old copy of the data directory.
#[test]
fn an_unknown_receipt_of_this_device_is_refused() {
    let clock = FixedClock::new(NOW);
    let (_one, mut newer) = station(0, &clock);
    let (_two, mut older) = station(0, &clock);
    let envelope = capability(|_| {});
    let digest = admit(&mut newer, &envelope);
    deliver(&mut newer, &digest, 1, &[]);
    let report = older
        .import_receipt_bundle(exported(&newer).as_bytes())
        .unwrap();
    assert_eq!(issue_codes(&report), [("receipt", "KW-1207")]);
    // Its own export is a duplicate for the device that made it.
    let bundle = exported(&newer);
    let report = newer.import_receipt_bundle(bundle.as_bytes()).unwrap();
    assert_eq!(report.receipts_duplicate, 1);
    assert_eq!(issue_codes(&report), []);
}

/// The export holds the selected receipts and what is needed to verify them.
#[test]
fn an_export_can_be_limited_to_receipts() {
    let clock = FixedClock::new(NOW);
    let (_one, mut device) = station(0, &clock);
    let mut receipts = Vec::new();
    for _ in 0..2 {
        let digest = admit(&mut device, &capability(|_| {}));
        receipts.push(deliver(&mut device, &digest, 1, &[witness1()]));
    }
    let selected = [receipts[1].receipt_digest.clone()];
    let export = device.export_receipt_bundle(Some(&selected)).unwrap();
    let value: serde_json::Value = serde_json::from_str(&export.bundle_json).unwrap();
    assert_eq!(value["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(value["receipts"][0]["receipt_id"], receipts[1].receipt_id);
    assert_eq!(value["capabilities"].as_array().unwrap().len(), 1);
    let ids: Vec<_> = value["identity_records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["identity_id"].as_str().unwrap().to_owned())
        .collect();
    let mut expected = [device.identity_id(), issuer().id(), witness1().id()].map(str::to_owned);
    expected.sort();
    assert_eq!(ids, expected);

    let unknown = [Digest::of_bytes(b"none").to_prefixed_hex()];
    assert_eq!(
        code(device.export_receipt_bundle(Some(&unknown))),
        "KW-6001"
    );
}

/// The carrier itself: strict JSON first, then its shape. Nothing of a bad one is imported.
#[test]
fn a_malformed_carrier_is_refused_whole() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    let good = bundle(&[], &[], &[&receipt(&envelope, &[])]);
    let text = String::from_utf8(good.clone()).unwrap();
    let edited = |key: &str, value: serde_json::Value| {
        let mut bundle: serde_json::Value = serde_json::from_slice(&good).unwrap();
        bundle[key] = value;
        json(&bundle)
    };
    let cases = [
        (good[..good.len() - 1].to_vec(), "KW-1001"),
        (
            text.replacen('{', "{\"bundle_id\":\"x\",", 1).into_bytes(),
            "KW-1001",
        ),
        (edited("format", "kw-receipt-bundle/1".into()), "KW-5007"),
        (edited("extra", 1.into()), "KW-5007"),
        (edited("bundle_id", "x".into()), "KW-5007"),
        (edited("created_at_unix", (-1).into()), "KW-5007"),
        (edited("receipts", serde_json::json!([1])), "KW-5007"),
    ];
    let events = event_count(&device);
    for (bytes, expected) in cases {
        assert_eq!(code(device.import_receipt_bundle(&bytes)), expected);
    }
    assert_eq!(event_count(&device), events);
    assert_eq!(
        device
            .import_receipt_bundle(&good)
            .unwrap()
            .receipts_imported,
        1
    );
}

/// Rule 2 of KW-004: the state is a function of the records, not of their order of arrival.
#[test]
fn bundles_give_the_same_registry_in_any_order() {
    let clock = FixedClock::new(NOW);
    let policy = kw_crypto::Policy::builtin();
    let rotate = |chain: &kw_contract::IdentityChain, key: &kw_crypto::SecretKey| {
        let new = new_key();
        let purposes = kw_contract::OPERATIONAL_PURPOSES;
        let record = chain
            .rotate(key, &new, &purposes, ts(NOW + DAY), ts(NOW), &policy)
            .unwrap();
        (with(chain, &record), new)
    };
    let (first, _) = issuer().rotated(NOW + DAY);
    let (fork, fork_key) = issuer().rotated(NOW + DAY);
    let (longer_fork, _) = rotate(&fork, &fork_key);
    let (recovered, new_key) = recover(&first, &issuer().recovery, &[0]);
    let (after, _) = rotate(&recovered, &new_key);
    let (rotated_witness, _) = witness1().rotated(NOW + DAY);
    let bundles = [
        bundle(&[&rotated_witness, &first], &[], &[]),
        bundle(&[&longer_fork], &[], &[]),
        bundle(&[&recovered], &[], &[]),
        bundle(&[&after, &witness1().chain], &[], &[]),
    ];

    let envelope = capability(|_| {});
    let template: Vec<_> = (0..2)
        .map(|n| {
            let (dir, mut device) = station(n, &clock);
            admit(&mut device, &envelope);
            dir
        })
        .collect();
    let registry = |device: &Device| {
        let mut rows = kw_storage::ledger_rows(device.storage().connection()).unwrap();
        rows.retain(|key, _| {
            !key.contains(device.identity_id())
                && ["identities ", "identity_records ", "identity_keys "]
                    .iter()
                    .any(|table| key.starts_with(table))
        });
        // The devices' own records are found by their identity, not by their key.
        rows.retain(|_, row| {
            row.get("identity_id")
                .is_none_or(|id| !id.contains(device.identity_id()))
        });
        let capability = device.list_capabilities().unwrap().remove(0);
        (rows, capability.authority_state)
    };

    let mut orders = Vec::new();
    for a in 0..4 {
        for b in (0..4).filter(|b| *b != a) {
            for c in (0..4).filter(|c| ![a, b].contains(c)) {
                orders.push([a, b, c, 6 - a - b - c]);
            }
        }
    }
    assert_eq!(orders.len(), 24);
    let mut expected = None;
    for (index, order) in orders.iter().enumerate() {
        let dir = copy_dir(template[index % 2].path());
        let mut device = open(&dir, &clock);
        for position in order {
            let report = device.import_receipt_bundle(&bundles[*position]).unwrap();
            assert_eq!(issue_codes(&report), [], "{order:?}");
        }
        assert_replays(&device);
        let found = registry(&device);
        assert_eq!(found.1, "REVOKED", "{order:?}");
        let state = &found.0[&format!("identities \"{}\"", issuer().id())];
        assert_eq!(state["state"], "\"ACTIVE\"");
        assert_eq!(state["current_key_epoch"], "65537");
        assert_eq!(&found, expected.get_or_insert(found.clone()), "{order:?}");
    }
}

/// An identity whose records alone are more than a file may hold: they travel beside the bundle.
#[test]
fn long_chains_are_exported_in_files_of_their_own() {
    let clock = FixedClock::new(NOW);
    let policy = kw_crypto::Policy::builtin();
    let purposes = kw_contract::OPERATIONAL_PURPOSES;
    let mut chain = peer().chain.clone();
    let mut key: Option<kw_crypto::SecretKey> = None;
    for round in 0..3 {
        for _ in 0..31 {
            let new = new_key();
            let current = key.as_ref().unwrap_or(&peer().key);
            let record = chain
                .rotate(current, &new, &purposes, ts(NOW + DAY), ts(NOW), &policy)
                .unwrap();
            add(&mut chain, &record);
            key = Some(new);
        }
        if round < 2 {
            let (recovered, new) = recover(&chain, &peer().recovery, &[]);
            (chain, key) = (recovered, Some(new));
        }
    }
    let key = key.unwrap();

    let (_dir, mut sender, envelope) = coordinator(&clock);
    let (_dir2, mut receiver) = ready_device(1, &clock);
    pin(&mut sender, peer(), &[PeerRole::Executor]);
    pin(&mut receiver, peer(), &[PeerRole::Executor]);
    for checked in chain.records().chunks(40) {
        let records: Vec<_> = checked.iter().map(|c| c.record().clone()).collect();
        let file = kw_contract::IdentityRecordsFile::encode(chain.identity_id(), &records).unwrap();
        sender.import_identity_records(&file).unwrap();
    }
    let digest = envelope.content_digest().unwrap();
    let signer = chain.current_signer().unwrap();
    let receipt = foreign_receipt(&signer, &key, &digest, &[], NOW, |_| {});
    assert_eq!(import(&mut sender, &receipt).receipts_imported, 1);

    let export = sender.export_receipt_bundle(None).unwrap();
    // One file for the device and one for the issuer, and two for the long chain.
    assert_eq!(export.identity_files.len(), 4);
    let limit = kw_contract::MAX_CARRIER_BYTES;
    assert!(export.identity_files.iter().all(|file| file.len() <= limit));
    // Without the files the receipt has an unknown key; with them everything is there.
    let bytes = export.bundle_json.as_bytes();
    let report = receiver.import_receipt_bundle(bytes).unwrap();
    assert_eq!(issue_codes(&report), [("receipt", "KW-1006")]);
    for file in &export.identity_files {
        let result = receiver.import_identity_records(file);
        // The sending device itself is not pinned there.
        if let Err(error) = result {
            assert_eq!(error.code(), "KW-1006");
        }
    }
    let report = receiver.import_receipt_bundle(bytes).unwrap();
    assert_eq!((report.receipts_imported, report.issues.len()), (1, 0));
    assert_replays(&receiver);
    assert_replays(&sender);
}

/// More than one bundle can hold is refused, not cut; a selection works.
#[test]
fn too_many_receipts_need_a_selection() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    let digest = envelope.content_digest().unwrap();
    // Anyone can add large witness entries that nobody can verify.
    let value = "A".repeat(kw_contract::keys::MAX_SIGNATURE_VALUE_CHARS);
    let mut stored = Vec::new();
    for _ in 0..5 {
        let mut draft = None;
        foreign_receipt(&peer().signer(), &peer().key, &digest, &[], NOW, |d| {
            draft = Some(d.clone());
        });
        let mut draft = draft.unwrap();
        for number in 0..kw_contract::MAX_WITNESSES_TOPOUT {
            let id = format!("kwi2-{number:064}");
            draft.witnesses.push(kw_contract::KeyRef {
                identity_id: kw_contract::IdentityId::parse(&id).unwrap(),
                ..peer().signer()
            });
        }
        let values = vec![value.clone(); draft.witnesses.len()];
        let policy = kw_crypto::Policy::builtin();
        let receipt = draft
            .complete(&values, ts(NOW), &peer().key, &policy)
            .unwrap();
        assert_eq!(import(&mut device, &receipt).receipts_imported, 1);
        stored.push(receipt.content_digest().unwrap().to_prefixed_hex());
    }
    assert!(
        device
            .list_receipts()
            .unwrap()
            .iter()
            .all(|r| r.witness_count == 10 && r.verified_witness_count == 0)
    );
    assert_eq!(code(device.export_receipt_bundle(None)), "KW-1001");
    let export = device.export_receipt_bundle(Some(&stored[..2])).unwrap();
    assert!(export.bundle_json.len() <= kw_contract::MAX_CARRIER_BYTES);
    assert!(export.identity_files.is_empty());
    assert_replays(&device);
}

/// M-03: reconciliation takes the limits from the signed envelope, not from the columns.
#[test]
fn changed_limit_columns_do_not_hide_a_conflict() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    let digest = envelope.content_digest().unwrap();
    for _ in 0..3 {
        let receipt = foreign_receipt(&peer().signer(), &peer().key, &digest, &[], NOW, |draft| {
            draft.resource.quantity = 5;
        });
        assert_eq!(import(&mut device, &receipt).receipts_imported, 1);
    }
    let honest = conflicts(&mut device);
    assert!(honest.len() >= 2, "{honest:?}");
    sql(
        &device,
        "UPDATE capabilities SET maximum_quantity = 1000, maximum_offline_uses = 1000,
             minimum_witnesses = 0, expires_at_unix = 4000000000",
    );
    sql(&device, "UPDATE receipts SET quantity = 0");
    assert_eq!(conflicts(&mut device), honest);
    let report = device.verify_replay().unwrap();
    assert!(!report.projections_match);
}

/// R3-6: a device that witnessed a receipt itself counts its own signature, as others do. That
/// makes it no executor.
#[test]
fn a_witness_counts_its_own_signature() {
    let clock = FixedClock::new(NOW);
    let (_a, mut station) = ready_device(0, &clock);
    station
        .register_stock("food-1", "FOOD", "RATION", 20)
        .unwrap();
    let (dir, mut witness) = ready_device(1, &clock);
    let (_c, mut third) = ready_device(2, &clock);
    let id = witness.identity_id().to_owned();
    let file = witness.export_own_identity().unwrap().remove(0);
    for device in [&mut station, &mut third] {
        device
            .add_peer(&id, &file, "witness", &[PeerRole::Witness])
            .unwrap();
    }
    add_station(&mut witness, &station);
    add_station(&mut third, &station);
    let envelope = capability(|e| e.constraints.minimum_witnesses = Some(1));
    let digest = admit(&mut station, &envelope);
    let proposal = station
        .prepare_delivery(kw_kernel::DeliveryRequest {
            witness_identity_ids: vec![id.clone()],
            ..request(&digest, 1, &[])
        })
        .unwrap();
    // The device has no call for witnessing yet, so its key is taken from its keystore.
    let signer = witness.key_ref().clone();
    drop(witness);
    let (storage, keystore) = kw_storage::open_device(dir.path()).unwrap();
    let purposes = kw_contract::OPERATIONAL_PURPOSES;
    let conn = storage.connection();
    let key = kw_storage::open_signing_secret(conn, &keystore, "device-key", &signer, &purposes);
    let block = sign_as_witness(&draft(&proposal), &id, &key.unwrap());
    drop(storage);
    station
        .commit_delivery(&proposal.proposal_id, vec![block])
        .unwrap();
    let bundle = exported(&station);
    let mut witness = open(&dir, &clock);
    for device in [&mut witness, &mut third] {
        let report = device.import_receipt_bundle(bundle.as_bytes()).unwrap();
        assert_eq!(report.receipts_imported, 1, "{:?}", report.issues);
        assert_eq!(device.list_receipts().unwrap()[0].verified_witness_count, 1);
        assert_eq!(conflicts(device), [] as [&str; 0]);
        assert_replays(device);
    }
}

/// R3-10: a final revocation of a witness counts at least as much as a recovery. A witness that
/// only stopped keeps what it witnessed before.
#[test]
fn a_finally_revoked_witness_no_longer_counts() {
    let clock = FixedClock::new(NOW);
    for (chain, expected) in [
        (witness1().stopped(), &[][..]),
        (witness1().recovered().0, &["WITNESS_SHORTFALL"]),
        (witness1().revoked(), &["WITNESS_SHORTFALL"]),
    ] {
        let (_dir, mut device, envelope) = coordinator(&clock);
        pin(&mut device, peer(), &[PeerRole::Executor]);
        add_witness(&mut device, witness1());
        let report = import(&mut device, &receipt(&envelope, &[witness1()]));
        assert_eq!(report.receipts_imported, 1);
        assert_eq!(conflicts(&mut device), [] as [&str; 0]);
        device
            .import_identity_records(&records_file(&chain))
            .unwrap();
        assert_eq!(conflicts(&mut device), expected);
        assert_replays(&device);
    }
}

/// A later restriction of the crypto policy does not make accepted receipts unreadable.
#[test]
fn reconciliation_goes_on_after_a_suite_is_forbidden() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = ready_device(0, &clock);
    let envelope = capability(|_| {});
    admit(&mut device, &envelope);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    assert_eq!(
        import(&mut device, &receipt(&envelope, &[])).receipts_imported,
        1
    );
    device
        .tighten_crypto_policy(&kw_crypto::Tightening::forbid(SUITE, None))
        .unwrap();
    assert_eq!(device.reconcile().unwrap().report.receipts_observed, 1);
    assert_replays(&device);
}

/// The other direction of `witnesses_count_as_they_are_authorized_now`: a signature over another
/// draft never counts, also when the witness is pinned after the import.
#[test]
fn a_witness_value_for_another_draft_never_counts() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    let other = receipt(&envelope, &[witness1()]);
    let value = other.witnesses[0].value.clone();
    let mut draft = receipt(&envelope, &[]).draft();
    draft.witnesses = vec![witness1().signer()];
    let policy = kw_crypto::Policy::builtin();
    let forged = draft
        .complete(&[value], ts(NOW), &peer().key, &policy)
        .unwrap();
    assert_eq!(import(&mut device, &forged).receipts_imported, 1);
    pin(&mut device, witness1(), &[PeerRole::Witness]);
    assert_eq!(conflicts(&mut device), ["WITNESS_SHORTFALL"]);
    // The signature belongs to this one.
    assert_eq!(import(&mut device, &other).receipts_imported, 1);
    let stored = device.list_receipts().unwrap();
    let counts: Vec<_> = stored.iter().map(|r| r.verified_witness_count).collect();
    assert_eq!(counts.iter().sum::<u32>(), 1);
}

/// A failure of the own storage says nothing about a receipt, so it is no refusal of it.
#[test]
fn a_storage_failure_is_not_recorded_as_a_refusal() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, envelope) = coordinator(&clock);
    pin(&mut device, peer(), &[PeerRole::Executor]);
    // The rows are compared with the ledger once for the bundle; this breaks them after that.
    let trigger = format!(
        "CREATE TEMP TRIGGER break_records AFTER INSERT ON main.events
             WHEN NEW.kind = 'receipt_ingested' BEGIN
             UPDATE identity_records SET canonical_json = '{{}}' WHERE identity_id = '{}';
         END",
        peer().id()
    );
    let conn = device.storage().connection();
    conn.execute_batch(&trigger).unwrap();
    let (first, second) = (receipt(&envelope, &[]), receipt(&envelope, &[]));
    let bytes = bundle(&[], &[], &[&first, &second]);
    let report = device.import_receipt_bundle(&bytes).unwrap();
    assert_eq!(report.receipts_imported, 1);
    assert_eq!(issue_codes(&report), [("receipt", "KW-4002")]);
    assert!(events(&device, "receipt_rejected").is_empty());
    // Nor is it junk in the bundle: that would be a lasting statement about the sender.
    assert!(events(&device, "import_items_rejected").is_empty());
}

/// The same while the signature of a bundled capability is verified.
#[test]
fn a_storage_failure_is_not_recorded_as_a_bad_capability() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device, _) = coordinator(&clock);
    let trigger = format!(
        "CREATE TEMP TRIGGER break_records AFTER INSERT ON main.events
             WHEN NEW.kind = 'capability_admitted' BEGIN
             UPDATE identity_records SET canonical_json = '{{}}' WHERE identity_id = '{}';
         END",
        issuer().id()
    );
    let conn = device.storage().connection();
    conn.execute_batch(&trigger).unwrap();
    let (first, second) = (capability(|_| {}), capability(|_| {}));
    let bytes = bundle(&[], &[&first, &second], &[]);
    let report = device.import_receipt_bundle(&bytes).unwrap();
    assert_eq!(report.capabilities_imported, 1);
    assert_eq!(issue_codes(&report), [("capability", "KW-4002")]);
    for kind in ["capability_rejected", "import_items_rejected"] {
        assert!(events(&device, kind).is_empty(), "{kind}");
    }
}
