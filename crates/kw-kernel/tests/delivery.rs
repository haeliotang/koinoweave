// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Preparing and committing a delivery: what the device signs, and with whom.

mod common;

use common::*;
use kw_kernel::{FixedClock, PeerRole};

/// M-02: a changed proposal is not signed.
#[test]
fn a_tampered_draft_is_not_signed() {
    let clock = FixedClock::new(NOW);
    let tampering = [
        "UPDATE proposals SET receipt_draft_json =
             replace(receipt_draft_json, '\"quantity\":1', '\"quantity\":900')",
        "UPDATE proposals SET quantity = 2",
        "UPDATE proposals SET item_id = 'food-2'",
        "UPDATE proposals SET receipt_id = '11111111-1111-4111-8111-111111111111'",
    ];
    for statement in tampering {
        let (_dir, mut device) = station(0, &clock);
        let digest = admit(&mut device, &capability(|_| {}));
        let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
        sql(&device, statement);
        assert_eq!(
            code(device.commit_delivery(&proposal.proposal_id, vec![])),
            "KW-4007",
            "{statement}"
        );
        assert!(device.list_receipts().unwrap().is_empty());
        assert!(!device.verify_replay().unwrap().projections_match);
    }
}

/// M-02: neither is a preparation whose event was changed after the device was opened.
#[test]
fn a_tampered_preparation_event_is_not_signed() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    sql(
        &device,
        "UPDATE events SET payload_json = replace(payload_json, 'food-1', 'food-2')
         WHERE kind = 'delivery_prepared'",
    );
    assert_eq!(
        code(device.commit_delivery(&proposal.proposal_id, vec![])),
        "KW-4005"
    );
    assert!(device.list_receipts().unwrap().is_empty());
}

/// M-07: a witness that rotated has to sign a new draft; cancelling gives the stock back.
#[test]
fn a_proposal_does_not_survive_a_witness_rotation() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device
        .prepare_delivery(request(&digest, 1, &[witness1()]))
        .unwrap();
    let block = sign_as_witness(&draft(&proposal), witness1().id(), &witness1().key);
    let (chain, new_key) = witness1().rotated(NOW + DAY);
    device
        .import_identity_records(&records_file(&chain))
        .unwrap();
    assert_eq!(
        code(device.commit_delivery(&proposal.proposal_id, vec![block])),
        "KW-8004"
    );
    device.cancel_delivery(&proposal.proposal_id).unwrap();
    assert_eq!(device.list_stock().unwrap()[0].available, 20);

    let proposal = device
        .prepare_delivery(request(&digest, 1, &[witness1()]))
        .unwrap();
    let draft = draft(&proposal);
    assert_eq!(draft.witnesses[0], chain.current_signer().unwrap());
    let block = sign_as_witness(&draft, witness1().id(), &new_key);
    device
        .commit_delivery(&proposal.proposal_id, vec![block])
        .unwrap();
    assert_replays(&device);
}

/// M-08: the receipt says both when it was prepared and when it was signed.
#[test]
fn preparation_and_commit_times_are_separate() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    clock.advance(5000);
    let receipt = device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    assert_eq!(receipt.executed_at_unix, NOW);
    assert_eq!(receipt.signed_at_unix, NOW + 5000);
}

/// The commit takes exactly the prepared witnesses, each with a valid signature.
#[test]
fn commit_needs_the_prepared_witnesses() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device
        .prepare_delivery(request(&digest, 1, &[witness1(), witness2()]))
        .unwrap();
    let draft = draft(&proposal);
    let one = sign_as_witness(&draft, witness1().id(), &witness1().key);
    let two = sign_as_witness(&draft, witness2().id(), &witness2().key);
    let mut forged = two.clone();
    forged.value.clone_from(&one.value);
    let mut stranger = two.clone();
    stranger.signer = peer().signer();
    let mut commit = |blocks: Vec<_>| device.commit_delivery(&proposal.proposal_id, blocks);
    assert_eq!(code(commit(vec![one.clone()])), "KW-3004");
    assert_eq!(code(commit(vec![one.clone(), one.clone()])), "KW-1011");
    assert_eq!(code(commit(vec![one.clone(), stranger])), "KW-3004");
    assert_eq!(code(commit(vec![one.clone(), forged])), "KW-1005");
    // The order of the blocks does not matter.
    let receipt = commit(vec![two, one]).unwrap();
    assert_eq!(receipt.verified_witness_count, 2);
    assert_replays(&device);
}

/// S-08 and IDS-05 for witnesses: the slot needs the role, now, at both steps.
#[test]
fn a_witness_needs_its_role_at_prepare_and_commit() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    device
        .add_peer(
            peer().id(),
            &peer().file(),
            "executor",
            &[PeerRole::Executor],
        )
        .unwrap();
    let digest = admit(&mut device, &capability(|_| {}));
    let own = device.identity_id().to_owned();
    let mut prepare = |ids: &[&str]| {
        let mut request = request(&digest, 1, &[]);
        request.witness_identity_ids = ids.iter().map(|id| (*id).to_owned()).collect();
        device.prepare_delivery(request)
    };
    assert_eq!(code(prepare(&[peer().id()])), "KW-1207");
    assert_eq!(code(prepare(&[issuer().id()])), "KW-1207");
    assert_eq!(code(prepare(&[own.as_str()])), "KW-1011");
    assert_eq!(
        code(prepare(&[witness1().id(), witness1().id()])),
        "KW-1011"
    );
    let unknown = format!("kwi2-{}", "0".repeat(64));
    assert_eq!(code(prepare(&[unknown.as_str()])), "KW-1006");
    let proposal = prepare(&[witness1().id()]).unwrap();

    let block = sign_as_witness(&draft(&proposal), witness1().id(), &witness1().key);
    device
        .revoke_peer(witness1().id(), Some(PeerRole::Witness), "left")
        .unwrap();
    assert_eq!(
        code(device.commit_delivery(&proposal.proposal_id, vec![block])),
        "KW-1210"
    );
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[witness1()]))),
        "KW-1210"
    );
    assert_replays(&device);
}

/// R3-4: if the event of a changed authority cannot be written, the change is not kept either.
#[test]
fn a_failed_event_leaves_nothing_behind() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    clock.advance(8 * DAY);
    let conn = device.storage().connection();
    conn.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'no space'); END",
    )
    .unwrap();
    let result = device.commit_delivery(&proposal.proposal_id, vec![]);
    assert_eq!(code(result), "KW-4001");
    assert_eq!(authority(&device, &digest), "ACTIVE");
    let conn = device.storage().connection();
    conn.execute_batch("DROP TRIGGER full").unwrap();
    assert_replays(&device);
    // A real refusal is still recorded.
    let result = device.commit_delivery(&proposal.proposal_id, vec![]);
    assert_eq!(code(result), "KW-1102");
    assert_eq!(authority(&device, &digest), "SUSPENDED");
    assert_replays(&device);
}
