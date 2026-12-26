// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! KW-005: a signed statement about the ledger, kept elsewhere, shows what a hash chain cannot.

mod common;

use common::*;
use kw_contract::{LedgerCheckpoint, RecoverReason};
use kw_crypto::Tightening;
use kw_kernel::{Device, FixedClock};

fn outcome(device: &Device, checkpoint: &str) -> (String, Option<String>, String) {
    let report = device.check_checkpoint(checkpoint.as_bytes()).unwrap();
    (report.outcome, report.code, report.key_state)
}

fn expect(outcome: &str, key_state: &str) -> (String, Option<String>, String) {
    let code = (outcome == "MISMATCH").then(|| "KW-4006".to_owned());
    (outcome.to_owned(), code, key_state.to_owned())
}

/// Change the ledger and everything that follows from it, with correct hashes.
fn rewrite(device: &Device, change: impl Fn(&str, &str) -> String) {
    let conn = device.storage().connection();
    let mut head = None;
    for old in kw_storage::list_events(conn).unwrap() {
        let payload = change(&old.kind, &old.payload_json);
        let new = kw_ledger::next_event(head.as_ref(), &old.kind, &payload, old.created_at_unix);
        let statement = "UPDATE events SET event_id = ?2, prev_hash = ?3, payload_json = ?4,
                         hash = ?5 WHERE seq = ?1";
        let values = (
            new.seq as i64,
            &new.event_id,
            &new.prev_hash,
            &new.payload_json,
            &new.hash,
        );
        assert_eq!(conn.execute(statement, values).unwrap(), 1);
        head = Some(new);
    }
}

#[test]
fn a_checkpoint_matches_its_own_ledger_only() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = ready_device(0, &clock);
    let old_copy = copy_dir(dir.path());
    let before = event_count(&device);
    let first = device.create_checkpoint().unwrap();
    let parsed = LedgerCheckpoint::parse(first.as_bytes()).unwrap();
    assert_eq!(parsed.seq, before);
    assert_eq!(event_count(&device), before + 1);
    let second = device.create_checkpoint().unwrap();
    assert_eq!(
        device.list_checkpoints().unwrap(),
        [first.clone(), second.clone()]
    );
    for checkpoint in [&first, &second] {
        assert_eq!(outcome(&device, checkpoint), expect("MATCH", "active"));
    }
    assert_replays(&device);

    // An old copy, and one that went another way.
    let mut copy = open(&old_copy, &clock);
    assert_eq!(outcome(&copy, &first), expect("MATCH", "active"));
    assert_eq!(outcome(&copy, &second), expect("MISMATCH", "active"));
    copy.record_time_anchor("other", NOW, 0).unwrap();
    assert_eq!(outcome(&copy, &second), expect("MISMATCH", "active"));

    // Another device, first unknown and then pinned.
    let (_dir2, mut other) = ready_device(1, &clock);
    let theirs = other.create_checkpoint().unwrap();
    assert_eq!(outcome(&device, &theirs), expect("MISMATCH", "unknown"));
    let report = device.check_checkpoint(theirs.as_bytes()).unwrap();
    assert!(report.detail.contains("KW-1006"), "{}", report.detail);
    add_station(&mut device, &other);
    assert_eq!(outcome(&device, &theirs), expect("OTHER_LEDGER", "active"));

    // Changed after it was signed.
    let mut forged = LedgerCheckpoint::parse(first.as_bytes()).unwrap();
    forged.seq = 1;
    let forged = forged.to_canonical().unwrap();
    assert_eq!(outcome(&device, &forged), expect("MISMATCH", "active"));
    // No checkpoint at all is an error, not an outcome.
    assert_eq!(code(device.check_checkpoint(b"{}")), "KW-1001");

    // Reading is enough to check.
    let reader = Device::open_existing_readonly(dir.path()).unwrap();
    assert_eq!(outcome(&reader, &first), expect("MATCH", "active"));
}

/// The outcome is about the ledger. The state of the key is shown beside it.
#[test]
fn the_state_of_the_key_is_shown() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    let first = device.create_checkpoint().unwrap();
    device.rotate_identity(&rotation(), &[]).unwrap();
    assert_eq!(outcome(&device, &first), expect("MATCH", "retired"));
    let options = kw_kernel::RecoverOptions {
        compromised_epochs: vec![0],
        ..recovery(RecoverReason::KeyCompromise)
    };
    let sink = MemoryRecovery::default();
    let report = device
        .recover_identity(&recovery_file(0), &options, &sink, &[])
        .unwrap();
    assert_eq!(outcome(&device, &first), expect("MATCH", "compromised"));
    assert_eq!(
        outcome(&device, &report.checkpoint),
        expect("MATCH", "active")
    );
    // Usage New: a forbidden suite proves nothing any more. The ledger itself still replays.
    device
        .tighten_crypto_policy(&Tightening::forbid(SUITE, None))
        .unwrap();
    assert_eq!(
        outcome(&device, &report.checkpoint),
        expect("MISMATCH", "active")
    );
    assert_replays(&device);
}

/// Whoever can write the database can compute every hash again. The checkpoint shows it: the
/// stored one in replay, and the exported one in any case.
#[test]
fn a_rewritten_ledger_is_found() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    drop(device);
    let without = copy_dir(dir.path());
    device = open(&dir, &clock);
    let kept = device.create_checkpoint().unwrap();

    let more_stock = |kind: &str, payload: &str| match kind {
        "stock_registered" => payload.replace("\"quantity\":20", "\"quantity\":90"),
        _ => payload.to_owned(),
    };
    // Without a checkpoint nothing inside the database shows the change.
    let blind = open(&without, &clock);
    rewrite(&blind, more_stock);
    sql(&blind, "UPDATE stock SET total = 90");
    assert_replays(&blind);
    assert_eq!(outcome(&blind, &kept), expect("MISMATCH", "active"));

    rewrite(&device, more_stock);
    sql(&device, "UPDATE stock SET total = 90");
    let report = device.verify_replay().unwrap();
    assert!(report.chain_ok);
    assert!(!report.projections_match);
    assert!(
        report.mismatches.iter().any(|m| m.contains("KW-4006")),
        "{:?}",
        report.mismatches
    );
    assert_eq!(outcome(&device, &kept), expect("MISMATCH", "active"));

    // A damaged ledger is an error of its own, and is not signed.
    sql(
        &device,
        "UPDATE events SET created_at_unix = 5 WHERE seq = 2",
    );
    assert_eq!(code(device.check_checkpoint(kept.as_bytes())), "KW-4005");
    assert_eq!(code(device.create_checkpoint()), "KW-4005");
}
