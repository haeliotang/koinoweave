// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! S-10, IDS-13, M-04: the projections are a cache of the ledger, and replay says so when
//! somebody has changed one.

mod common;

use common::*;
use kw_contract::{BindingRole, InteropKeyBinding, LedgerCheckpoint, ReceiptDraft};
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Policy, Purpose, Suite, Tightening};
use kw_kernel::{Device, FixedClock, PeerRole};
use rusqlite::types::Value;
use serde_json::Value as Json;
use std::collections::BTreeSet;

/// A device with a row in every table that replay rebuilds.
fn full_device(clock: &FixedClock) -> (tempfile::TempDir, Device) {
    let (dir, mut device) = station(0, clock);
    device
        .add_peer(
            peer().id(),
            &peer().file(),
            "peer",
            &[PeerRole::Executor, PeerRole::Witness],
        )
        .unwrap();
    device
        .revoke_peer(peer().id(), Some(PeerRole::Witness), "left")
        .unwrap();
    device
        .tighten_crypto_policy(&Tightening::forbid(
            Suite::MlDsa87EcdsaP384,
            Some(Purpose::CapabilityIssue),
        ))
        .unwrap();
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 2, &[witness1()]);
    device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    let envelope = capability(|_| {});
    let foreign = foreign_receipt(
        &peer().signer(),
        &peer().key,
        &envelope.content_digest().unwrap(),
        &[],
        NOW,
        |_| {},
    );
    let report = device
        .import_receipt_bundle(&bundle(&[], &[&envelope], &[&foreign]))
        .unwrap();
    assert_eq!(report.receipts_imported, 1);
    // Another receipt with the same number, and one that nobody can judge.
    let reused = foreign_receipt(
        &peer().signer(),
        &peer().key,
        &envelope.content_digest().unwrap(),
        &[],
        NOW,
        |draft| {
            draft.receipt_id.clone_from(&foreign.receipt_id);
            draft.resource.quantity = 5;
        },
    );
    let mut forged = reused.clone();
    forged.signature.signer.identity_id = unknown_id();
    let report = device
        .import_receipt_bundle(&bundle(&[], &[], &[&reused, &forged]))
        .unwrap();
    assert_eq!(report.receipts_rejected, 2);
    (dir, device)
}

fn unknown_id() -> kw_contract::IdentityId {
    kw_contract::IdentityId::parse(&format!("kwi2-{:064}", 7)).unwrap()
}

#[test]
fn replay_reports_every_changed_projection() {
    let clock = FixedClock::new(NOW);
    let (dir, device) = full_device(&clock);
    assert_replays(&device);
    drop(device);
    let tampering = [
        "UPDATE meta SET value = 'other' WHERE key = 'device_name'",
        "UPDATE identities SET state = 'STOPPED' WHERE is_local = 0",
        "UPDATE identities SET current_key_epoch = 7 WHERE is_local = 1",
        "DELETE FROM identity_records",
        "DELETE FROM interop_bindings",
        "UPDATE trust_issuers SET valid_until_unix = 4000000000",
        "UPDATE trust_issuers SET label = 'x'",
        "UPDATE trust_issuers SET accepted_policy_digests = '[]'",
        "UPDATE trust_issuers SET accepted_assurance = '[]'",
        "DELETE FROM trust_issuers",
        "UPDATE peers SET revoked_at_unix = 1",
        "UPDATE peer_roles SET revoked_at_unix = NULL, revoke_reason = NULL",
        "DELETE FROM peer_roles WHERE role = 'witness'",
        "DELETE FROM crypto_policy_tightening",
        "UPDATE capabilities SET maximum_quantity = 99",
        "UPDATE capabilities SET maximum_offline_uses = 99",
        "UPDATE capabilities SET minimum_witnesses = 5",
        "UPDATE capabilities SET expires_at_unix = 4000000000",
        "UPDATE capabilities SET local_uses = 0",
        "UPDATE capabilities SET local_executed_quantity = 0",
        "UPDATE capabilities SET status = 'CONFLICT'",
        "UPDATE capabilities SET authority_state = 'REVOKED'",
        "UPDATE capabilities SET accepted_at_unix = 1",
        "UPDATE capabilities SET key_id = 'x'",
        "UPDATE stock SET total = 1000",
        "UPDATE stock SET reserved = 0",
        "UPDATE reservations SET status = 'CANCELLED'",
        "UPDATE proposals SET receipt_draft_json = '{}'",
        "UPDATE proposals SET status = 'CANCELLED'",
        "UPDATE receipts SET quantity = 1000",
        "UPDATE receipts SET verified_witness_count = 9",
        "UPDATE receipts SET origin = 'local'",
        "UPDATE receipts SET executor_identity_id = 'x'",
        "UPDATE receipts SET canonical_json = '{}'",
        "DELETE FROM receipts WHERE origin = 'imported'",
        "UPDATE refused_receipts SET quantity = 1",
        "UPDATE refused_receipts SET error_code = 'KW-8009'",
        "DELETE FROM refused_receipts",
        "DELETE FROM time_anchors",
        "UPDATE time_anchors SET anchored_at_unix = 5",
        "UPDATE time_anchors SET uncertainty_seconds = 5",
    ];
    for statement in tampering {
        let copy = copy_dir(dir.path());
        let device = open(&copy, &clock);
        let conn = device.storage().connection();
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        sql(&device, statement);
        let report = device.verify_replay().unwrap();
        assert!(report.chain_ok, "{statement}");
        assert!(!report.projections_match, "{statement}");
        assert!(!report.mismatches.is_empty(), "{statement}");
        assert_ne!(report.digest_live, report.digest_replayed, "{statement}");
    }
}

/// S-07, M-04: every column of every table that follows from the ledger, one after the other. The
/// list comes from the schema, so a new column is covered or this fails.
#[test]
fn replay_reports_a_change_in_any_column() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = full_device(&clock);
    let digest = device.list_capabilities().unwrap()[0]
        .content_digest
        .clone();
    let excess = foreign_receipt(
        &peer().signer(),
        &peer().key,
        &kw_kernel::Digest::parse_prefixed(&digest).unwrap(),
        &[],
        NOW,
        |draft| draft.resource.quantity = 1000,
    );
    device
        .import_receipt_bundle(&bundle(&[], &[], &[&excess]))
        .unwrap();
    assert!(device.reconcile().unwrap().report.conflicts_total > 0);
    device.revoke_trusted_issuer(issuer().id(), "gone").unwrap();
    device.rotate_identity(&rotation(), &[]).unwrap();
    assert_replays(&device);

    let conn = device.storage().connection();
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
        .unwrap();
    let names = |query: &str| -> Vec<String> {
        let mut statement = conn.prepare(query).unwrap();
        let rows = statement.query_map([], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    };
    let tables = names(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
             AND name NOT LIKE 'weave_%' AND name <> 'events'",
    );
    assert_eq!(tables.len(), 21);
    let mut columns_checked = 0;
    for table in tables {
        let row = match table.as_str() {
            "meta" => "WHERE key = 'device_name'",
            _ => "ORDER BY rowid LIMIT 1",
        };
        let rowids = names(&format!("SELECT CAST(rowid AS TEXT) FROM {table} {row}"));
        let rowid = rowids
            .first()
            .unwrap_or_else(|| panic!("no row in {table}"));
        for column in names(&format!("SELECT name FROM pragma_table_info('{table}')")) {
            // The bytes of a sealed secret are random. That they open is checked at every open.
            if (table.as_str(), column.as_str()) == ("secrets", "sealed") {
                continue;
            }
            let at = format!("{table}.{column}");
            let mut statement = conn
                .prepare(&format!(
                    "SELECT {column} FROM {table} WHERE rowid = {rowid}"
                ))
                .unwrap();
            let old: Value = statement.query_row([], |row| row.get(0)).unwrap();
            let new = match &old {
                Value::Integer(number) => Value::Integer(number + 1000),
                Value::Text(text) => Value::Text(format!("{text}x")),
                Value::Null => Value::Integer(1),
                other => panic!("{at}: {other:?}"),
            };
            // Here the column is the rowid, so changing it moves the row.
            let moved = match &new {
                Value::Integer(number)
                    if ["event_seq", "anchor_id"].contains(&&*column)
                        && table != "refused_receipts" =>
                {
                    number.to_string()
                }
                _ => rowid.clone(),
            };
            let set = |value: &Value, rowid: &str| {
                let statement = format!("UPDATE {table} SET {column} = ?1 WHERE rowid = {rowid}");
                assert_eq!(conn.execute(&statement, [value]).unwrap(), 1, "{at}");
            };
            set(&new, rowid);
            let report = device.verify_replay().unwrap();
            assert!(report.chain_ok, "{at}");
            assert!(!report.projections_match, "{at}");
            assert_ne!(report.digest_live, report.digest_replayed, "{at}");
            let named = |mismatch: &String| mismatch.starts_with(&format!("{table} "));
            assert!(report.mismatches.iter().all(named), "{at}");
            set(&old, &moved);
            columns_checked += 1;
        }
    }
    assert!(columns_checked > 120, "{columns_checked}");
    assert_replays(&device);
}

/// Every column of an event is under its hash.
#[test]
fn replay_reports_a_change_in_any_column_of_an_event() {
    let clock = FixedClock::new(NOW);
    let (_dir, device) = full_device(&clock);
    let conn = device.storage().connection();
    let last = event_count(&device);
    for seq in 1..=last {
        for (column, change) in [
            ("event_id", "event_id || 'x'"),
            ("prev_hash", "prev_hash || 'x'"),
            ("kind", "'stock_registered '"),
            ("payload_json", "payload_json || ' '"),
            ("created_at_unix", "created_at_unix + 1"),
            ("hash", "hash || 'x'"),
        ] {
            let read = format!("SELECT {column} FROM events WHERE seq = {seq}");
            let old: Value = conn.query_row(&read, [], |row| row.get(0)).unwrap();
            let change = format!("UPDATE events SET {column} = {change} WHERE seq = {seq}");
            assert_eq!(conn.execute(&change, []).unwrap(), 1);
            let report = device.verify_replay().unwrap();
            assert!(!report.chain_ok, "{column} of {seq}");
            assert!(!report.projections_match, "{column} of {seq}");
            let restore = format!("UPDATE events SET {column} = ?1 WHERE seq = {seq}");
            assert_eq!(conn.execute(&restore, [old]).unwrap(), 1);
        }
    }
    assert_replays(&device);
}

/// The events of the ledger are bound to each other: one cannot be changed, moved or removed.
#[test]
fn a_changed_ledger_is_not_opened() {
    let clock = FixedClock::new(NOW);
    for statement in [
        "UPDATE events SET created_at_unix = 5 WHERE seq = 2",
        "UPDATE events SET kind = 'trust_issuer_added' WHERE kind = 'time_anchor_recorded'",
        "DELETE FROM events WHERE seq = 2",
    ] {
        let (dir, device) = ready_device(0, &clock);
        sql(&device, statement);
        drop(device);
        let result = Device::open_with_clock(dir.path(), std::sync::Arc::new(clock.clone()));
        assert_eq!(code(result), "KW-4005", "{statement}");
        let result = Device::open_existing_readonly(dir.path());
        assert_eq!(code(result), "KW-4005", "read-only: {statement}");
    }
}

fn batch(device: &Device, statements: &str) {
    let conn = device.storage().connection();
    conn.execute_batch(statements).unwrap();
}

/// R3-1: an edit of any row that decides about a delivery stops it, although the signed limits
/// are untouched, and putting the row back makes the device work again.
#[test]
fn a_changed_decision_is_neither_prepared_nor_committed() {
    let clock = FixedClock::new(NOW);
    let (dir, device) = full_device(&clock);
    let digest = events(&device, "delivery_committed")[0]["capability_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut proposals = device.list_proposals().unwrap().into_iter();
    let proposal = proposals.rfind(|p| p.status == "PREPARED").unwrap();
    drop(device);
    for statement in [
        "UPDATE capabilities SET local_uses = 0",
        "UPDATE capabilities SET local_executed_quantity = 0",
        "UPDATE capabilities SET accepted_at_unix = 5",
        "UPDATE trust_issuers SET valid_until_unix = 4000000000",
        "DELETE FROM trust_issuers",
        "UPDATE peers SET revoked_at_unix = NULL, revoke_reason = 'x'",
        "UPDATE peer_roles SET revoked_at_unix = NULL, revoke_reason = NULL",
        "DELETE FROM crypto_policy_tightening",
        "UPDATE time_anchors SET anchored_at_unix = 5",
        "DELETE FROM refused_receipts",
        "DELETE FROM identity_records WHERE identity_id IN (SELECT identity_id FROM peers)",
    ] {
        let copy = copy_dir(dir.path());
        let mut device = open(&copy, &clock);
        batch(&device, "PRAGMA foreign_keys = OFF");
        sql(&device, statement);
        let before = event_count(&device);
        let prepared = device.prepare_delivery(request(&digest, 1, &[]));
        assert_eq!(code(prepared), "KW-4002", "{statement}");
        let committed = device.commit_delivery(&proposal.proposal_id, vec![]);
        assert_eq!(code(committed), "KW-4002", "{statement}");
        assert_eq!(event_count(&device), before, "{statement}");
    }
    let mut device = open(&dir, &clock);
    device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
}

/// R3-1: the two attacks that worked: a budget reset, and a revocation undone for a moment.
#[test]
fn neither_a_budget_nor_a_revocation_is_undone_by_an_edit() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 5, &[]);
    deliver(&mut device, &digest, 5, &[]);
    let again = |device: &mut Device| code(device.prepare_delivery(request(&digest, 5, &[])));
    assert_eq!(again(&mut device), "KW-6001");
    batch(
        &device,
        "UPDATE capabilities SET local_uses = 0, local_executed_quantity = 0, status = 'ADMITTED'",
    );
    assert_eq!(again(&mut device), "KW-4002");

    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    device.revoke_trusted_issuer(issuer().id(), "gone").unwrap();
    let undone = "UPDATE trust_issuers SET revoked_at_unix = NULL, revoke_reason = NULL;";
    for authority in ["", "UPDATE capabilities SET authority_state = 'ACTIVE';"] {
        batch(&device, &format!("{undone}{authority}"));
        let result = device.prepare_delivery(request(&digest, 1, &[]));
        assert_eq!(code(result), "KW-4002");
        // Nor is another capability of that issuer admitted meanwhile.
        let other = json(&capability(|_| {}));
        assert_eq!(code(device.import_capability(&other)), "KW-4002");
        let bundle = bundle(&[], &[], &[]);
        assert_eq!(code(device.import_receipt_bundle(&bundle)), "KW-4002");
    }
    assert!(device.list_receipts().unwrap().is_empty());
}

/// Append the last `count` events of `from` to the ledger of `to`, changed by `edit`.
fn graft(to: &Device, from: &Device, count: usize, edit: impl Fn(&str) -> String) {
    let events = kw_storage::list_events(from.storage().connection()).unwrap();
    for event in &events[events.len() - count..] {
        let payload = edit(&event.payload_json);
        let conn = to.storage().connection();
        kw_storage::append_event(conn, &event.kind, &payload, NOW).unwrap();
    }
}

/// R3-2: a ledger that itself records a delivery beyond the limits, or without authority, does
/// not replay, whatever the rows say.
#[test]
fn replay_reports_a_delivery_that_was_not_permitted() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let digest = admit(
        &mut device,
        &capability(|e| e.constraints.maximum_offline_uses = 5),
    );
    drop(device);
    let copy = || {
        let copy = copy_dir(dir.path());
        let device = open(&copy, &clock);
        (copy, device)
    };
    let (_other, mut other) = copy();
    deliver(&mut other, &digest, 6, &[]);
    let expect = |device: &Device, what: &str| {
        let report = device.verify_replay().unwrap();
        assert!(report.chain_ok);
        assert!(
            report.mismatches.iter().any(|m| m.contains(what)),
            "{what}: {:?}",
            report.mismatches
        );
    };

    let (_a, mut twice) = copy();
    deliver(&mut twice, &digest, 6, &[]);
    assert_replays(&twice);
    graft(&twice, &other, 2, str::to_owned);
    expect(&twice, "it exceeds the limits");

    let (_b, mut revoked) = copy();
    revoked
        .revoke_trusted_issuer(issuer().id(), "gone")
        .unwrap();
    assert_replays(&revoked);
    graft(&revoked, &other, 2, str::to_owned);
    expect(&revoked, "its authority was REVOKED");
    let active = serde_json::json!({
        "content_digest": digest, "authority_state": "ACTIVE", "reason_code": null, "detail": "",
    });
    let conn = revoked.storage().connection();
    kw_storage::append_event(
        conn,
        "capability_authority_changed",
        &active.to_string(),
        NOW,
    )
    .unwrap();
    expect(&revoked, "REVOKED, which is final");

    // The receipt of one preparation given out as that of another.
    let (_c, mut exchanged) = copy();
    let prepared = exchanged
        .prepare_delivery(request(&digest, 6, &[]))
        .unwrap();
    let committed = events(&other, "delivery_committed").pop().unwrap();
    graft(&exchanged, &other, 1, |payload| {
        payload
            .replace(
                committed["proposal_id"].as_str().unwrap(),
                &prepared.proposal_id,
            )
            .replace(
                committed["reservation_id"].as_str().unwrap(),
                &prepared.reservation_id,
            )
    });
    expect(&exchanged, "not what was prepared");
}

/// R3-3: reconciliation does not write a changed row into the ledger.
#[test]
fn reconciliation_does_not_launder_changed_rows() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = bare_device(0, &clock);
    trust_issuer(&mut device);
    let envelope = capability(|_| {});
    device.import_capability(&json(&envelope)).unwrap();
    sql(&device, "UPDATE capabilities SET status = 'ADMITTED'");
    assert_eq!(code(device.reconcile()), "KW-4002");
    sql(&device, "UPDATE capabilities SET status = 'QUARANTINED'");
    let summary = device.reconcile().unwrap();
    let statuses: Vec<_> = summary.capability_statuses.into_values().collect();
    assert_eq!(statuses, [kw_kernel::CapabilityStatus::Quarantined]);
    // Only what the report changed is in the event.
    let recorded = events(&device, "reconciliation_completed").pop().unwrap();
    assert_eq!(recorded["capability_statuses"], serde_json::json!({}));
    assert_replays(&device);

    // An event that claims a status which its report does not support.
    let mut claimed = recorded;
    let digest = envelope.content_digest().unwrap().to_prefixed_hex();
    claimed["run_id"] = "11111111-1111-4111-8111-111111111111".into();
    claimed["capability_statuses"][digest] = "ADMITTED".into();
    let conn = device.storage().connection();
    let kind = "reconciliation_completed";
    kw_storage::append_event(conn, kind, &claimed.to_string(), NOW).unwrap();
    let report = device.verify_replay().unwrap();
    let found = |m: &String| m.contains("contradicts itself: capability_statuses");
    assert!(
        report.mismatches.iter().any(found),
        "{:?}",
        report.mismatches
    );
}

/// R3-3: nor does it judge a receipt that this device never accepted, or miss one that it did.
#[test]
fn reconciliation_uses_exactly_the_accepted_receipts() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = full_device(&clock);
    device.reconcile().unwrap();
    let before = device.list_capabilities().unwrap();
    let good = device.list_receipts().unwrap().pop().unwrap();
    let row =
        kw_storage::get_receipt_by_digest(device.storage().connection(), &good.receipt_digest);
    let row = row.unwrap().unwrap();
    // Its executor signature is wrong now.
    let mut forged = kw_contract::ReceiptEnvelope::parse(row.canonical_json.as_bytes()).unwrap();
    forged.receipt_id = kw_contract::new_uuid_v4().unwrap();
    forged.resource.quantity = 1000;
    let forged = kw_storage::ReceiptRow {
        receipt_id: forged.receipt_id.clone(),
        receipt_digest: forged.content_digest().unwrap().to_prefixed_hex(),
        canonical_json: String::from_utf8(json(&forged)).unwrap(),
        quantity: 1000,
        ..row
    };
    assert!(kw_storage::insert_receipt(device.storage().connection(), &forged).unwrap());
    assert_eq!(code(device.reconcile()), "KW-4002");
    // In the place of a genuine one, so that the number is right.
    batch(
        &device,
        &format!(
            "DELETE FROM receipts WHERE receipt_digest = '{}'",
            good.receipt_digest
        ),
    );
    assert_eq!(code(device.reconcile()), "KW-4002");
    batch(&device, "DELETE FROM receipts WHERE quantity = 1000");
    assert_eq!(code(device.reconcile()), "KW-4002");
    let statuses = |rows: Vec<kw_kernel::CapabilityView>| -> Vec<_> {
        rows.into_iter().map(|row| row.status).collect()
    };
    assert_eq!(
        statuses(device.list_capabilities().unwrap()),
        statuses(before)
    );
}

/// R3-9: whether this device may sign follows from the signed records, not from a column.
#[test]
fn a_diverged_identity_is_not_put_in_force_by_an_edit() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    let (chain, _) = recover(&template(0).chain, &template(0).recovery, &[]);
    device
        .import_identity_records(&records_file(&chain))
        .unwrap();
    let weave = format!("sha256:{}", "a".repeat(64));
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-8012"
    );
    assert_eq!(code(device.sign_weave_record_digest(&weave)), "KW-8012");
    let key = device.key_ref().key_id.to_string();
    sql(
        &device,
        &format!(
            "UPDATE identities SET state = 'ACTIVE', current_key_epoch = 0,
                 current_key_id = '{key}' WHERE is_local = 1"
        ),
    );
    assert_eq!(
        code(device.prepare_delivery(request(&digest, 1, &[]))),
        "KW-4002"
    );
    assert_eq!(code(device.sign_weave_record_digest(&weave)), "KW-4002");
    assert_eq!(code(device.create_checkpoint()), "KW-4002");
    assert_eq!(code(device.rotate_identity(&rotation(), &[])), "KW-4002");
}

/// A row that decides or is reported, changed so that each operation which reads it would act on it.
#[test]
fn every_operation_compares_its_rows_with_the_ledger() {
    type Act = fn(&mut Device, &str) -> &'static str;
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    deliver(&mut device, &digest, 1, &[]);
    drop(device);
    let prepare: Act = |device, digest| code(device.prepare_delivery(request(digest, 1, &[])));
    let reconcile: Act = |device, _| code(device.reconcile());
    let reevaluate: Act = |device, _| code(device.reevaluate_quarantined());
    for (statement, act) in [
        (
            "UPDATE capabilities SET authority_state = 'SUSPENDED'",
            prepare,
        ),
        ("UPDATE capabilities SET status = 'QUARANTINED'", reevaluate),
        ("DELETE FROM capabilities", reconcile),
        ("UPDATE receipts SET origin = 'imported'", reconcile),
    ] {
        let copy = copy_dir(dir.path());
        let mut device = open(&copy, &clock);
        batch(&device, "PRAGMA foreign_keys = OFF");
        sql(&device, statement);
        let before = event_count(&device);
        assert_eq!(act(&mut device, &digest), "KW-4002", "{statement}");
        assert_eq!(event_count(&device), before, "{statement}");
    }
}

/// Taking out the record that ended the use of the key does not give the key its power back.
#[test]
fn a_replaced_key_neither_rotates_nor_stops_the_identity() {
    let clock = FixedClock::new(NOW);
    let old = &template(0).chain;
    let (chain, _) = recover(old, &template(0).recovery, &[]);
    let head = chain.state().unwrap().head.unwrap().to_prefixed_hex();
    for rotate in [true, false] {
        let (_dir, mut device) = bare_device(0, &clock);
        device
            .import_identity_records(&records_file(&chain))
            .unwrap();
        let conn = device.storage().connection();
        batch(&device, "PRAGMA foreign_keys = OFF");
        for table in ["identity_records", "identity_keys"] {
            let delete = format!("DELETE FROM {table} WHERE record_digest = ?1");
            assert!(conn.execute(&delete, [&head]).unwrap() > 0, "{table}");
        }
        kw_storage::update_identity_state(conn, old.identity_id(), &old.state().unwrap()).unwrap();
        let before = event_count(&device);
        let result = if rotate {
            device.rotate_identity(&rotation(), &[]).map(drop)
        } else {
            device.stop_identity(kw_contract::RevokeReason::KeyCompromise)
        };
        assert_eq!(code(result), "KW-4002");
        assert_eq!(event_count(&device), before);
    }
}

/// R3-1 for the columns of a proposal: what is signed is what was prepared.
#[test]
fn a_changed_proposal_row_is_not_committed() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let digest = admit(&mut device, &capability(|_| {}));
    admit(&mut device, &capability(|_| {}));
    let proposal = device.prepare_delivery(request(&digest, 1, &[])).unwrap();
    drop(device);
    for change in [
        "receipt_draft_json = receipt_draft_json || ' '",
        "receipt_id = 'x'",
        "operation_id = 'x'",
        "capability_digest = (SELECT content_digest FROM capabilities
             WHERE content_digest <> capability_digest)",
        "item_id = 'x'",
        "quantity = 2",
        "reservation_id = 'x'",
    ] {
        let copy = copy_dir(dir.path());
        let mut device = open(&copy, &clock);
        batch(&device, "PRAGMA foreign_keys = OFF");
        sql(&device, &format!("UPDATE proposals SET {change}"));
        let error = device.commit_delivery(&proposal.proposal_id, vec![]);
        let error = error.unwrap_err().to_string();
        assert!(
            error.contains("not the one that was prepared"),
            "{change}: {error}"
        );
        assert!(device.list_receipts().unwrap().is_empty());
    }
}

/// [`full_device`] with an event of every kind that an ordinary use leaves, the last one a
/// rotation with its checkpoint.
fn eventful_device(clock: &FixedClock) -> (tempfile::TempDir, Device) {
    let (dir, mut device) = full_device(clock);
    let digest = device.list_capabilities().unwrap()[0]
        .content_digest
        .clone();
    let excess = foreign_receipt(
        &peer().signer(),
        &peer().key,
        &kw_kernel::Digest::parse_prefixed(&digest).unwrap(),
        &[],
        NOW,
        |draft| draft.resource.quantity = 1000,
    );
    device
        .import_receipt_bundle(&bundle(&[], &[], &[&excess]))
        .unwrap();
    assert!(device.reconcile().unwrap().report.conflicts_total > 0);
    let binding = binding_of(issuer());
    device
        .store_issuer_binding(&binding.to_canonical().unwrap().into_bytes())
        .unwrap();
    device.rotate_identity(&rotation(), &[]).unwrap();
    assert_replays(&device);
    (dir, device)
}

fn binding_of(issuer: &Identity) -> InteropKeyBinding {
    InteropKeyBinding::create(
        issuer.signer(),
        BindingRole::Issuer,
        ts(NOW),
        &WrSecretKey::generate().unwrap(),
        &issuer.key,
        &Policy::builtin(),
    )
    .unwrap()
}

/// S-10: a row that the ledger knows nothing about, in each table that replay compares.
#[test]
fn replay_reports_an_added_row_in_every_table() {
    let clock = FixedClock::new(NOW);
    let (_dir, device) = eventful_device(&clock);
    let conn = device.storage().connection();
    batch(
        &device,
        "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON",
    );
    let tables: BTreeSet<String> = kw_storage::ledger_rows(conn)
        .unwrap()
        .into_keys()
        .map(|key| key.split(' ').next().unwrap().to_owned())
        .chain(["secrets".to_owned()])
        .collect();
    assert_eq!(tables.len(), 21, "{tables:?}");
    for table in tables {
        let columns: Vec<(String, String)> = conn
            .prepare(&format!(
                "SELECT name, type FROM pragma_table_info('{table}')"
            ))
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let names: Vec<&str> = columns.iter().map(|(name, _)| name.as_str()).collect();
        // Every value differs from the one copied, so no uniqueness is violated.
        let values: Vec<String> = columns
            .iter()
            .map(|(name, kind)| match kind.as_str() {
                "INTEGER" => format!("{name} + 1000"),
                "BLOB" => name.clone(),
                _ => format!("{name} || 'x'"),
            })
            .collect();
        let row = if table == "meta" {
            "WHERE key = 'device_name'"
        } else {
            ""
        };
        batch(&device, "SAVEPOINT added");
        sql(
            &device,
            &format!(
                "INSERT INTO {table} ({}) SELECT {} FROM {table} {row} ORDER BY rowid LIMIT 1",
                names.join(", "),
                values.join(", ")
            ),
        );
        // Replay opens its own transaction, so keep the row for a moment.
        batch(&device, "RELEASE added");
        let report = device.verify_replay().unwrap();
        assert!(!report.projections_match, "{table}");
        let [only] = &report.mismatches[..] else {
            panic!("{table}: {:?}", report.mismatches);
        };
        assert!(only.starts_with(&format!("{table} ")), "{only}");
        assert!(only.ends_with("exists live but not in replay"), "{only}");
        let delete = format!("DELETE FROM {table} WHERE rowid = (SELECT max(rowid) FROM {table})");
        sql(&device, &delete);
        assert_replays(&device);
    }
}

/// An event as somebody would forge it who can compute the hash chain again.
#[derive(Clone)]
struct Forged {
    kind: String,
    payload: Json,
    at: i64,
}

/// Replace the whole ledger by an edited one with a valid hash chain.
fn rewrite(device: &Device, edit: impl FnOnce(&mut Vec<Forged>)) {
    let conn = device.storage().connection();
    let old = kw_storage::list_events(conn).unwrap();
    let mut events: Vec<Forged> = old
        .iter()
        .map(|event| Forged {
            kind: event.kind.clone(),
            payload: serde_json::from_str(&event.payload_json).unwrap(),
            at: event.created_at_unix,
        })
        .collect();
    edit(&mut events);
    sql(device, "DELETE FROM events");
    for event in events {
        let payload = event.payload.to_string();
        kw_storage::append_event(conn, &event.kind, &payload, event.at).unwrap();
    }
}

/// Give the ledger the bytes that [`rewrite`] writes, so that a later rewrite keeps the hashes of all
/// events before the changed one.
fn settle(device: &Device) {
    rewrite(device, |_| ());
    let report = device.verify_replay().unwrap();
    assert!(report.projections_match, "{:?}", report.mismatches);
}

fn position(events: &[Forged], kind: &str) -> usize {
    let found = events.iter().position(|event| event.kind == kind);
    found.unwrap_or_else(|| panic!("no event {kind}"))
}

/// The finding must be about the forged event, not about a row that differs as a consequence.
fn assert_reported(device: &Device, seq: usize, kind: &str, what: &str) {
    let report = device.verify_replay().unwrap();
    assert!(report.chain_ok);
    assert!(!report.projections_match);
    let start = format!("event {seq} ({kind}): ");
    let found = |m: &String| m.starts_with(&start) && m.contains(what);
    assert!(
        report.mismatches.iter().any(found),
        "{start}{what}: {:?}",
        report.mismatches
    );
}

/// M-04: the hash chain can be computed again, so replay does not believe what an event says about
/// itself. One member after the other says something else than the signed content beside it.
#[test]
fn replay_reports_every_event_that_contradicts_itself() {
    type Edit = fn(&mut Json, &[Forged]);
    let clock = FixedClock::new(NOW);
    let (dir, device) = eventful_device(&clock);
    drop(device);
    fn genesis(all: &[Forged]) -> &Json {
        &all[0].payload
    }
    fn more(value: &mut Json, name: &str) {
        value[name] = match &value[name] {
            Json::Number(number) => (number.as_u64().unwrap() + 1).into(),
            Json::String(text) => format!("{text}x").into(),
            Json::Bool(old) => (!old).into(),
            Json::Array(items) => {
                let mut items = items.clone();
                items.push("x".into());
                items.into()
            }
            other => panic!("{name}: {other}"),
        };
    }
    const DRAFT: &str = "does not match its draft";
    let cases: &[(&str, &str, Edit)] = &[
        ("interop_binding_stored", "itself: role", |p, all| {
            p["interop_binding"] = genesis(all)["interop_binding"].clone();
        }),
        (
            "identity_records_imported",
            "itself: newly_pinned",
            |p, _| {
                more(p, "newly_pinned");
            },
        ),
        ("identity_records_imported", "itself: state", |p, _| {
            more(p, "state")
        }),
        (
            "identity_records_imported",
            "itself: head_digest",
            |p, _| {
                more(p, "head_digest");
            },
        ),
        ("identity_rotated", "not the device's identity", |p, _| {
            p["identity_id"] = peer().id().into();
        }),
        ("identity_rotated", "itself: key", |p, _| {
            more(p, "key_epoch")
        }),
        ("identity_rotated", "itself: key", |p, _| more(p, "key_id")),
        (
            "identity_rotated",
            "a record was stored before",
            |p, all| {
                let known = genesis(all)["identity_records"][0].clone();
                p["records"].as_array_mut().unwrap().insert(0, known);
            },
        ),
        ("identity_rotated", "role of the binding", |p, _| {
            p["interop_binding"] = serde_json::to_value(binding_of(issuer())).unwrap();
        }),
        ("identity_rotated", "the binding's key", |p, all| {
            p["interop_binding"] = genesis(all)["interop_binding"].clone();
        }),
        ("capability_admitted", "itself: digest", |p, _| {
            more(p, "content_digest")
        }),
        ("capability_admitted", "itself: envelope_id", |p, _| {
            more(p, "envelope_id")
        }),
        ("delivery_prepared", "itself: executor", |p, _| {
            let draft = p["receipt_draft_json"].as_str().unwrap();
            let mut draft = ReceiptDraft::parse(draft.as_bytes()).unwrap();
            draft.signature.key_epoch += 1;
            p["receipt_draft_digest"] = draft.digest().unwrap().to_prefixed_hex().into();
            p["receipt_draft_json"] = serde_json::to_string(&draft).unwrap().into();
        }),
        ("delivery_prepared", DRAFT, |p, _| {
            more(p, "receipt_draft_digest")
        }),
        ("delivery_prepared", DRAFT, |p, _| more(p, "receipt_id")),
        ("delivery_prepared", DRAFT, |p, _| more(p, "operation_id")),
        ("delivery_prepared", DRAFT, |p, _| {
            more(p, "capability_digest")
        }),
        ("delivery_prepared", DRAFT, |p, _| more(p, "quantity")),
        ("delivery_committed", "itself: capability", |p, _| {
            more(p, "capability_digest")
        }),
        ("delivery_committed", "itself: quantity", |p, _| {
            more(p, "quantity")
        }),
        ("delivery_committed", "itself: receipt_id", |p, _| {
            more(p, "receipt_id")
        }),
        ("delivery_committed", "itself: receipt digest", |p, _| {
            more(p, "receipt_digest")
        }),
        ("delivery_committed", "itself: proposal", |p, all| {
            // A reservation that exists, of the other delivery.
            let other = all.iter().rfind(|event| event.kind == "delivery_prepared");
            p["reservation_id"] = other.unwrap().payload["reservation_id"].clone();
        }),
        ("delivery_committed", "itself: proposal", |p, _| {
            more(p, "item_id")
        }),
        ("receipt_ingested", "itself: receipt digest", |p, _| {
            more(p, "receipt_digest")
        }),
        (
            "reconciliation_completed",
            "itself: conflict_ids",
            |p, _| more(p, "conflict_ids"),
        ),
        ("reconciliation_completed", "itself: digest", |p, _| {
            more(p, "report_digest")
        }),
        ("reconciliation_completed", "itself: report", |p, _| {
            more(&mut p["report"]["capabilities"][0], "total_quantity")
        }),
        ("receipt_rejected", "itself: receipt digest", |p, _| {
            more(p, "receipt_digest")
        }),
        ("receipt_rejected", "itself: capability", |p, _| {
            more(p, "capability_digest")
        }),
        ("receipt_rejected", "itself: executor", |p, _| {
            more(p, "executor_identity_id")
        }),
        ("receipt_rejected", "itself: receipt_id", |p, _| {
            more(p, "receipt_id")
        }),
        ("receipt_rejected", "itself: quantity", |p, _| {
            more(p, "quantity")
        }),
        ("receipt_rejected", "itself: stored receipt", |p, _| {
            more(p, "stored_receipt_digest")
        }),
        ("receipt_rejected", "itself: own capability", |p, _| {
            p["own_capability_digest"] = p["capability_digest"].clone();
        }),
        ("receipt_rejected", "not to be refused for this", |p, _| {
            p["error_code"] = "KW-8009".into();
            p["stored_receipt_digest"] = Json::Null;
        }),
        ("receipt_rejected", "not to be refused for this", |p, _| {
            p["error_code"] = "KW-3004".into();
            p["stored_receipt_digest"] = Json::Null;
        }),
        ("receipt_rejected", "KW-1005", |p, _| {
            let receipt = p["canonical_json"].as_str().unwrap();
            let receipt = receipt.replace("\"quantity\":5", "\"quantity\":6");
            p["canonical_json"] = receipt.into();
            p["quantity"] = 6.into();
        }),
        ("import_items_rejected", "itself: count", |p, _| {
            more(p, "count")
        }),
        ("import_items_rejected", "itself: count", |p, _| {
            p["count"] = 0.into();
            p["receipts"] = serde_json::json!({});
        }),
    ];
    for (kind, what, edit) in cases {
        let copy = copy_dir(dir.path());
        let device = open(&copy, &clock);
        let mut seq = 0;
        rewrite(&device, |events| {
            seq = position(events, kind);
            let mut payload = events[seq].payload.clone();
            edit(&mut payload, events);
            assert_ne!(payload, events[seq].payload, "{kind}: {what}");
            events[seq].payload = payload;
        });
        assert_reported(&device, seq + 1, kind, what);
    }

    // The same payload under another name.
    let forge = |edit: &dyn Fn(&mut Vec<Forged>) -> usize, what: &str| {
        let copy = copy_dir(dir.path());
        let device = open(&copy, &clock);
        let (mut at, mut kind) = (0, String::new());
        rewrite(&device, |events| {
            at = edit(events);
            kind.clone_from(&events[at].kind);
        });
        assert_reported(&device, at + 1, &kind, what);
    };
    forge(
        &|events| {
            let at = position(events, "identity_rotated");
            events[at].kind = "identity_recovered".to_owned();
            at
        },
        "type of the record",
    );
    forge(
        &|events| {
            let mut unknown = events[1].clone();
            unknown.kind = "something_else".to_owned();
            events.push(unknown);
            events.len() - 1
        },
        "unknown kind of event",
    );
    // One delivery counted twice.
    forge(
        &|events| {
            let at = position(events, "delivery_committed");
            let again = events[at].clone();
            events.insert(at + 1, again);
            at + 1
        },
        "itself: proposal",
    );
    // A capability accepted after its suite was forbidden.
    forge(
        &|events| {
            let mut tightened = events[position(events, "crypto_policy_tightened")].clone();
            tightened.payload["tightening"]["suite"] = SUITE.id().into();
            let at = position(events, "capability_admitted");
            events.insert(at, tightened);
            at + 1
        },
        "KW-8002",
    );
    // A refusal recorded twice, and one of a receipt that was accepted before.
    forge(
        &|events| {
            let at = position(events, "receipt_rejected");
            let again = events[at].clone();
            events.insert(at + 1, again);
            at + 1
        },
        "UNIQUE constraint failed: refused_receipts",
    );
    forge(
        &|events| {
            let accepted = events[position(events, "receipt_ingested")].payload.clone();
            let at = position(events, "receipt_rejected");
            let payload = &mut events[at].payload;
            payload["canonical_json"] = accepted["canonical_json"].clone();
            payload["receipt_digest"] = accepted["receipt_digest"].clone();
            payload["stored_receipt_digest"] = accepted["receipt_digest"].clone();
            payload["quantity"] = 1.into();
            at
        },
        "itself: the receipt was accepted before",
    );
    // A reconciliation that hides the reused id, or invents a refused receipt. The digests are
    // right, as from somebody who can compute them.
    let invented = kw_settlement::RefusedReceipts {
        reused: vec![],
        unaccepted: vec![kw_kernel::UnacceptedReceipt {
            receipt_digest: "sha256:x".to_owned(),
            capability_digest: "sha256:y".to_owned(),
            executor_identity_id: peer().id().to_owned(),
            receipt_id: "z".to_owned(),
            quantity: 1,
            codes: vec!["KW-8009".to_owned()],
        }],
    };
    for refused in [Default::default(), invented] {
        forge(
            &|events| {
                let at = position(events, "reconciliation_completed");
                let report = kw_settlement::reconcile(&[], &[], &refused, events[at].at);
                let payload = &mut events[at].payload;
                payload["report_digest"] = report.digest.clone().into();
                payload["report"] = serde_json::to_value(report).unwrap();
                payload["conflict_ids"] = serde_json::json!([]);
                at
            },
            "itself: the refused receipts in the report",
        );
    }
    // The own receipt with a witness whose key this device never had.
    forge(
        &|events| {
            let id = witness1().id();
            events.retain(|event| {
                event.payload["identity_id"] != id
                    || !["identity_records_imported", "peer_added"].contains(&&*event.kind)
            });
            position(events, "delivery_committed")
        },
        "KW-1006",
    );
}

/// The number and digest of the unaccepted receipts, each on its own: conflicts and everything else
/// in the forged report are right.
#[test]
fn replay_reports_a_reconciliation_that_hides_an_unaccepted_receipt() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = station(0, &clock);
    let envelope = capability(|_| {});
    admit(&mut device, &envelope);
    // A witness is no executor.
    let digest = envelope.content_digest().unwrap();
    let (signer, key) = (witness1().signer(), &witness1().key);
    let refused = foreign_receipt(&signer, key, &digest, &[], NOW, |_| {});
    let report = device
        .import_receipt_bundle(&bundle(&[], &[], &[&refused]))
        .unwrap();
    assert_eq!(report.issues[0].code, "KW-1207");
    let summary = device.reconcile().unwrap();
    assert_eq!(summary.report.conflicts_total, 0);
    let listed = summary.unaccepted_receipts;
    assert_eq!(listed.len(), 1);
    settle(&device);
    drop(device);

    let report_of = |unaccepted: &[kw_kernel::UnacceptedReceipt]| {
        let refused = kw_settlement::RefusedReceipts {
            reused: vec![],
            unaccepted: unaccepted.to_vec(),
        };
        kw_settlement::reconcile(&[], &[], &refused, NOW)
    };
    let forge = |report: kw_kernel::ReconciliationReport| {
        assert!(report.is_consistent());
        let copy = copy_dir(dir.path());
        let device = open(&copy, &clock);
        // Row and event agree about it.
        let text = serde_json::to_string(&report).unwrap();
        let row = "UPDATE reconciliation_runs SET digest = ?1, report_json = ?2";
        let conn = device.storage().connection();
        assert_eq!(conn.execute(row, [&report.digest, &text]).unwrap(), 1);
        rewrite(&device, |events| {
            let payload = &mut events.last_mut().unwrap().payload;
            payload["report_digest"] = report.digest.clone().into();
            payload["report"] = serde_json::to_value(&report).unwrap();
        });
        (copy, device)
    };
    // The way to forge changes nothing by itself.
    let (_copy, device) = forge(report_of(&listed));
    assert_replays(&device);

    let mut changed = listed.clone();
    changed[0].quantity += 1;
    let mut miscounted = report_of(&listed);
    miscounted.unaccepted_count = 0;
    let fields = [
        "kw-reconciliation-report-v2",
        &NOW.to_string(),
        "0",
        "0",
        "0",
        &miscounted.unaccepted_digest,
    ];
    let mut bytes = Vec::new();
    for field in fields {
        bytes.extend((field.len() as u64).to_le_bytes());
        bytes.extend(field.as_bytes());
    }
    miscounted.digest = kw_kernel::Digest::of_bytes(&bytes).to_prefixed_hex();
    for report in [report_of(&[]), report_of(&changed), miscounted] {
        let (_copy, device) = forge(report);
        let last = event_count(&device) as usize;
        let what = "the refused receipts in the report";
        assert_reported(&device, last, "reconciliation_completed", what);
    }
}

/// Only a quarantine that is lifted changes a status without a reconciliation, and a delivery needs
/// a capability that is admitted and was not used elsewhere.
#[test]
fn replay_reports_a_status_that_no_rule_gives() {
    let clock = FixedClock::new(NOW);
    let (dir, mut device) = bare_device(0, &clock);
    trust_issuer(&mut device);
    let envelope = capability(|_| {});
    device.import_capability(&json(&envelope)).unwrap();
    let digest = envelope.content_digest().unwrap().to_prefixed_hex();
    let stock = |device: &mut Device| {
        device
            .register_stock("food-1", "FOOD", "RATION", 20)
            .unwrap();
    };
    drop(device);
    let copy = || {
        let copy = copy_dir(dir.path());
        let device = open(&copy, &clock);
        (copy, device)
    };
    let (_other, mut other) = copy();
    other.record_time_anchor("a", NOW, 0).unwrap();
    assert_eq!(other.reevaluate_quarantined().unwrap().len(), 1);
    stock(&mut other);
    deliver(&mut other, &digest, 1, &[]);
    assert_replays(&other);
    let last = |device: &Device| event_count(device) as usize;

    let (_a, mut quarantined) = copy();
    stock(&mut quarantined);
    graft(&quarantined, &other, 2, str::to_owned);
    let prepared = last(&quarantined) - 1;
    let what = "the capability was QUARANTINED";
    assert_reported(&quarantined, prepared, "delivery_prepared", what);

    let (_b, mut used) = copy();
    used.record_time_anchor("a", NOW, 0).unwrap();
    used.reevaluate_quarantined().unwrap();
    stock(&mut used);
    // `other` has the same identity, so this is its own signature without a delivery here.
    let elsewhere = exported(&other);
    let report = used.import_receipt_bundle(elsewhere.as_bytes()).unwrap();
    assert_eq!(report.receipts_rejected, 1);
    let recorded = events(&used, "receipt_rejected").pop().unwrap();
    assert_eq!(recorded["own_capability_digest"], digest);
    assert_replays(&used);
    graft(&used, &other, 2, str::to_owned);
    let what = "the capability was used outside this ledger";
    assert_reported(&used, last(&used) - 1, "delivery_prepared", what);

    // The events of `other` in short, with one more or another status change.
    let change = |device: &Device, status: &str| {
        let change = serde_json::json!({
            "content_digest": digest, "status": status, "accepted_at_unix": null,
            "reason_code": null, "detail": "",
        });
        let conn = device.storage().connection();
        let kind = "capability_status_changed";
        kw_storage::append_event(conn, kind, &change.to_string(), NOW).unwrap();
        assert_reported(
            device,
            last(device),
            kind,
            "only a quarantine that is lifted",
        );
    };
    // Its authority is SUSPENDED without a time anchor.
    let (_c, suspended) = copy();
    change(&suspended, "ADMITTED");
    let (_d, mut active) = copy();
    active.record_time_anchor("a", NOW, 0).unwrap();
    change(&active, "RECONCILED_PENDING_AUTHORITY");
    let (_e, mut admitted) = copy();
    admitted.record_time_anchor("a", NOW, 0).unwrap();
    admitted.reevaluate_quarantined().unwrap();
    change(&admitted, "ADMITTED");
}

/// The signatures of checkpoints and of issuers' bindings are verified, not only compared: here
/// ledger and row have the same bad one.
#[test]
fn replay_verifies_checkpoints_and_bindings() {
    let clock = FixedClock::new(NOW);
    let bad = |value: &str| {
        let first = if value.starts_with('A') { "B" } else { "A" };
        format!("{first}{}", &value[1..])
    };
    let break_last = |device: &Device, kind: &str, table: &str, value: &str| {
        let row = format!("UPDATE {table} SET canonical_json = replace(canonical_json, ?1, ?2)");
        let conn = device.storage().connection();
        assert!(conn.execute(&row, [value, &bad(value)]).unwrap() > 0);
        rewrite(device, |events| {
            let last = events.last_mut().unwrap();
            assert_eq!(last.kind, kind);
            let text = last.payload.to_string().replace(value, &bad(value));
            last.payload = serde_json::from_str(&text).unwrap();
        });
        assert_reported(device, event_count(device) as usize, kind, "KW-1005");
    };
    let (_a, mut device) = station(0, &clock);
    settle(&device);
    let text = device.create_checkpoint().unwrap();
    let checkpoint = LedgerCheckpoint::parse(text.as_bytes()).unwrap();
    let kind = "ledger_checkpoint_created";
    break_last(
        &device,
        kind,
        "ledger_checkpoints",
        &checkpoint.signature.value,
    );

    let (_b, mut device) = station(0, &clock);
    let binding = binding_of(issuer());
    device
        .store_issuer_binding(&binding.to_canonical().unwrap().into_bytes())
        .unwrap();
    let kind = "interop_binding_stored";
    break_last(&device, kind, "interop_bindings", &binding.signature.value);
}

/// A checkpoint with a good signature that covers something else than the events before it.
#[test]
fn replay_reports_a_checkpoint_of_other_events() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    settle(&device);
    let text = device.create_checkpoint().unwrap();
    let good = LedgerCheckpoint::parse(text.as_bytes()).unwrap();
    settle(&device);
    let own = own_key(&device);
    let other = kw_kernel::Digest::of_bytes(b"other");
    for (first, seq, head) in [
        (other, good.seq, good.head_hash),
        (good.first_event_hash, good.seq - 1, good.head_hash),
        (good.first_event_hash, good.seq, other),
    ] {
        // Signed by the device itself, so that nothing but the content is wrong.
        let (signer, key) = (device.key_ref().clone(), &own);
        let policy = Policy::builtin();
        let forged = LedgerCheckpoint::create(signer, first, seq, head, ts(NOW), key, &policy);
        let forged = serde_json::to_value(forged.unwrap()).unwrap();
        rewrite(&device, |events| {
            events.last_mut().unwrap().payload["checkpoint"] = forged;
        });
        let last = event_count(&device) as usize;
        let what = "covers other events";
        assert_reported(&device, last, "ledger_checkpoint_created", what);
    }
}

/// The signing key of a device made from template 0, out of its keystore.
fn own_key(device: &Device) -> kw_crypto::SecretKey {
    let dir = device_dir(0);
    let (storage, keystore) = kw_storage::open_device(dir.path()).unwrap();
    let purposes = kw_contract::OPERATIONAL_PURPOSES;
    let (conn, signer) = (storage.connection(), device.key_ref());
    kw_storage::open_signing_secret(conn, &keystore, "device-key", signer, &purposes).unwrap()
}

/// Ruling R7: everything in it is true and the signature is good, but it is somebody else's. The
/// device never signed that its ledger is this one.
#[test]
fn replay_reports_a_checkpoint_of_another_identity() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    settle(&device);
    let text = device.create_checkpoint().unwrap();
    let good = LedgerCheckpoint::parse(text.as_bytes()).unwrap();
    let forged = LedgerCheckpoint::create(
        witness1().signer(),
        good.first_event_hash,
        good.seq,
        good.head_hash,
        ts(NOW),
        &witness1().key,
        &Policy::builtin(),
    )
    .unwrap();
    // Row and event agree about it.
    let conn = device.storage().connection();
    let row = "UPDATE ledger_checkpoints SET canonical_json = ?1, key_epoch = ?2, key_id = ?3
                   WHERE event_seq = (SELECT max(event_seq) FROM ledger_checkpoints)";
    let signer = &forged.signature.signer;
    let values = (
        forged.to_canonical().unwrap(),
        signer.key_epoch,
        signer.key_id.to_string(),
    );
    assert_eq!(conn.execute(row, values).unwrap(), 1);
    let forged = serde_json::to_value(forged).unwrap();
    rewrite(&device, |events| {
        events.last_mut().unwrap().payload["checkpoint"] = forged;
    });
    let last = event_count(&device) as usize;
    let what = "KW-4006: the checkpoint is not signed with the key this device had then";
    assert_reported(&device, last, "ledger_checkpoint_created", what);
}

/// Ruling R7: the own identity is not enough, it has to be the key in force at that event. The
/// retired key is deleted here, but whoever copied it could sign.
#[test]
fn replay_reports_a_checkpoint_by_a_replaced_key_of_the_device() {
    let clock = FixedClock::new(NOW);
    let (_dir, mut device) = station(0, &clock);
    let (old_signer, old_key) = (device.key_ref().clone(), own_key(&device));
    device.rotate_identity(&rotation(), &[]).unwrap();
    let text = device.create_checkpoint().unwrap();
    let good = LedgerCheckpoint::parse(text.as_bytes()).unwrap();
    assert_ne!(good.signature.signer, old_signer);
    assert_eq!(
        good.signature.signer.identity_id, old_signer.identity_id,
        "the same identity"
    );
    let forged = LedgerCheckpoint::create(
        old_signer.clone(),
        good.first_event_hash,
        good.seq,
        good.head_hash,
        ts(NOW),
        &old_key,
        &Policy::builtin(),
    )
    .unwrap();
    // Row and event agree about it.
    let conn = device.storage().connection();
    let row = "UPDATE ledger_checkpoints SET canonical_json = ?1, key_epoch = ?2, key_id = ?3
                   WHERE event_seq = (SELECT max(event_seq) FROM ledger_checkpoints)";
    let values = (
        forged.to_canonical().unwrap(),
        old_signer.key_epoch,
        old_signer.key_id.to_string(),
    );
    assert_eq!(conn.execute(row, values).unwrap(), 1);
    // The events before stay as they are, so the checkpoint of the rotation stays true.
    let kind = "ledger_checkpoint_created";
    let mut payload = events(&device, kind).pop().unwrap();
    payload["checkpoint"] = serde_json::to_value(forged).unwrap();
    sql(
        &device,
        "DELETE FROM events WHERE seq = (SELECT max(seq) FROM events)",
    );
    kw_storage::append_event(conn, kind, &payload.to_string(), NOW).unwrap();
    let last = event_count(&device) as usize;
    let what = "KW-4006: the checkpoint is not signed with the key this device had then";
    assert_reported(&device, last, kind, what);
}
