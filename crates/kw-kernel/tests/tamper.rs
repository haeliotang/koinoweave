// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! S-10, IDS-13, M-04: the projections are a cache of the ledger, and replay says so when
//! somebody has changed one.

mod common;

use common::*;
use kw_crypto::{Purpose, Suite, Tightening};
use kw_kernel::{Device, FixedClock, PeerRole};
use rusqlite::types::Value;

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
    (dir, device)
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
    assert_eq!(tables.len(), 20);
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
                Value::Integer(number) if ["event_seq", "anchor_id"].contains(&&*column) => {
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
