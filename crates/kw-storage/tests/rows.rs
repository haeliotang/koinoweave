// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Typed rows. The identities are the shared fixtures of generation 0.2.

use kw_contract::{IdentityChain, IdentityId, IdentityRecordsFile, no_other_identities};
use kw_crypto::{Policy, Purpose, Status, Suite, Tightening};
use kw_storage::*;
use rusqlite::Connection;
use std::collections::BTreeSet;

fn storage() -> Storage {
    Storage::open_in_memory().unwrap()
}

fn fixture(name: &str) -> IdentityChain {
    let path = format!(
        "{}/../../fixtures/contract-0.2/identities/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let file = IdentityRecordsFile::parse(&std::fs::read(path).unwrap()).unwrap();
    let mut chain = IdentityChain::new(IdentityId::parse(file.identity_id.as_str()).unwrap());
    let report = chain
        .import(&file.records, &Policy::builtin(), &no_other_identities)
        .unwrap();
    assert!(report.issues.is_empty(), "{name}: {:?}", report.issues);
    chain
}

fn store(conn: &Connection, chain: &IdentityChain, is_local: bool) -> String {
    let state = chain.state().unwrap();
    let row = IdentityRow::new(chain.identity_id(), is_local, &state, 5);
    insert_identity(conn, &row).unwrap();
    for record in chain.records() {
        insert_identity_record(conn, record, 5).unwrap();
    }
    row.identity_id
}

/// The list a read-only open requires must follow the schema.
#[test]
fn required_tables_match_the_schema() {
    let storage = storage();
    let conn = storage.connection();
    let mut statement = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let actual: BTreeSet<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let source = include_str!("../src/schema.rs");
    let list = &source[..source.find("];").unwrap()];
    let required: BTreeSet<String> = list
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
        .map(str::to_owned)
        .collect();
    assert_eq!(actual, required);
    let counts = table_counts(conn).unwrap();
    assert_eq!(counts.get("events"), Some(&0));
    assert!(counts.keys().all(|table| actual.contains(table)));
}

#[test]
fn meta_values_can_be_set_again() {
    let storage = storage();
    let conn = storage.connection();
    assert_eq!(meta_get(conn, "device_name").unwrap(), None);
    meta_set(conn, "device_name", "a").unwrap();
    meta_set(conn, "device_name", "b").unwrap();
    assert_eq!(meta_require(conn, "device_name").unwrap(), "b");
    assert_eq!(meta_require(conn, "none").unwrap_err().code(), "KW-4002");
}

/// Replaces `event_chain_persists_and_is_idempotent`: an event is never dropped (IDS-10).
#[test]
fn every_append_is_an_event_and_the_chain_verifies() {
    let mut storage = storage();
    storage
        .transaction::<_, StorageError, _>(|conn| {
            append_event(conn, "device_initialized", r#"{"device":"a"}"#, 100)?;
            append_event(conn, "time_anchor", r#"{"t":1}"#, 101)?;
            append_event(conn, "time_anchor", r#"{"t":1}"#, 101)?;
            Ok(())
        })
        .unwrap();
    let conn = storage.connection();
    let events = list_events(conn).unwrap();
    assert_eq!(event_count(conn).unwrap(), 3);
    assert_eq!(events[2].seq, 3);
    assert_eq!(events[2].prev_hash, events[1].hash);
    assert_ne!(events[2].event_id, events[1].event_id);
    verify_event_chain(conn).unwrap();
    assert_eq!(
        event_hash_at(conn, 2).unwrap().as_ref(),
        Some(&events[1].hash)
    );
    assert_eq!(event_hash_at(conn, 4).unwrap(), None);
    assert_eq!(event_hash_at(conn, u64::MAX).unwrap(), None);

    conn.execute("UPDATE events SET payload_json = '{}' WHERE seq = 1", [])
        .unwrap();
    assert_eq!(verify_event_chain(conn).unwrap_err().code(), "KW-4005");
}

/// Two writers that saw the same head cannot both append.
#[test]
fn an_event_never_replaces_another_one() {
    let storage = storage();
    let conn = storage.connection();
    let event = append_event(conn, "k", "{}", 1).unwrap();
    let error = conn
        .execute(
            "INSERT INTO events(seq, event_id, prev_hash, kind, payload_json, created_at_unix, hash)
             VALUES (2, ?1, 'p', 'k', '{}', 1, 'h')",
            [&event.event_id],
        )
        .unwrap_err();
    assert!(error.to_string().contains("UNIQUE"), "{error}");
}

#[test]
fn a_failed_transaction_changes_nothing() {
    let mut storage = storage();
    let result: Result<(), StorageError> = storage.immediate_transaction(|conn| {
        meta_set(conn, "probe", "yes")?;
        append_event(conn, "probe", "{}", 1)?;
        Err(StorageError::Schema("intentional".to_owned()))
    });
    assert!(result.is_err());
    assert_eq!(meta_get(storage.connection(), "probe").unwrap(), None);
    assert_eq!(event_count(storage.connection()).unwrap(), 0);
}

#[test]
fn identities_are_rebuilt_from_their_records() {
    let storage = storage();
    let conn = storage.connection();
    for name in ["issuer-a", "rotated", "forked", "strong"] {
        let chain = fixture(name);
        let id = store(conn, &chain, name == "rotated");
        let loaded = load_identity_chain(conn, chain.identity_id()).unwrap();
        assert_eq!(loaded, chain, "{name}");

        let row = get_identity(conn, &id).unwrap().unwrap();
        let state = chain.state().unwrap();
        assert_eq!(row.state, state.status.as_str(), "{name}");
        let current = state.current_key();
        assert_eq!(row.current_key_epoch, current.map(|key| key.epoch));
        // Nothing is stored twice.
        assert!(insert_identity(conn, &row).is_err());
        assert!(insert_identity_record(conn, chain.records()[0], 6).is_err());
    }
    let local = local_identity(conn).unwrap();
    assert_eq!(local.identity_id, fixture("rotated").identity_id().as_str());
    assert_eq!(local.current_key_epoch, Some(1));
    assert_eq!(list_identities(conn).unwrap().len(), 4);

    // A device has one identity of its own.
    let second = fixture("device-e");
    let row = IdentityRow::new(second.identity_id(), true, &second.state().unwrap(), 5);
    assert!(insert_identity(conn, &row).is_err());

    let unknown = IdentityId::parse(&format!("kwi2-{}", "0".repeat(64))).unwrap();
    assert!(load_identity_chain(conn, &unknown).unwrap().is_empty());
}

#[test]
fn an_update_stores_the_new_state() {
    let storage = storage();
    let conn = storage.connection();
    let full = fixture("rotated");
    let genesis = full.records()[0].record().to_value().unwrap();
    let mut chain = IdentityChain::load(full.identity_id().clone(), &[genesis]).unwrap();
    let id = store(conn, &chain, false);
    let before = get_identity(conn, &id).unwrap().unwrap();
    assert_eq!(before.current_key_epoch, Some(0));

    let rotate = full.records()[1].record().to_value().unwrap();
    let report = chain
        .import(&[rotate], &Policy::builtin(), &no_other_identities)
        .unwrap();
    for digest in &report.added {
        insert_identity_record(conn, chain.record(digest).unwrap(), 6).unwrap();
    }
    update_identity_state(conn, chain.identity_id(), &chain.state().unwrap()).unwrap();
    let after = get_identity(conn, &id).unwrap().unwrap();
    assert_eq!(after.current_key_epoch, Some(1));
    assert_eq!(after.pinned_at_unix, before.pinned_at_unix);
    assert_eq!(
        load_identity_chain(conn, chain.identity_id()).unwrap(),
        full
    );

    let absent = fixture("device-f");
    let error =
        update_identity_state(conn, absent.identity_id(), &absent.state().unwrap()).unwrap_err();
    assert_eq!(error.code(), "KW-4002");
}

#[test]
fn a_changed_stored_record_is_detected() {
    let storage = storage();
    let conn = storage.connection();
    let chain = fixture("issuer-a");
    store(conn, &chain, false);
    let changed = conn
        .execute(
            "UPDATE identity_records
             SET canonical_json = replace(canonical_json, 'capability-issue', 'receipt-execute')",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let error = load_identity_chain(conn, chain.identity_id()).unwrap_err();
    assert_eq!(error.code(), "KW-4002");
}

/// Every key and key half of an identity is found for another identity, and only for another.
#[test]
fn keys_of_other_identities_are_found_by_their_parts() {
    let storage = storage();
    let conn = storage.connection();
    let (a, b) = (fixture("issuer-a"), fixture("issuer-b"));
    store(conn, &a, false);
    let genesis = a.records()[0];
    assert_eq!(genesis.new_keys().count(), 2);
    for key in genesis.new_keys() {
        assert!(key_belongs_to_another_identity(conn, b.identity_id(), key).unwrap());
        assert!(!key_belongs_to_another_identity(conn, a.identity_id(), key).unwrap());
    }
    for key in b.records()[0].new_keys() {
        assert!(!key_belongs_to_another_identity(conn, a.identity_id(), key).unwrap());
    }
    // One shared half is enough. The columns are changed because no valid pair of fixtures
    // shares a half.
    let theirs = b.records()[0].key().unwrap();
    for (column, half) in [
        ("component_1", 0),
        ("component_2", 1),
        ("component_1", 1),
        ("recovery_component", 0),
    ] {
        let digest = &theirs.component_digests()[half];
        conn.execute(&format!("UPDATE identity_keys SET {column} = ?1"), [digest])
            .unwrap();
        assert!(key_belongs_to_another_identity(conn, b.identity_id(), theirs).unwrap());
        conn.execute(&format!("UPDATE identity_keys SET {column} = 'x'"), [])
            .unwrap();
        assert!(!key_belongs_to_another_identity(conn, b.identity_id(), theirs).unwrap());
    }
}

fn trust(identity_id: &str) -> TrustIssuerRow {
    TrustIssuerRow {
        identity_id: identity_id.to_owned(),
        label: "Issuer".to_owned(),
        accepted_policy_digests: vec![format!("sha256:{}", "a".repeat(64))],
        accepted_assurance: vec!["POST_QUANTUM".to_owned()],
        valid_from_unix: None,
        valid_until_unix: Some(99),
        revoked_at_unix: None,
        revoke_reason: None,
        added_at_unix: 10,
    }
}

/// S-02: revocation has a writer, is final, and a second insert cannot undo it.
#[test]
fn trust_is_inserted_once_and_revoked_once() {
    let storage = storage();
    let conn = storage.connection();
    assert!(insert_trust_issuer(conn, &trust("kwi2-x")).is_err());
    let id = store(conn, &fixture("issuer-a"), false);
    let row = trust(&id);
    insert_trust_issuer(conn, &row).unwrap();
    assert_eq!(get_trust_issuer(conn, &id).unwrap(), Some(row.clone()));

    assert!(revoke_trust_issuer(conn, &id, 20, "lost").unwrap());
    assert!(!revoke_trust_issuer(conn, &id, 30, "again").unwrap());
    assert!(!revoke_trust_issuer(conn, "kwi2-x", 30, "none").unwrap());
    assert!(insert_trust_issuer(conn, &row).is_err());
    let rows = list_trust_issuers(conn).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].revoked_at_unix, Some(20));
    assert_eq!(rows[0].revoke_reason.as_deref(), Some("lost"));

    // A damaged list is an error, not an empty one.
    conn.execute("UPDATE trust_issuers SET accepted_assurance = '['", [])
        .unwrap();
    assert!(get_trust_issuer(conn, &id).is_err());
}

#[test]
fn peer_roles_are_inserted_once_and_revoked_once() {
    let storage = storage();
    let conn = storage.connection();
    let id = store(conn, &fixture("device-e"), false);
    let role = |role| PeerRoleRow {
        identity_id: id.clone(),
        role,
        revoked_at_unix: None,
        revoke_reason: None,
        added_at_unix: 7,
    };
    assert!(insert_peer_role(conn, &role(PeerRole::Witness)).is_err());
    let peer = PeerRow {
        identity_id: id.clone(),
        label: "station B".to_owned(),
        revoked_at_unix: None,
        revoke_reason: None,
        added_at_unix: 7,
    };
    insert_peer(conn, &peer).unwrap();
    assert!(insert_peer(conn, &peer).is_err());
    insert_peer_role(conn, &role(PeerRole::Witness)).unwrap();
    assert!(peer_has_role(conn, &id, PeerRole::Witness).unwrap());
    assert!(!peer_has_role(conn, &id, PeerRole::Executor).unwrap());
    insert_peer_role(conn, &role(PeerRole::Executor)).unwrap();

    assert!(revoke_peer_role(conn, &id, PeerRole::Witness, 8, "moved").unwrap());
    assert!(!revoke_peer_role(conn, &id, PeerRole::Witness, 9, "again").unwrap());
    assert!(insert_peer_role(conn, &role(PeerRole::Witness)).is_err());
    assert!(!peer_has_role(conn, &id, PeerRole::Witness).unwrap());
    assert!(peer_has_role(conn, &id, PeerRole::Executor).unwrap());

    assert!(revoke_peer(conn, &id, 10, "gone").unwrap());
    assert!(!revoke_peer(conn, &id, 11, "again").unwrap());
    assert!(!peer_has_role(conn, &id, PeerRole::Executor).unwrap());
    assert_eq!(
        get_peer(conn, &id).unwrap(),
        list_peers(conn).unwrap().pop()
    );
    assert_eq!(list_peer_roles(conn, Some(&id)).unwrap().len(), 2);
    assert_eq!(list_peer_roles(conn, None).unwrap().len(), 2);
    assert!(list_peer_roles(conn, Some("x")).unwrap().is_empty());
}

#[test]
fn tightenings_make_the_effective_policy() {
    let storage = storage();
    let conn = storage.connection();
    assert_eq!(effective_policy(conn).unwrap(), Policy::builtin());
    let rows = [
        TighteningRow {
            event_seq: 9,
            tightening: Tightening::forbid(Suite::MlDsa65Ed25519, None),
            created_at_unix: 1,
        },
        TighteningRow {
            event_seq: 4,
            tightening: Tightening {
                suite: Suite::MlDsa87EcdsaP384,
                purpose: Some(Purpose::CapabilityIssue),
                status: Status::HistoryOnly,
            },
            created_at_unix: 1,
        },
    ];
    for row in &rows {
        insert_tightening(conn, row).unwrap();
        assert!(insert_tightening(conn, row).is_err());
    }
    let listed = list_tightenings(conn).unwrap();
    assert_eq!(listed, [rows[1].clone(), rows[0].clone()]);
    let policy = effective_policy(conn).unwrap();
    assert_eq!(
        policy.status(Suite::MlDsa65Ed25519, Purpose::ReceiptExecute),
        Status::Forbidden
    );
    assert_eq!(
        policy.status(Suite::MlDsa87EcdsaP384, Purpose::CapabilityIssue),
        Status::HistoryOnly
    );
    // An unreadable row fails instead of loosening the policy.
    conn.execute(
        "UPDATE crypto_policy_tightening SET purpose = 'x' WHERE event_seq = 4",
        [],
    )
    .unwrap();
    assert!(effective_policy(conn).is_err());
}

#[test]
fn checkpoints_and_bindings_are_insert_only() {
    let storage = storage();
    let conn = storage.connection();
    let checkpoint = LedgerCheckpointRow {
        event_seq: 4,
        covered_seq: 3,
        head_hash: "sha256:x".to_owned(),
        key_epoch: 1,
        key_id: "kwk2-x".to_owned(),
        canonical_json: "{}".to_owned(),
        created_at_unix: 5,
    };
    insert_ledger_checkpoint(conn, &checkpoint).unwrap();
    assert!(insert_ledger_checkpoint(conn, &checkpoint).is_err());
    assert_eq!(list_ledger_checkpoints(conn).unwrap(), [checkpoint]);

    let id = store(conn, &fixture("issuer-a"), false);
    let binding = |key_epoch| InteropBindingRow {
        identity_id: id.clone(),
        role: "issuer".to_owned(),
        wr_key_id: "ed25519:aa".to_owned(),
        key_epoch,
        canonical_json: "{}".to_owned(),
        stored_at_unix: 5,
    };
    insert_interop_binding(conn, &binding(1)).unwrap();
    insert_interop_binding(conn, &binding(0)).unwrap();
    assert!(insert_interop_binding(conn, &binding(0)).is_err());
    assert_eq!(
        list_interop_bindings(conn, &id).unwrap(),
        [binding(0), binding(1)]
    );
    assert_eq!(wr_key_owner(conn, "ed25519:aa").unwrap(), Some(id));
    assert_eq!(wr_key_owner(conn, "ed25519:bb").unwrap(), None);
}

fn capability() -> CapabilityRow {
    CapabilityRow {
        envelope_id: "e".to_owned(),
        content_digest: "sha256:c".to_owned(),
        issuer_id: "kwi2-i".to_owned(),
        key_epoch: 65_536,
        key_id: "kwk2-k".to_owned(),
        suite: "s".to_owned(),
        assurance: "POST_QUANTUM".to_owned(),
        policy_digest: "sha256:p".to_owned(),
        protocol_version: "0.2.0".to_owned(),
        action: "RELEASE_RESOURCE".to_owned(),
        resource_class: "FOOD".to_owned(),
        unit: "RATION".to_owned(),
        maximum_quantity: 1_000_000_000,
        maximum_offline_uses: 3,
        minimum_witnesses: 2,
        allow_pending_review: true,
        time_policy: "STRICT".to_owned(),
        not_before_unix: -1,
        expires_at_unix: 2,
        status: "QUARANTINED".to_owned(),
        authority_state: AuthorityState::Active,
        canonical_json: "{}".to_owned(),
        imported_at_unix: 4,
        accepted_at_unix: None,
        local_uses: 1,
        local_executed_quantity: 6,
        conflict_flag: true,
    }
}

#[test]
fn capability_authority_and_status_are_independent() {
    let storage = storage();
    let conn = storage.connection();
    let row = capability();
    insert_capability(conn, &row).unwrap();
    assert!(insert_capability(conn, &row).is_err());
    let get = || get_capability_by_digest(conn, "sha256:c").unwrap().unwrap();
    assert_eq!(get(), row);
    assert_eq!(list_capabilities(conn).unwrap(), std::slice::from_ref(&row));
    assert_eq!(
        get_capability_by_envelope_id(conn, "kwi2-i", "e").unwrap(),
        Some(row.clone())
    );
    // Another issuer may use the same id; the same issuer may not.
    let mut other = CapabilityRow {
        content_digest: "sha256:d".to_owned(),
        ..row.clone()
    };
    assert!(insert_capability(conn, &other).is_err());
    other.issuer_id = "kwi2-j".to_owned();
    let find = |issuer| get_capability_by_envelope_id(conn, issuer, "e").unwrap();
    assert_eq!(find("kwi2-j"), None);
    insert_capability(conn, &other).unwrap();
    assert_eq!(find("kwi2-j"), Some(other));
    assert_eq!(find("kwi2-i"), Some(row.clone()));

    let set = |state| update_capability_authority(conn, "sha256:c", state).unwrap();
    assert!(set(AuthorityState::Suspended));
    assert!(!set(AuthorityState::Suspended));
    assert!(set(AuthorityState::Active));
    assert_eq!(get().status, "QUARANTINED");
    update_capability_status(conn, "sha256:c", "ADMITTED").unwrap();
    assert_eq!(get().authority_state, AuthorityState::Active);
    // REVOKED is final.
    assert!(set(AuthorityState::Revoked));
    for state in [AuthorityState::Active, AuthorityState::Suspended] {
        assert!(!set(state));
        assert_eq!(get().authority_state, AuthorityState::Revoked);
    }
    assert!(update_capability_authority(conn, "none", AuthorityState::Active).is_err());

    // The first acceptance stays the first.
    assert!(mark_capability_accepted(conn, "sha256:c", 50).unwrap());
    assert!(!mark_capability_accepted(conn, "sha256:c", 60).unwrap());
    assert_eq!(get().accepted_at_unix, Some(50));
}

#[test]
fn a_receipt_is_a_duplicate_only_by_digest() {
    let storage = storage();
    let conn = storage.connection();
    let row = ReceiptRow {
        receipt_id: "r".to_owned(),
        receipt_digest: "sha256:1".to_owned(),
        capability_digest: "sha256:c".to_owned(),
        operation_id: "o".to_owned(),
        quantity: 2,
        resource_class: "FOOD".to_owned(),
        unit: "RATION".to_owned(),
        executor_identity_id: "kwi2-e".to_owned(),
        executor_key_epoch: 1,
        executor_key_id: "kwk2-e".to_owned(),
        signed_at_unix: 12,
        executed_at_unix: 11,
        time_confidence: "DEGRADED".to_owned(),
        execution_status: "LOCALLY_COMPLETED".to_owned(),
        witness_count: 2,
        verified_witness_count: 1,
        canonical_json: "{}".to_owned(),
        origin: "IMPORTED".to_owned(),
        received_at_unix: 13,
    };
    assert!(insert_receipt(conn, &row).unwrap());
    assert!(!insert_receipt(conn, &row).unwrap());
    // Same id, other content: an error, not silently a duplicate.
    let other = ReceiptRow {
        receipt_digest: "sha256:2".to_owned(),
        ..row.clone()
    };
    assert!(insert_receipt(conn, &other).is_err());
    assert_eq!(list_receipts(conn).unwrap(), std::slice::from_ref(&row));
    let find = |executor| get_receipt_by_id(conn, executor, "r").unwrap();
    assert_eq!(find("kwi2-e"), Some(row.clone()));
    assert_eq!(
        find_receipts_by_operation(conn, "sha256:c", "o").unwrap(),
        std::slice::from_ref(&row)
    );
    // The number belongs to its executor: another one may use the same.
    let foreign = ReceiptRow {
        executor_identity_id: "kwi2-f".to_owned(),
        ..other
    };
    assert_eq!(find("kwi2-f"), None);
    assert!(insert_receipt(conn, &foreign).unwrap());
    assert_eq!(find("kwi2-f"), Some(foreign));
    assert_eq!(find("kwi2-e"), Some(row));
}

#[test]
fn a_refused_receipt_is_kept_once_for_each_reason() {
    let storage = storage();
    let conn = storage.connection();
    let row = RefusedReceiptRow {
        receipt_digest: "sha256:1".to_owned(),
        error_code: "KW-8009".to_owned(),
        capability_digest: "sha256:c".to_owned(),
        executor_identity_id: "kwi2-e".to_owned(),
        receipt_id: "r".to_owned(),
        quantity: 2,
        event_seq: 7,
    };
    let refused = |code| is_receipt_refused(conn, "sha256:1", code).unwrap();
    assert!(!refused("KW-8009"));
    insert_refused_receipt(conn, &row).unwrap();
    assert!(refused("KW-8009") && !refused("KW-3013"));
    assert!(insert_refused_receipt(conn, &row).is_err());
    let other = RefusedReceiptRow {
        error_code: "KW-3013".to_owned(),
        event_seq: 8,
        ..row.clone()
    };
    insert_refused_receipt(conn, &other).unwrap();
    assert_eq!(list_refused_receipts(conn).unwrap(), [other, row]);
}
