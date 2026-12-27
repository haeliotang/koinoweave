// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Seeded, structure-aware mutants of everything that others hand to a device. Whatever is
//! refused leaves every table as it was; at most the refusal itself is recorded, in bounded
//! length. See `kw-contract/tests/hostile/mutate.rs` for how to run more of them.

mod common;
#[path = "../../kw-contract/tests/hostile/mutate.rs"]
mod mutate;

use common::*;
use kw_contract::{canonicalize, strict};
use kw_crypto::{Policy, Purpose};
use kw_kernel::{AdmissionOutcome, Device, FixedClock, KernelError, PeerRole};
use kw_storage::{LedgerRows, ledger_rows};
use mutate::{Limits, campaign, check, mutant, mutate_value, shown};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Duration;

/// A decision reads the ledger, which is not a part of the input.
const LIMITS: Limits = Limits {
    time: Duration::from_secs(60),
    per_byte: 200,
    fixed: 64 << 20,
};

fn run<T>(
    input: &[u8],
    f: impl FnOnce(&[u8]) -> Result<T, KernelError>,
) -> Result<T, &'static str> {
    check(input, &LIMITS, KernelError::code, f)
}

fn rows(device: &Device) -> LedgerRows {
    ledger_rows(device.storage().connection()).unwrap()
}

fn canonical(value: &Value) -> String {
    canonicalize(value).unwrap()
}

/// A record without its signatures.
fn content(record: &Value) -> Value {
    let mut record = record.clone();
    record.as_object_mut().unwrap().remove("signatures");
    record
}

/// Events after `count`: only refusals of `kind`, and short ones.
fn only_refusals(device: &Device, count: u64, kind: &str, at_most: u64) {
    let events = kw_storage::list_events(device.storage().connection()).unwrap();
    let new = &events[count as usize..];
    assert!(new.len() as u64 <= at_most, "{} new events", new.len());
    for event in new {
        assert_eq!(event.kind, kind);
        assert!(event.payload_json.len() < 4096, "{}", event.payload_json);
    }
}

/// Without the refused receipts: such a row is the record of a refusal, like its event.
fn accepted_rows(device: &Device) -> LedgerRows {
    let mut rows = rows(device);
    rows.retain(|key, _| !key.starts_with("refused_receipts "));
    rows
}

/// Everything that decides later is still there: two witnesses, an issuer, stock.
fn device(n: usize) -> (tempfile::TempDir, Device) {
    station(n, &FixedClock::new(NOW))
}

#[test]
fn capabilities() {
    let (_dir, mut device) = device(0);
    let seeds = [
        serde_json::to_value(capability(|_| {})).unwrap(),
        serde_json::to_value(capability(|e| {
            e.constraints.minimum_witnesses = Some(2);
            e.constraints.allow_pending_review = None;
        }))
        .unwrap(),
    ];
    let known: BTreeSet<String> = seeds.iter().map(canonical).collect();
    let mut refused = 0;
    campaign("device: capability", 120, |rng| {
        let index = rng.below(seeds.len());
        let input = mutant(&seeds, index, rng);
        let (before, count) = (rows(&device), event_count(&device));
        match run(&input, |bytes| device.import_capability(bytes)) {
            Ok(_) => {
                let document = strict::parse_value(&input).unwrap();
                assert!(known.contains(&canonical(&document)), "{}", shown(&input));
            }
            Err(_) => {
                refused += 1;
                assert_eq!(rows(&device), before, "{}", shown(&input));
                only_refusals(&device, count, "capability_rejected", 1);
            }
        }
    });
    assert!(refused > 0);
    assert_replays(&device);
}

/// The trusted issuer itself is hostile and signs what it likes.
#[test]
fn capabilities_signed_after_the_mutation() {
    let (_dir, mut device) = device(1);
    let seed = serde_json::to_value(capability(|_| {})).unwrap();
    let mut stored = 0;
    campaign("device: signed capability", 80, |rng| {
        let mut document = seed.clone();
        document["envelope_id"] = json!(kw_contract::new_uuid_v4().unwrap());
        mutate_value(&mut document, std::slice::from_ref(&seed), rng);
        let Some(block) = document.get_mut("signature").and_then(Value::as_object_mut) else {
            return;
        };
        block.remove("value");
        let Ok(message) = canonicalize(&document) else {
            return;
        };
        let key = &issuer().key;
        let policy = Policy::builtin();
        let value = kw_crypto::sign(key, Purpose::CapabilityIssue, message.as_bytes(), &policy);
        document["signature"]["value"] = mutate::base64(&value.unwrap());
        let input = document.to_string().into_bytes();
        let (before, count) = (rows(&device), event_count(&device));
        match run(&input, |bytes| device.import_capability(bytes)) {
            Ok(report) => {
                let digest = &report.capability.content_digest;
                let conn = device.storage().connection();
                let row = kw_storage::get_capability_by_digest(conn, digest).unwrap();
                let text = row.unwrap().canonical_json;
                if report.outcome == AdmissionOutcome::AlreadyIngested {
                    // The mutation was undone by the seed's own `envelope_id`, for the second
                    // time: the same content with another signature.
                    assert_eq!(rows(&device), before);
                    let mut held: Value = serde_json::from_str(&text).unwrap();
                    held["signature"]["value"] = document["signature"]["value"].clone();
                    assert_eq!(held, document);
                } else {
                    stored += 1;
                    assert_eq!(text, canonical(&document));
                }
            }
            Err(_) => {
                assert_eq!(rows(&device), before);
                only_refusals(&device, count, "capability_rejected", 1);
            }
        }
    });
    assert!(stored > 0);
    assert_replays(&device);
}

#[test]
fn bundles() {
    let (_dir, mut sender) = device(0);
    let digest = admit(&mut sender, &capability(|_| {}));
    deliver(&mut sender, &digest, 1, &[]);
    deliver(&mut sender, &digest, 2, &[witness1(), witness2()]);
    let seeds = [strict::parse_value(exported(&sender).as_bytes()).unwrap()];
    let known: BTreeSet<String> = ["identity_records", "capabilities", "receipts"]
        .iter()
        .flat_map(|name| seeds[0][name].as_array().unwrap())
        .map(canonical)
        .collect();

    let (_dir, mut receiver) = device(1);
    add_station(&mut receiver, &sender);
    let pinned = kw_storage::all_identity_records(receiver.storage().connection()).unwrap();
    campaign("device: bundle", 50, |rng| {
        let input = mutant(&seeds, 0, rng);
        // Each part has a transaction of its own, so thousands of them are for the long runs.
        let parts = strict::parse_value(&input).map_or(0, |bundle| {
            let lengths = bundle.as_object().into_iter().flat_map(|b| b.values());
            lengths.filter_map(Value::as_array).map(Vec::len).sum()
        });
        if parts > 60 {
            return;
        }
        let (before, count) = (accepted_rows(&receiver), event_count(&receiver));
        match run(&input, |bytes| receiver.import_receipt_bundle(bytes)) {
            Ok(report) => {
                for issue in &report.issues {
                    assert!(mutate::is_code(&issue.code), "{}", issue.code);
                }
                if report.capabilities_imported + report.receipts_imported == 0 {
                    assert_eq!(accepted_rows(&receiver), before);
                }
            }
            Err(_) => {
                assert_eq!(accepted_rows(&receiver), before);
                assert_eq!(event_count(&receiver), count);
            }
        }
        let conn = receiver.storage().connection();
        for row in kw_storage::list_capabilities(conn).unwrap() {
            assert!(known.contains(&row.canonical_json));
        }
        for row in kw_storage::list_receipts(conn).unwrap() {
            assert!(known.contains(&row.canonical_json));
        }
        let records = kw_storage::all_identity_records(conn).unwrap();
        assert_eq!(records, pinned);
    });
    receiver
        .import_receipt_bundle(seeds[0].to_string().as_bytes())
        .unwrap();
    assert_eq!(receiver.list_receipts().unwrap().len(), 2);
    assert_replays(&receiver);
}

#[test]
fn identity_files() {
    let (_dir, mut device) = device(2);
    let (chain, _) = issuer().rotated(NOW + DAY);
    let seeds = [strict::parse_value(&records_file(&chain)).unwrap()];
    let known: BTreeSet<String> = seeds[0]["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(canonical)
        .collect();
    campaign("device: identity records", 60, |rng| {
        let input = mutant(&seeds, 0, rng);
        let (before, count) = (rows(&device), event_count(&device));
        match run(&input, |bytes| device.import_identity_records(bytes)) {
            Ok(_) => {
                let conn = device.storage().connection();
                for (id, record) in kw_storage::all_identity_records(conn).unwrap() {
                    assert!(id != issuer().id() || known.contains(&record));
                }
            }
            Err(_) => {
                assert_eq!(rows(&device), before);
                assert_eq!(event_count(&device), count);
            }
        }
    });

    // Pinning: the identity id comes from the operator, the file from anywhere.
    let seeds = [strict::parse_value(&peer().file()).unwrap()];
    let original = canonical(&seeds[0]["records"][0]);
    campaign("device: pinning", 60, |rng| {
        let input = mutant(&seeds, 0, rng);
        let (before, count) = (rows(&device), event_count(&device));
        let result = run(&input, |bytes| {
            if rng.one_in(2) {
                device.add_peer(peer().id(), bytes, "peer", &[PeerRole::Executor])
            } else {
                device.add_trusted_issuer(peer().id(), bytes, terms())
            }
        });
        if result.is_ok() {
            // A copy of a record that is held already is no issue, whatever its signatures say;
            // they are not stored. Anything else refuses the whole file.
            let document = strict::parse_value(&input).unwrap();
            for record in document["records"].as_array().unwrap() {
                assert_eq!(content(record), content(&seeds[0]["records"][0]));
            }
            let conn = device.storage().connection();
            for (id, record) in kw_storage::all_identity_records(conn).unwrap() {
                assert!(id != peer().id() || record == original);
            }
        } else {
            assert_eq!(rows(&device), before);
            assert_eq!(event_count(&device), count);
        }
    });
    assert_replays(&device);
}

#[test]
fn checkpoints_and_witness_signatures() {
    let (_dir, mut device) = device(0);
    let digest = admit(&mut device, &capability(|_| {}));
    let checkpoint = device.create_checkpoint().unwrap();
    let seeds = [strict::parse_value(checkpoint.as_bytes()).unwrap()];
    let (before, count) = (rows(&device), event_count(&device));
    campaign("device: checkpoint", 100, |rng| {
        let input = mutant(&seeds, 0, rng);
        let same = strict::parse_value(&input).is_ok_and(|v| v == seeds[0]);
        let report = run(&input, |bytes| device.check_checkpoint(bytes));
        let matches = report.is_ok_and(|report| report.outcome == "MATCH");
        assert_eq!(matches, same, "{}", shown(&input));
        if !same {
            let result = run(&input, |bytes| {
                device.rotate_identity(&rotation(), &[bytes.to_vec()])
            });
            assert!(result.is_err(), "{}", shown(&input));
        }
    });
    assert_eq!(rows(&device), before);
    assert_eq!(event_count(&device), count);

    let request = request(&digest, 1, &[witness1(), witness2()]);
    let proposal = device.prepare_delivery(request).unwrap();
    let draft = draft(&proposal);
    let blocks = [witness1(), witness2()].map(|w| sign_as_witness(&draft, w.id(), &w.key));
    let seeds = [serde_json::to_value(&blocks).unwrap()];
    let (before, count) = (rows(&device), event_count(&device));
    campaign("device: witness signatures", 100, |rng| {
        let mut document = seeds[0].clone();
        mutate_value(&mut document, &seeds, rng);
        let Ok(changed) = serde_json::from_value::<Vec<kw_contract::SignatureBlock>>(document)
        else {
            return;
        };
        let turned = changed.len() == 2 && changed[0] == blocks[1] && changed[1] == blocks[0];
        if changed == blocks || turned {
            return;
        }
        let result = run(b"", |_| {
            device.commit_delivery(&proposal.proposal_id, changed)
        });
        assert!(result.is_err());
    });
    assert_eq!(rows(&device), before);
    assert_eq!(event_count(&device), count);
    device
        .commit_delivery(&proposal.proposal_id, blocks.to_vec())
        .unwrap();
    assert_replays(&device);
}
