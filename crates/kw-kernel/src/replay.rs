// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic replay and projection verification.
//!
//! `verify_replay` performs three checks without any network access:
//!
//! 1. the event log hash chain verifies;
//! 2. every stored signed artifact can be re-parsed and re-verified from the
//!    event payloads (capability envelopes and receipts);
//! 3. folding the event log reproduces the live projections (capability usage,
//!    stock/reservation accounting, receipt set, conflicts, trust material).
//!
//! Replay re-applies *recorded decisions*, not new policy: it is an integrity
//! check over the local history, not a re-adjudication of remote authorization.

use crate::device::{Device, issuer_ring, receipt_ring};
use crate::error::KernelError;
use crate::events::{self, kind};
use kw_contract::{Digest, canonicalize, parse_capability, parse_receipt};
use kw_ledger::EventRecord;
use kw_storage::rows;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Outcome of a replay verification run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayReport {
    pub chain_ok: bool,
    pub events: u64,
    pub artifacts_verified: u64,
    pub digest_live: String,
    pub digest_replayed: String,
    pub projections_match: bool,
    /// Human-readable mismatch descriptions. Empty means all checks passed.
    pub mismatches: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReplayCapability {
    envelope_id: String,
    status: String,
    local_uses: u32,
    local_executed_quantity: u64,
    maximum_quantity: u64,
    maximum_offline_uses: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReplayStock {
    resource_class: String,
    unit: String,
    total: u64,
    reserved: u64,
    delivered: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReplayReservation {
    item_id: String,
    capability_digest: String,
    quantity: u64,
    status: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReplayReceipt {
    capability_digest: String,
    origin: String,
    quantity: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReplayState {
    capabilities: BTreeMap<String, ReplayCapability>,
    stock: BTreeMap<String, ReplayStock>,
    reservations: BTreeMap<String, ReplayReservation>,
    receipts: BTreeMap<String, ReplayReceipt>,
    conflicts: BTreeSet<String>,
    trust_keys: BTreeMap<String, String>,
    peer_keys: BTreeMap<String, String>,
    time_anchors: u64,
}

pub(crate) fn verify_replay(device: &Device) -> Result<ReplayReport, KernelError> {
    let conn = device.storage().connection();
    let events = rows::list_events(conn)?;
    let chain_ok = kw_ledger::verify_chain(&events).is_ok();
    let (artifacts_verified, artifact_errors) = verify_artifacts(device, &events)?;
    let replayed = fold_events(&events)?;
    let live = live_state(conn)?;
    let digest_replayed = state_digest(&replayed)?;
    let digest_live = state_digest(&live)?;
    let mut mismatches = artifact_errors;
    if !chain_ok {
        mismatches.push("event hash chain does not verify".to_owned());
    }
    if digest_live != digest_replayed {
        mismatches
            .push("event-log replay projections differ from live database projections".to_owned());
        mismatches.extend(describe_differences(&live, &replayed));
    }
    Ok(ReplayReport {
        chain_ok,
        events: events.len() as u64,
        artifacts_verified,
        digest_live,
        digest_replayed,
        projections_match: chain_ok && mismatches.is_empty(),
        mismatches,
    })
}

fn verify_artifacts(
    device: &Device,
    events: &[EventRecord],
) -> Result<(u64, Vec<String>), KernelError> {
    let conn = device.storage().connection();
    let issuer_keys = issuer_ring(conn)?;
    let local_public_key = device.local_public_key_bytes();
    let peer_keys = receipt_ring(conn, device.device_key_id(), &local_public_key)?;
    let mut verified = 0u64;
    let mut errors = Vec::new();
    for event in events {
        match event.kind.as_str() {
            kind::CAPABILITY_ADMITTED | kind::CAPABILITY_QUARANTINED => {
                let payload: events::CapabilityDecision =
                    match serde_json::from_str(&event.payload_json) {
                        Ok(payload) => payload,
                        Err(error) => {
                            errors
                                .push(format!("event {}: payload unreadable: {error}", event.seq));
                            continue;
                        }
                    };
                match parse_capability(payload.canonical_json.as_bytes(), &issuer_keys) {
                    Ok(verified_capability) => {
                        let digest = verified_capability.digest.to_prefixed_hex();
                        if digest != payload.canonical_digest {
                            errors.push(format!("event {}: capability digest mismatch", event.seq));
                        } else {
                            verified += 1;
                        }
                    }
                    Err(error) => errors.push(format!(
                        "event {}: capability artifact failed verification: {error}",
                        event.seq
                    )),
                }
            }
            kind::DELIVERY_COMMITTED => {
                let payload: events::DeliveryCommitted =
                    match serde_json::from_str(&event.payload_json) {
                        Ok(payload) => payload,
                        Err(error) => {
                            errors
                                .push(format!("event {}: payload unreadable: {error}", event.seq));
                            continue;
                        }
                    };
                match parse_receipt(payload.receipt_json.as_bytes(), &peer_keys) {
                    Ok(receipt) => {
                        let digest = receipt.digest.to_prefixed_hex();
                        if digest != payload.receipt_digest {
                            errors.push(format!("event {}: receipt digest mismatch", event.seq));
                        } else if let Some(error) = receipt.first_witness_error() {
                            errors.push(format!(
                                "event {}: receipt witness verification failed: {error}",
                                event.seq
                            ));
                        } else {
                            verified += 1;
                        }
                    }
                    Err(error) => errors.push(format!(
                        "event {}: receipt artifact failed verification: {error}",
                        event.seq
                    )),
                }
            }
            kind::RECEIPT_INGESTED => {
                let payload: events::ReceiptIngested =
                    match serde_json::from_str(&event.payload_json) {
                        Ok(payload) => payload,
                        Err(error) => {
                            errors
                                .push(format!("event {}: payload unreadable: {error}", event.seq));
                            continue;
                        }
                    };
                match parse_receipt(payload.canonical_json.as_bytes(), &peer_keys) {
                    Ok(receipt) => {
                        if receipt.digest.to_prefixed_hex() == payload.receipt_digest {
                            verified += 1;
                        } else {
                            errors.push(format!(
                                "event {}: imported receipt digest mismatch",
                                event.seq
                            ));
                        }
                    }
                    Err(error) => errors.push(format!(
                        "event {}: imported receipt failed verification: {error}",
                        event.seq
                    )),
                }
            }
            _ => {}
        }
    }
    Ok((verified, errors))
}

fn fold_events(events: &[EventRecord]) -> Result<ReplayState, KernelError> {
    let mut state = ReplayState::default();
    for event in events {
        match event.kind.as_str() {
            kind::TRUST_ISSUER_ADDED => {
                let payload: events::TrustIssuerAdded = serde_json::from_str(&event.payload_json)?;
                state
                    .trust_keys
                    .insert(payload.key_id, payload.public_key_hex);
            }
            kind::PEER_KEY_ADDED => {
                let payload: events::PeerKeyAdded = serde_json::from_str(&event.payload_json)?;
                state
                    .peer_keys
                    .insert(payload.key_id, payload.public_key_hex);
            }
            kind::TIME_ANCHOR_RECORDED => {
                state.time_anchors = state.time_anchors.saturating_add(1);
            }
            kind::STOCK_REGISTERED => {
                let payload: events::StockRegistered = serde_json::from_str(&event.payload_json)?;
                state.stock.insert(
                    payload.item_id,
                    ReplayStock {
                        resource_class: payload.resource_class,
                        unit: payload.unit,
                        total: payload.quantity,
                        reserved: 0,
                        delivered: 0,
                    },
                );
            }
            kind::CAPABILITY_ADMITTED | kind::CAPABILITY_QUARANTINED => {
                let payload: events::CapabilityDecision =
                    serde_json::from_str(&event.payload_json)?;
                let envelope: kw_contract::CapabilityEnvelope =
                    serde_json::from_str(&payload.canonical_json)?;
                if envelope.envelope_id != payload.envelope_id {
                    return Err(KernelError::internal(format!(
                        "event {}: capability envelope id mismatch",
                        event.seq
                    )));
                }
                state.capabilities.insert(
                    payload.canonical_digest,
                    ReplayCapability {
                        envelope_id: payload.envelope_id,
                        status: payload.status,
                        local_uses: 0,
                        local_executed_quantity: 0,
                        maximum_quantity: envelope.capability.maximum_quantity,
                        maximum_offline_uses: envelope.constraints.maximum_offline_uses,
                    },
                );
            }
            kind::CAPABILITY_STATUS_CHANGED => {
                let payload: events::CapabilityStatusChanged =
                    serde_json::from_str(&event.payload_json)?;
                if let Some(capability) = state.capabilities.get_mut(&payload.canonical_digest) {
                    capability.status = payload.status;
                }
            }
            kind::DELIVERY_PREPARED => {
                let payload: events::DeliveryPrepared = serde_json::from_str(&event.payload_json)?;
                if let Some(stock) = state.stock.get_mut(&payload.item_id) {
                    stock.reserved = stock.reserved.saturating_add(payload.quantity);
                }
                state.reservations.insert(
                    payload.reservation_id,
                    ReplayReservation {
                        item_id: payload.item_id,
                        capability_digest: payload.capability_digest,
                        quantity: payload.quantity,
                        status: "ACTIVE".to_owned(),
                    },
                );
            }
            kind::DELIVERY_CANCELLED => {
                let payload: events::DeliveryCancelled = serde_json::from_str(&event.payload_json)?;
                if let Some(stock) = state.stock.get_mut(&payload.item_id) {
                    stock.reserved = stock.reserved.saturating_sub(payload.quantity);
                }
                if let Some(reservation) = state.reservations.get_mut(&payload.reservation_id) {
                    reservation.status = "RELEASED".to_owned();
                }
            }
            kind::DELIVERY_COMMITTED => {
                let payload: events::DeliveryCommitted = serde_json::from_str(&event.payload_json)?;
                if let Some(stock) = state.stock.get_mut(&payload.item_id) {
                    stock.reserved = stock.reserved.saturating_sub(payload.quantity);
                    stock.delivered = stock.delivered.saturating_add(payload.quantity);
                }
                if let Some(reservation) = state.reservations.get_mut(&payload.reservation_id) {
                    reservation.status = "DELIVERED".to_owned();
                }
                if let Some(capability) = state.capabilities.get_mut(&payload.capability_digest) {
                    capability.local_uses = capability.local_uses.saturating_add(1);
                    capability.local_executed_quantity = capability
                        .local_executed_quantity
                        .saturating_add(payload.quantity);
                    // Mirrors the kernel's post-commit status rule: a capability
                    // becomes pending reconciliation once its local use or
                    // quantity budget is exhausted.
                    if capability.local_uses >= capability.maximum_offline_uses
                        || capability.local_executed_quantity >= capability.maximum_quantity
                    {
                        capability.status = "PENDING_RECONCILIATION".to_owned();
                    }
                }
                state.receipts.insert(
                    payload.receipt_digest,
                    ReplayReceipt {
                        capability_digest: payload.capability_digest,
                        origin: "local".to_owned(),
                        quantity: payload.quantity,
                    },
                );
            }
            kind::RECEIPT_INGESTED => {
                let payload: events::ReceiptIngested = serde_json::from_str(&event.payload_json)?;
                let receipt: kw_contract::ReceiptEnvelope =
                    serde_json::from_str(&payload.canonical_json)?;
                state.receipts.insert(
                    payload.receipt_digest,
                    ReplayReceipt {
                        capability_digest: receipt.source_capability_digest.to_prefixed_hex(),
                        origin: payload.origin,
                        quantity: receipt.resource.quantity,
                    },
                );
            }
            kind::RECONCILIATION_COMPLETED => {
                let payload: events::ReconciliationCompleted =
                    serde_json::from_str(&event.payload_json)?;
                state.conflicts = payload.conflict_ids.into_iter().collect();
                for (digest, status) in payload.capability_statuses {
                    if let Some(capability) = state.capabilities.get_mut(&digest) {
                        capability.status = status;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(state)
}

fn live_state(conn: &rusqlite::Connection) -> Result<ReplayState, KernelError> {
    let mut state = ReplayState::default();
    for row in rows::list_capabilities(conn)? {
        state.capabilities.insert(
            row.canonical_digest.clone(),
            ReplayCapability {
                envelope_id: row.envelope_id,
                status: row.status,
                local_uses: row.local_uses,
                local_executed_quantity: row.local_executed_quantity,
                maximum_quantity: row.maximum_quantity,
                maximum_offline_uses: row.maximum_offline_uses,
            },
        );
    }
    for row in rows::load_stock(conn)? {
        state.stock.insert(
            row.item_id,
            ReplayStock {
                resource_class: row.resource_class,
                unit: row.unit,
                total: row.total,
                reserved: row.reserved,
                delivered: row.delivered,
            },
        );
    }
    for row in rows::load_reservations(conn)? {
        state.reservations.insert(
            row.reservation_id,
            ReplayReservation {
                item_id: row.item_id,
                capability_digest: row.capability_digest,
                quantity: row.quantity,
                status: row.status,
            },
        );
    }
    for row in rows::list_receipts(conn)? {
        state.receipts.insert(
            row.receipt_digest,
            ReplayReceipt {
                capability_digest: row.capability_digest,
                origin: row.origin,
                quantity: row.quantity,
            },
        );
    }
    state.conflicts = rows::list_conflicts(conn)?
        .into_iter()
        .map(|row| row.conflict_id)
        .collect();
    for row in rows::list_trust_issuers(conn)? {
        state.trust_keys.insert(row.key_id, row.public_key_hex);
    }
    for row in rows::list_peer_keys(conn)? {
        state.peer_keys.insert(row.key_id, row.public_key_hex);
    }
    state.time_anchors = rows::latest_time_anchor(conn)?
        .map(|_| {
            conn.query_row("SELECT COUNT(*) FROM time_anchors", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0) as u64
        })
        .unwrap_or(0);
    Ok(state)
}

fn describe_differences(live: &ReplayState, replayed: &ReplayState) -> Vec<String> {
    let mut out = Vec::new();
    compare_map(
        "capability",
        &live.capabilities,
        &replayed.capabilities,
        &mut out,
        |a, b| a == b,
    );
    compare_map("stock", &live.stock, &replayed.stock, &mut out, |a, b| {
        a == b
    });
    compare_map(
        "reservation",
        &live.reservations,
        &replayed.reservations,
        &mut out,
        |a, b| a == b,
    );
    compare_map(
        "receipt",
        &live.receipts,
        &replayed.receipts,
        &mut out,
        |a, b| a == b,
    );
    compare_map(
        "trust",
        &live.trust_keys,
        &replayed.trust_keys,
        &mut out,
        |a, b| a == b,
    );
    compare_map(
        "peer",
        &live.peer_keys,
        &replayed.peer_keys,
        &mut out,
        |a, b| a == b,
    );
    if live.conflicts != replayed.conflicts {
        out.push(format!(
            "conflict set differs (live {} ids, replay {} ids)",
            live.conflicts.len(),
            replayed.conflicts.len()
        ));
    }
    if live.time_anchors != replayed.time_anchors {
        out.push(format!(
            "time anchor count differs (live {}, replay {})",
            live.time_anchors, replayed.time_anchors
        ));
    }
    out
}

fn compare_map<K: ToString + Ord, V: std::fmt::Debug + PartialEq>(
    name: &str,
    live: &BTreeMap<K, V>,
    replayed: &BTreeMap<K, V>,
    out: &mut Vec<String>,
    equal: impl Fn(&V, &V) -> bool,
) {
    for key in live.keys() {
        match replayed.get(key) {
            None => out.push(format!(
                "{name} `{}` exists live but not in replay",
                key.to_string()
            )),
            Some(other) if !equal(&live[key], other) => out.push(format!(
                "{name} `{}` differs: live {:?}, replay {:?}",
                key.to_string(),
                live[key],
                other
            )),
            _ => {}
        }
    }
    for key in replayed.keys() {
        if !live.contains_key(key) {
            out.push(format!(
                "{name} `{}` exists in replay but not live",
                key.to_string()
            ));
        }
    }
}

fn state_digest(state: &ReplayState) -> Result<String, KernelError> {
    let value = serde_json::to_value(state)?;
    let canonical = canonicalize(&value)?;
    Ok(Digest::of_bytes(canonical.as_bytes()).to_prefixed_hex())
}
