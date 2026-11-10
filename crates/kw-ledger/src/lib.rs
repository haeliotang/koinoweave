// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hash-chained append-only event log primitives.
//!
//! The ledger is deliberately generic: it knows event *bytes*, sequence numbers
//! and hash linkage, not domain semantics. Kernel event payloads are opaque JSON
//! strings. This keeps the integrity layer small enough to audit.
//!
//! ## Invariants
//!
//! - Every event has a deterministic `event_id` derived from its content.
//! - Events are numbered from 1 and each carries the hash of its predecessor.
//! - Recomputing a chain must reproduce every id and hash; any mismatch is
//!   `KW-4005`.
//! - Ingesting the same event twice is a no-op at the storage layer (`event_id`
//!   is unique), which is the ledger half of the "same event must not change
//!   state twice" invariant.
//!
//! The ledger does not claim tamper-proofness against an attacker who can rewrite
//! the entire local database; it makes silent local corruption or partial
//! rewrites detectable relative to separately exported digests.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fmt;

/// `prev_hash` value for the first event in a chain.
pub const GENESIS_PREV_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// A persisted event-log entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// 1-based position in the local chain.
    pub seq: u64,
    /// `sha256:` content identity (idempotency key).
    pub event_id: String,
    /// `sha256:` hash of the previous entry, or [`GENESIS_PREV_HASH`].
    pub prev_hash: String,
    /// Event type tag (kernel-defined, e.g. `capability_admitted`).
    pub kind: String,
    /// JSON payload. Domain schema is the kernel's responsibility.
    pub payload_json: String,
    /// Local wall-clock seconds recorded at append time.
    pub created_at_unix: i64,
    /// `sha256:` hash over this entry's fields (chain link).
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error("event chain broken at seq {seq}: {reason}")]
    BrokenChain { seq: u64, reason: String },
    #[error("event chain does not start at seq 1 (starts at {first})")]
    BadStart { first: u64 },
    #[error("duplicate sequence number {seq}")]
    DuplicateSequence { seq: u64 },
}

impl LedgerError {
    /// Stable error code (`KW-4005` for chain problems).
    pub fn code(&self) -> &'static str {
        "KW-4005"
    }
}

/// Deterministic event id: `sha256:` over a domain-separated, length-prefixed
/// encoding of the event content.
pub fn event_id(kind: &str, payload_json: &str, created_at_unix: i64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"kw-event-id-v1");
    hash_field(&mut hasher, kind.as_bytes());
    hash_field(&mut hasher, payload_json.as_bytes());
    hasher.update(created_at_unix.to_le_bytes());
    prefixed(hasher.finalize().into())
}

/// Deterministic event hash: `sha256:` over the entry fields (content identity
/// plus chain position and predecessor link).
pub fn event_hash(
    seq: u64,
    event_id: &str,
    prev_hash: &str,
    kind: &str,
    payload_json: &str,
    created_at_unix: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"kw-event-hash-v1");
    hasher.update(seq.to_le_bytes());
    hash_field(&mut hasher, event_id.as_bytes());
    hash_field(&mut hasher, prev_hash.as_bytes());
    hash_field(&mut hasher, kind.as_bytes());
    hash_field(&mut hasher, payload_json.as_bytes());
    hasher.update(created_at_unix.to_le_bytes());
    prefixed(hasher.finalize().into())
}

/// Build the next chained entry from the previous head (or `None` for the first
/// event).
pub fn next_event(
    head: Option<&EventRecord>,
    kind: &str,
    payload_json: &str,
    created_at_unix: i64,
) -> EventRecord {
    let (seq, prev_hash) = match head {
        Some(record) => (record.seq + 1, record.hash.clone()),
        None => (1, GENESIS_PREV_HASH.to_owned()),
    };
    let id = event_id(kind, payload_json, created_at_unix);
    let hash = event_hash(seq, &id, &prev_hash, kind, payload_json, created_at_unix);
    EventRecord {
        seq,
        event_id: id,
        prev_hash,
        kind: kind.to_owned(),
        payload_json: payload_json.to_owned(),
        created_at_unix,
        hash,
    }
}

/// Verify sequence continuity, predecessor linkage, content ids and hashes.
pub fn verify_chain(events: &[EventRecord]) -> Result<(), LedgerError> {
    if events.is_empty() {
        return Ok(());
    }
    if events[0].seq != 1 {
        return Err(LedgerError::BadStart {
            first: events[0].seq,
        });
    }
    let mut prev_hash = GENESIS_PREV_HASH.to_owned();
    for (index, event) in events.iter().enumerate() {
        let expected_seq = index as u64 + 1;
        if event.seq != expected_seq {
            return Err(LedgerError::BrokenChain {
                seq: event.seq,
                reason: format!("expected sequence {expected_seq}"),
            });
        }
        if event.prev_hash != prev_hash {
            return Err(LedgerError::BrokenChain {
                seq: event.seq,
                reason: "prev_hash does not match predecessor".to_owned(),
            });
        }
        let expected_id = event_id(&event.kind, &event.payload_json, event.created_at_unix);
        if event.event_id != expected_id {
            return Err(LedgerError::BrokenChain {
                seq: event.seq,
                reason: "event_id does not match content".to_owned(),
            });
        }
        let expected_hash = event_hash(
            event.seq,
            &event.event_id,
            &event.prev_hash,
            &event.kind,
            &event.payload_json,
            event.created_at_unix,
        );
        if event.hash != expected_hash {
            return Err(LedgerError::BrokenChain {
                seq: event.seq,
                reason: "event hash does not match fields".to_owned(),
            });
        }
        prev_hash = event.hash.clone();
    }
    Ok(())
}

/// Length-prefixed, domain-separated hash over byte parts. Used by the kernel
/// for deterministic state digests.
pub fn hash_parts(domain: &str, parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, domain.as_bytes());
    for part in parts {
        hash_field(&mut hasher, part);
    }
    prefixed(hasher.finalize().into())
}

fn hash_field(hasher: &mut Sha256, field: &[u8]) {
    hasher.update((field.len() as u64).to_le_bytes());
    hasher.update(field);
}

fn prefixed(bytes: [u8; 32]) -> String {
    format!("sha256:{}", hex::encode(bytes))
}

impl fmt::Display for EventRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "event#{} {} {}", self.seq, self.kind, self.event_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(len: usize) -> Vec<EventRecord> {
        let mut events = Vec::new();
        for i in 0..len {
            let payload = format!(r#"{{"op":"op-{i}"}}"#);
            let next = next_event(
                events.last(),
                "test_event",
                &payload,
                1_800_000_000 + i as i64,
            );
            events.push(next);
        }
        events
    }

    #[test]
    fn genesis_and_chain_verify() {
        let events = chain(5);
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[0].prev_hash, GENESIS_PREV_HASH);
        assert_ne!(events[0].hash, GENESIS_PREV_HASH);
        verify_chain(&events).unwrap();
        verify_chain(&[]).unwrap();
    }

    #[test]
    fn tampering_is_detected() {
        let events = chain(4);

        let mut bad = events.clone();
        bad[2].payload_json = bad[2].payload_json.replace("op-2", "op-x");
        assert!(matches!(
            verify_chain(&bad),
            Err(LedgerError::BrokenChain { seq: 3, .. })
        ));

        let mut bad = events.clone();
        bad[1].hash = events[0].hash.clone();
        assert!(verify_chain(&bad).is_err());

        let mut bad = events.clone();
        bad[3].prev_hash = GENESIS_PREV_HASH.to_owned();
        assert!(verify_chain(&bad).is_err());

        let mut bad = events.clone();
        bad[2].kind = "other".to_owned();
        assert!(verify_chain(&bad).is_err());
    }

    #[test]
    fn sequence_must_start_at_one_and_contiguous() {
        let events = chain(3);
        assert_eq!(
            verify_chain(&events[1..]).unwrap_err(),
            LedgerError::BadStart { first: 2 }
        );
        let mut skipped = events.clone();
        skipped[2].seq = 4;
        skipped[2].hash = event_hash(
            4,
            &skipped[2].event_id,
            &skipped[2].prev_hash,
            &skipped[2].kind,
            &skipped[2].payload_json,
            skipped[2].created_at_unix,
        );
        assert!(verify_chain(&skipped).is_err());
    }

    #[test]
    fn ids_are_content_addressed() {
        assert_eq!(event_id("k", "p", 5), event_id("k", "p", 5));
        assert_ne!(event_id("k", "p", 5), event_id("k", "p", 6));
        assert_ne!(event_id("k", "p", 5), event_id("k2", "p", 5));
        assert_ne!(event_id("k", "p", 5), event_id("k", "p2", 5));
    }

    #[test]
    fn hash_parts_is_unambiguous_and_sensitive() {
        let a = hash_parts("kw-test", &[b"ab", b"c"]);
        let b = hash_parts("kw-test", &[b"a", b"bc"]);
        assert_ne!(
            a, b,
            "length prefixing must prevent concatenation collisions"
        );
        assert_eq!(a, hash_parts("kw-test", &[b"ab", b"c"]));
        assert_ne!(a, hash_parts("kw-test-2", &[b"ab", b"c"]));
        assert!(a.starts_with("sha256:"));
        assert_eq!(a.len(), 71);
    }
}
