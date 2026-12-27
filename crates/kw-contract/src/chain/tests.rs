// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Model tests of ancestry, import and state with stand-in signatures, so that hundreds of random
//! record sets cost no SLH-DSA signing. `tests/` runs the same rules with real signatures.

use super::*;
use crate::identity::WireKey;
use sha2::{Digest as _, Sha256};
use std::sync::OnceLock;

const CONTROL: [Purpose; 1] = [Purpose::IdentityControl];

/// Splitmix64: enough randomness for test shapes, and reproducible.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % bound as u64) as usize
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

fn filled(suite: Suite, n: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < suite.public_key_len() {
        let block = Sha256::new()
            .chain_update(suite.id())
            .chain_update(n.to_le_bytes())
            .chain_update(bytes.len().to_le_bytes());
        bytes.extend(block.finalize());
    }
    bytes.truncate(suite.public_key_len());
    bytes
}

/// A well-formed public key without a known secret.
fn small_key(n: u32) -> PublicKey {
    let mut bytes = filled(Suite::MlDsa65Ed25519, n);
    *bytes.last_mut().unwrap() = 0x11;
    PublicKey::new(Suite::MlDsa65Ed25519, &bytes).unwrap()
}

fn recovery_key(n: u32) -> PublicKey {
    PublicKey::new(Suite::SlhDsaSha2_192s, &filled(Suite::SlhDsaSha2_192s, n)).unwrap()
}

/// P-384 points must be on the curve, so these are real keys.
fn large_key(n: usize) -> PublicKey {
    static POOL: OnceLock<Vec<PublicKey>> = OnceLock::new();
    let generate = || {
        let key = |_| SecretKey::generate(Suite::MlDsa87EcdsaP384).unwrap();
        (0..64).map(key).map(|k| k.public_key().clone()).collect()
    };
    POOL.get_or_init(generate)[n].clone()
}

fn time(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap()
}

/// Keeps every record ever made and computes well-formed children.
struct World {
    all: IdentityChain,
    values: BTreeMap<Digest, Value>,
    next_key: u32,
}

impl World {
    fn new() -> (Self, Digest) {
        let mut world = Self {
            all: IdentityChain::new(IdentityId::from_digest(Digest::from_bytes([0; 32]))),
            values: BTreeMap::new(),
            next_key: 2,
        };
        let mut record = world.all.unsigned(
            RecordBody::Genesis {
                nonce: encode_base64(&[5; 32]),
                epoch: 0,
                key: (&small_key(1)).into(),
                recovery_key: (&recovery_key(1)).into(),
                purposes: CONTROL.to_vec(),
            },
            None,
            time("2026-01-01T00:00:00Z"),
        );
        record.identity_id = record.genesis_identity_id().unwrap();
        world.all = IdentityChain::new(record.identity_id.clone());
        let genesis = world.add(record).unwrap();
        (world, genesis)
    }

    fn fresh_key(&mut self) -> PublicKey {
        self.next_key += 1;
        small_key(self.next_key)
    }

    /// Fill in stand-in signatures by the expected keys.
    fn signed(&self, mut record: IdentityRecord) -> Value {
        let expected: Vec<PublicKey> = {
            let find = |digest: &Digest| &self.all.records[digest];
            let parent = record.previous_digest.as_ref().map(find);
            let key =
                |wire: &WireKey| PublicKey::from_parts(&wire.suite, &wire.public_key).unwrap();
            let own = record.body.new_key().map(|(_, wire, _)| key(wire));
            let own_recovery = record.body.new_recovery_key().map(key);
            let old = parent.map(|p| find(&p.lineage.key_record).checked.key().unwrap().clone());
            let old_recovery = parent.map(|p| {
                let holder = find(&p.lineage.recovery_record);
                holder.checked.recovery_key().unwrap().clone()
            });
            let mut recovery = old_recovery.into_iter().chain(own_recovery);
            let required = record.body.required_signatures().iter();
            required
                .map(|purpose| match purpose {
                    Purpose::IdentityControl => old.clone().unwrap(),
                    Purpose::IdentityProofOfPossession => own.clone().unwrap(),
                    _ => recovery.next().unwrap(),
                })
                .collect()
        };
        record.signatures = expected
            .iter()
            .zip(record.body.required_signatures())
            .map(|(key, purpose)| RecordSignature {
                purpose: *purpose,
                key_id: key.key_id(),
                suite: key.suite().id().to_owned(),
                value: "AAAA".to_owned(),
            })
            .collect();
        record.to_value().unwrap()
    }

    fn add(&mut self, record: IdentityRecord) -> Result<Digest, ContractError> {
        let value = self.signed(record);
        let report = import(&mut self.all, std::slice::from_ref(&value));
        if let Some(issue) = report.issues.into_iter().next() {
            return Err(issue.error);
        }
        // A second `revoke` of one parent is the same record.
        let digest = *report.added.first().or(report.known.first()).unwrap();
        self.values.entry(digest).or_insert(value);
        Ok(digest)
    }

    fn child(&mut self, parent: &Digest, body: RecordBody) -> Result<Digest, ContractError> {
        let held = &self.all.records[parent];
        let record = self
            .all
            .unsigned(body, Some(held), time("2026-01-02T00:00:00Z"));
        self.add(record)
    }

    fn rotate(&mut self, parent: &Digest) -> Result<Digest, ContractError> {
        let key = self.fresh_key();
        self.rotate_to(parent, &key)
    }

    fn rotate_to(&mut self, parent: &Digest, key: &PublicKey) -> Result<Digest, ContractError> {
        let body = RecordBody::Rotate {
            epoch: self.all.records[parent].lineage.epoch + 1,
            key: key.into(),
            purposes: CONTROL.to_vec(),
            accept_until: time("2026-02-01T00:00:00Z"),
        };
        self.child(parent, body)
    }

    fn recover(&mut self, parent: &Digest) -> Result<Digest, ContractError> {
        let key = self.fresh_key();
        self.recover_with(parent, &key, None, RecoverReason::KeyCompromise, &[])
    }

    fn recover_with(
        &mut self,
        parent: &Digest,
        key: &PublicKey,
        new_recovery: Option<&PublicKey>,
        reason: RecoverReason,
        compromised_epochs: &[u32],
    ) -> Result<Digest, ContractError> {
        let body = RecordBody::Recover {
            epoch: (self.all.records[parent].lineage.recovers + 1) * RECOVER_EPOCH_STEP,
            key: key.into(),
            purposes: CONTROL.to_vec(),
            recovery_key: new_recovery.map(Into::into),
            reason,
            compromised_epochs: compromised_epochs.to_vec(),
        };
        self.child(parent, body)
    }

    fn revoke(
        &mut self,
        parent: &Digest,
        authority: RevokeAuthority,
    ) -> Result<Digest, ContractError> {
        let reason = RevokeReason::Ceased;
        self.child(parent, RecordBody::Revoke { reason, authority })
    }

    /// A chain holding exactly the given records.
    fn holding(&self, digests: &[Digest]) -> IdentityChain {
        let mut chain = IdentityChain::new(self.all.identity_id.clone());
        let values: Vec<_> = digests.iter().map(|d| self.values[d].clone()).collect();
        let report = import(&mut chain, &values);
        assert_eq!(report.issues, []);
        assert_eq!(chain.len(), digests.iter().collect::<BTreeSet<_>>().len());
        chain
    }
}

fn accept_all(_: &PublicKey, _: Purpose, _: &[u8], _: &str) -> Result<(), ContractError> {
    Ok(())
}

fn import(chain: &mut IdentityChain, values: &[Value]) -> ImportReport {
    chain
        .import_with(
            values,
            Some((&Policy::builtin(), Usage::New)),
            &no_other_identities,
            accept_all,
        )
        .unwrap()
}

/// `(status, head, state name of the key each record introduced)`.
fn summary(chain: &IdentityChain) -> (&'static str, Option<Digest>, BTreeMap<Digest, KeyState>) {
    let state = chain.state().unwrap();
    let keys = state.keys.into_iter();
    (
        state.status.as_str(),
        state.head,
        keys.map(|k| (k.record_digest, k.state)).collect(),
    )
}

fn code(result: Result<Digest, ContractError>) -> &'static str {
    result.map_or_else(|error| error.code_str(), |_| "VALID")
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, first.clone());
            all.push(tail);
        }
    }
    all
}

/// The worked examples of the specification, section 5, rows 1 to 11.
#[test]
fn worked_examples() {
    use KeyState::{Active, Compromised, Inactive};
    let retired = || KeyState::Retired {
        accept_until: time("2026-02-01T00:00:00Z"),
    };
    let (mut w, g) = World::new();
    let r1 = w.rotate(&g).unwrap();
    let rx = w.rotate(&g).unwrap();
    let c = w.recover(&r1).unwrap();
    let check = |w: &World, set: &[Digest], status, head: Option<Digest>, keys: &[_]| {
        let expected: BTreeMap<Digest, KeyState> = keys.iter().cloned().collect();
        assert_eq!(summary(&w.holding(set)), (status, head, expected));
    };
    let set1 = [(g, retired()), (r1, Active)];
    check(&w, &[g, r1], "ACTIVE", Some(r1), &set1);
    let set2 = [(g, Inactive), (r1, Inactive), (rx, Inactive)];
    check(&w, &[g, r1, rx], "CONFLICT", None, &set2);
    let set3 = [
        (g, retired()),
        (r1, Compromised),
        (rx, Compromised),
        (c, Active),
    ];
    check(&w, &[g, r1, rx, c], "ACTIVE", Some(c), &set3);
    let ry = w.rotate(&rx).unwrap();
    let mut set4 = set3.to_vec();
    set4.push((ry, Compromised));
    check(&w, &[g, r1, rx, c, ry], "ACTIVE", Some(c), &set4);
    let r3 = w.rotate(&c).unwrap();
    let mut set5 = set3.to_vec();
    set5[3].1 = retired();
    set5.push((r3, Active));
    check(&w, &[g, r1, rx, c, r3], "ACTIVE", Some(r3), &set5);

    let v = w.revoke(&g, RevokeAuthority::Operational).unwrap();
    check(&w, &[g, v], "STOPPED", Some(v), &[(g, Inactive)]);
    let c1 = w.recover(&g).unwrap();
    let set7 = [(g, Compromised), (c1, Active)];
    check(&w, &[g, v, c1], "ACTIVE", Some(c1), &set7);

    let c_far = w.recover(&r1).unwrap();
    let keys8 = [
        (g, Compromised),
        (c1, Compromised),
        (r1, Compromised),
        (c_far, Compromised),
    ];
    check(&w, &[g, c1, r1, c_far], "CONFLICT", None, &keys8);
    let v_final = w.revoke(&g, RevokeAuthority::Recovery).unwrap();
    check(&w, &[g, c1, r1, c_far, v_final], "REVOKED", None, &keys8);

    let c2 = w.recover(&c1).unwrap();
    let set10 = [(g, Compromised), (c1, Compromised), (c2, Active)];
    check(&w, &[g, c1, c2], "ACTIVE", Some(c2), &set10);
    assert_eq!(w.all.records[&c2].lineage.epoch, 131_072);

    let r2 = w.rotate(&r1).unwrap();
    let key = w.fresh_key();
    let c11 = w
        .recover_with(&r2, &key, None, RecoverReason::DeviceLoss, &[0])
        .unwrap();
    let set11 = [
        (g, Compromised),
        (r1, retired()),
        (r2, Compromised),
        (c11, Active),
    ];
    check(&w, &[g, r1, r2, c11], "ACTIVE", Some(c11), &set11);
}

/// Every order of a fork, recover and revoke set, once record by record (as far as the order is
/// parent-closed) and once as one file, gives one state.
#[test]
fn all_arrival_orders_give_the_same_state() {
    let (mut w, g) = World::new();
    let r1 = w.rotate(&g).unwrap();
    let rx = w.rotate(&g).unwrap();
    let vx = w.revoke(&rx, RevokeAuthority::Operational).unwrap();
    let c = w.recover(&r1).unwrap();
    let r2 = w.rotate(&c).unwrap();
    let v = w.revoke(&r2, RevokeAuthority::Operational).unwrap();
    let final_revoke = w.revoke(&g, RevokeAuthority::Recovery).unwrap();
    for (set, status) in [
        (vec![g, r1, rx, c, r2, v], "STOPPED"),
        (vec![g, r1, rx, vx, c, final_revoke], "REVOKED"),
        (vec![g, r1, rx, vx, c], "ACTIVE"),
        (vec![g, r1, rx, vx], "CONFLICT"),
    ] {
        let expected = w.holding(&set);
        assert_eq!(expected.state().unwrap().status.as_str(), status);
        let mut closed_orders = 0;
        for order in permutations(&set) {
            assert_eq!(w.holding(&order), expected);
            let mut chain = IdentityChain::new(w.all.identity_id.clone());
            let complete = order.iter().all(|digest| {
                import(&mut chain, std::slice::from_ref(&w.values[digest]))
                    .issues
                    .is_empty()
            });
            if complete {
                closed_orders += 1;
                assert_eq!(chain.state(), expected.state());
            }
        }
        assert!(closed_orders > 1);
    }
}

/// The state of section 3, transcribed with pairwise relations instead of a single walk.
fn oracle(chain: &IdentityChain) -> (&'static str, Option<Digest>) {
    let records = &chain.records;
    let above = |digest: &Digest| -> BTreeSet<Digest> {
        chain
            .path_to(digest)
            .iter()
            .map(|c| c.digest())
            .filter(|d| d != digest)
            .collect()
    };
    let ancestors: BTreeMap<_, _> = records.keys().map(|d| (*d, above(d))).collect();
    let unrelated =
        |a: &Digest, b: &Digest| a != b && !ancestors[a].contains(b) && !ancestors[b].contains(a);
    let any_unrelated = |set: &[Digest]| set.iter().any(|a| set.iter().any(|b| unrelated(a, b)));
    let of = |wanted: &dyn Fn(&RecordBody) -> bool| -> Vec<Digest> {
        let hits = records.iter().filter(|(_, held)| wanted(held.body()));
        hits.map(|(digest, _)| *digest).collect()
    };
    if !of(&|b| {
        matches!(
            b,
            RecordBody::Revoke {
                authority: RevokeAuthority::Recovery,
                ..
            }
        )
    })
    .is_empty()
    {
        return ("REVOKED", None);
    }
    let recovers = of(&|b| matches!(b, RecordBody::Recover { .. }));
    if any_unrelated(&recovers) {
        return ("CONFLICT", None);
    }
    let base = recovers
        .iter()
        .copied()
        .max_by_key(|d| ancestors[d].len())
        .unwrap_or_else(|| of(&|b| matches!(b, RecordBody::Genesis { .. }))[0]);
    let line: Vec<Digest> = records
        .keys()
        .copied()
        .filter(|d| *d == base || ancestors[d].contains(&base))
        .collect();
    if any_unrelated(&line) {
        return ("CONFLICT", None);
    }
    let head = line.into_iter().max_by_key(|d| ancestors[d].len()).unwrap();
    let stopped = matches!(records[&head].body(), RecordBody::Revoke { .. });
    (if stopped { "STOPPED" } else { "ACTIVE" }, Some(head))
}

/// Random record trees, delivered in random batches: same state for every order, the state agrees
/// with the transcription of the table, and nothing that is final is ever undone.
#[test]
fn random_record_sets() {
    let mut rng = Rng(20_261_226);
    let mut seen = BTreeMap::new();
    for _ in 0..150 {
        let (mut w, g) = World::new();
        let mut open = vec![g];
        let mut set = vec![g];
        for _ in 0..rng.below(12) {
            // Mostly extend the newest record, sometimes fork from an older one.
            let parent = if rng.below(4) == 0 {
                open[rng.below(open.len())]
            } else {
                *open.last().unwrap()
            };
            let made = match rng.below(20) {
                0..=10 => w.rotate(&parent),
                11..=16 => {
                    let epochs: Vec<u32> = {
                        let path = w.all.path_to(&parent);
                        let keys = path.iter().filter_map(|c| c.record().body.new_key());
                        let mut epochs: Vec<u32> = keys.map(|(epoch, ..)| epoch).collect();
                        epochs.retain(|_| rng.below(3) == 0);
                        epochs
                    };
                    let key = w.fresh_key();
                    let recovery = recovery_key(w.next_key);
                    let recovery = (rng.below(2) == 0).then_some(&recovery);
                    w.recover_with(&parent, &key, recovery, RecoverReason::DeviceLoss, &epochs)
                }
                17..=18 => w.revoke(&parent, RevokeAuthority::Operational),
                _ => w.revoke(&parent, RevokeAuthority::Recovery),
            };
            let Ok(digest) = made else { continue };
            if set.contains(&digest) {
                continue;
            }
            set.push(digest);
            if !matches!(w.all.records[&digest].body(), RecordBody::Revoke { .. }) {
                open.push(digest);
            }
        }
        let expected = w.holding(&set);
        let state = expected.state().unwrap();
        assert_eq!((state.status.as_str(), state.head), oracle(&expected));
        *seen.entry(state.status.as_str()).or_insert(0) += 1;

        // What is exported for a state is enough to reach it.
        let exported: Vec<_> = expected
            .export_records()
            .iter()
            .map(|c| c.digest())
            .collect();
        let again = w.holding(&exported).state().unwrap();
        assert_eq!((again.status, again.head), (state.status, state.head));

        for _ in 0..4 {
            let mut waiting = set.clone();
            rng.shuffle(&mut waiting);
            let mut chain = IdentityChain::new(w.all.identity_id.clone());
            let mut compromised = BTreeSet::new();
            let mut last = None;
            while !waiting.is_empty() {
                let batch: Vec<Value> = waiting
                    .iter()
                    .take(1 + rng.below(4))
                    .map(|d| w.values[d].clone())
                    .collect();
                import(&mut chain, &batch);
                // Records whose parent is still missing are refused and come again.
                waiting.retain(|digest| chain.record(digest).is_none());
                rng.shuffle(&mut waiting);
                let now = chain.compromised_keys();
                assert!(compromised.is_subset(&now), "compromised is final");
                compromised = now;
                let status = chain.state().map(|s| s.status);
                if last == Some(IdentityStatus::Revoked) {
                    assert_eq!(status, last, "revoked is final");
                }
                last = status;
            }
            assert_eq!(chain, expected);
            let values: Vec<_> = w.values.values().cloned().collect();
            let report = import(&mut chain, &values);
            assert!(report.added.is_empty() && report.issues.is_empty());
        }
    }
    assert_eq!(seen.len(), 4, "all states occur: {seen:?}");
}

#[test]
fn rotate_and_recover_bounds_count_along_the_path_only() {
    let (mut w, g) = World::new();
    let mut tip = g;
    for _ in 0..MAX_ROTATES_IN_A_ROW {
        tip = w.rotate(&tip).unwrap();
    }
    assert_eq!(code(w.rotate(&tip)), "KW-8007");
    // An operational revoke is still possible, and siblings do not count.
    assert!(w.revoke(&tip, RevokeAuthority::Operational).is_ok());
    assert!(w.rotate(&g).is_ok());
    // Seven recovers on one path, after each again 31 rotates, whatever other branches hold.
    for n in 1..=MAX_RECOVERS {
        w.recover(&g).unwrap();
        tip = w.recover(&tip).unwrap();
        assert_eq!(w.all.records[&tip].lineage.epoch, n * RECOVER_EPOCH_STEP);
        for _ in 0..if n == 1 { MAX_ROTATES_IN_A_ROW } else { 1 } {
            tip = w.rotate(&tip).unwrap();
        }
    }
    assert_eq!(code(w.recover(&tip)), "KW-8007");
    assert!(w.recover(&g).is_ok());
    assert!(w.revoke(&tip, RevokeAuthority::Recovery).is_ok());
}

#[test]
fn keys_and_components_never_return_on_one_path() {
    let (mut w, g) = World::new();
    let key = w.fresh_key();
    let r1 = w.rotate_to(&g, &key).unwrap();
    assert_eq!(code(w.rotate_to(&r1, &key)), "KW-8007");
    assert_eq!(code(w.rotate_to(&r1, &small_key(1))), "KW-8007");
    let half = |a: &PublicKey, b: &PublicKey| {
        let at = 1952;
        let bytes = [&a.as_bytes()[..at], &b.as_bytes()[at..]].concat();
        PublicKey::new(Suite::MlDsa65Ed25519, &bytes).unwrap()
    };
    let fresh = w.fresh_key();
    assert_eq!(code(w.rotate_to(&r1, &half(&key, &fresh))), "KW-8007");
    assert_eq!(code(w.rotate_to(&r1, &half(&fresh, &key))), "KW-8007");
    let reason = RecoverReason::DeviceLoss;
    let old_recovery = recovery_key(1);
    let reused = w.recover_with(&r1, &fresh, Some(&old_recovery), reason, &[]);
    assert_eq!(code(reused), "KW-8007");
    // The same key on another branch is judged by the state, not refused.
    let c = w.recover_with(&g, &key, None, reason, &[]).unwrap();
    let state = w.holding(&[g, r1, c]).state().unwrap();
    assert_eq!(state.status, IdentityStatus::Active);
    // It is superseded at epoch 1, and what is compromised once is compromised at every epoch.
    assert_eq!(
        state.key(1, &key.key_id()).unwrap().state,
        KeyState::Compromised
    );
    assert!(state.current_key().is_none());
    assert_eq!(
        w.holding(&[g, r1, c])
            .current_signer()
            .unwrap_err()
            .code_str(),
        "KW-8009"
    );
}

#[test]
fn compromised_epochs_and_algorithm_failure() {
    let (mut w, g) = World::new();
    let r1 = w.rotate(&g).unwrap();
    let reason = RecoverReason::KeyCompromise;
    let key = w.fresh_key();
    for (epochs, expected) in [
        (&[2][..], "KW-8007"),
        (&[0, 65_536], "KW-8007"),
        (&[1, 0], "KW-1001"),
        (&[0, 0], "KW-1001"),
    ] {
        let made = w.recover_with(&r1, &key, None, reason, epochs);
        assert_eq!(code(made), expected, "{epochs:?}");
    }

    let failure = RecoverReason::AlgorithmFailure;
    assert_eq!(
        code(w.recover_with(&r1, &key, None, failure, &[])),
        "KW-8007"
    );
    // K0 small, K1 small, K2 large, K3 small, then the small suite fails: K0, K1 and K3 are out.
    let r2 = w.rotate_to(&r1, &large_key(0)).unwrap();
    let r3 = w.rotate(&r2).unwrap();
    let c = w
        .recover_with(&r3, &large_key(1), None, failure, &[])
        .unwrap();
    let (status, head, keys) = summary(&w.holding(&[g, r1, r2, r3, c]));
    assert_eq!((status, head), ("ACTIVE", Some(c)));
    for (record, compromised) in [(g, true), (r1, true), (r2, false), (r3, true), (c, false)] {
        assert_eq!(keys[&record] == KeyState::Compromised, compromised);
    }
}

#[test]
fn seq_epoch_parent_and_identity_are_computed() {
    let (mut w, g) = World::new();
    let rotate = |w: &mut World, change: &dyn Fn(&mut IdentityRecord)| {
        let body = RecordBody::Rotate {
            epoch: 1,
            key: (&w.fresh_key()).into(),
            purposes: CONTROL.to_vec(),
            accept_until: time("2026-02-01T00:00:00Z"),
        };
        let parent = &w.all.records[&g];
        let mut record = w
            .all
            .unsigned(body, Some(parent), time("2026-01-02T00:00:00Z"));
        change(&mut record);
        let mut value = w.signed(IdentityRecord {
            previous_digest: Some(g),
            ..record.clone()
        });
        value["previous_digest"] = serde_json::to_value(record.previous_digest).unwrap();
        let report = import(&mut w.all, &[value]);
        report.issues.first().map(|issue| issue.error.code_str())
    };
    assert_eq!(rotate(&mut w, &|_| {}), None);
    assert_eq!(rotate(&mut w, &|r| r.seq = 2), Some("KW-8007"));
    for wrong in [0, 2, 65_536] {
        let change = |r: &mut IdentityRecord| {
            if let RecordBody::Rotate { epoch, .. } = &mut r.body {
                *epoch = wrong;
            }
        };
        assert_eq!(rotate(&mut w, &change), Some("KW-8007"));
    }
    let missing = Digest::of_bytes(b"nothing");
    assert_eq!(
        rotate(&mut w, &|r| r.previous_digest = Some(missing)),
        Some("KW-8007")
    );
    let other = IdentityId::from_digest(missing);
    assert_eq!(
        rotate(&mut w, &|r| r.identity_id = other.clone()),
        Some("KW-8007")
    );
    let v = w.revoke(&g, RevokeAuthority::Operational).unwrap();
    assert_eq!(code(w.rotate(&v)), "KW-8007");
    assert_eq!(code(w.recover(&v)), "KW-8007");
    assert_eq!(code(w.revoke(&v, RevokeAuthority::Recovery)), "KW-8007");

    // A genesis whose id is not its hash.
    let mut genesis = w.values[&g].clone();
    genesis["issued_at"] = "2026-01-01T00:00:01Z".into();
    let report = import(&mut w.all, &[genesis]);
    assert_eq!(report.issues[0].error.code_str(), "KW-8007");
    assert!(report.issues[0].record_digest.is_some());
}

/// Of several copies of one record the first good one counts; if none is good there is one issue.
#[test]
fn copies_of_one_record() {
    fn only_good(_: &PublicKey, _: Purpose, _: &[u8], value: &str) -> Result<(), ContractError> {
        if value == "AAAA" {
            Ok(())
        } else {
            Err(ContractError::new(ErrorCode::SignatureInvalid, "bad copy"))
        }
    }
    let (w, g) = World::new();
    let good = w.values[&g].clone();
    let mut bad = good.clone();
    bad["signatures"][0]["value"] = "BBBB".into();
    let run = |values: &[Value]| {
        let mut chain = IdentityChain::new(w.all.identity_id.clone());
        let policy = Policy::builtin();
        chain
            .import_with(
                values,
                Some((&policy, Usage::New)),
                &no_other_identities,
                only_good,
            )
            .unwrap()
    };
    let report = run(&[bad.clone(), good.clone(), bad.clone()]);
    assert_eq!((report.added.len(), report.issues.len()), (1, 0));
    let report = run(&[bad.clone(), bad]);
    assert_eq!((report.added.len(), report.issues.len()), (0, 1));
    assert_eq!(report.issues[0].record_digest, Some(g));
    assert_eq!(report.issues[0].error.code_str(), "KW-1005");
}

/// One issue for each refused digest also holds for records of another identity.
#[test]
fn copies_of_a_foreign_record_are_one_issue() {
    let (w, g) = World::new();
    let genesis = w.values[&g].clone();
    let mut other_genesis = genesis.clone();
    other_genesis["issued_at"] = "2026-01-01T00:00:01Z".into();
    let other = IdentityId::from_digest(Digest::from_bytes([9; 32]));
    let mut chain = IdentityChain::new(other);
    let values = [&genesis, &genesis, &other_genesis, &genesis].map(Value::clone);
    let report = import(&mut chain, &values);
    let issues: Vec<_> = report
        .issues
        .iter()
        .map(|issue| (issue.position, issue.error.code_str()))
        .collect();
    assert_eq!(issues, [(0, "KW-8007"), (2, "KW-8007")]);
    assert_eq!(report.issues[0].record_digest, Some(g));
}

/// `compromised` belongs to the key id: a key that was superseded at epoch 1 is not accepted when
/// it comes back at a later epoch of the surviving branch.
#[test]
fn a_compromised_key_is_compromised_at_every_epoch() {
    let (mut w, g) = World::new();
    let key = w.fresh_key();
    let superseded = w.rotate_to(&g, &key).unwrap();
    let c = w.recover(&g).unwrap();
    let again = w.rotate_to(&c, &key).unwrap();
    let chain = w.holding(&[g, superseded, c, again]);
    let state = chain.state().unwrap();
    assert_eq!(
        (state.status, state.head),
        (IdentityStatus::Active, Some(again))
    );
    for epoch in [1, RECOVER_EPOCH_STEP + 1] {
        let entry = state.key(epoch, &key.key_id()).unwrap();
        assert_eq!(entry.state.as_str(), "compromised");
    }
    assert_eq!(chain.current_signer().unwrap_err().code_str(), "KW-8009");
}

#[test]
fn key_state_names() {
    let until = time("2026-01-01T00:00:00Z");
    let names = [
        KeyState::Active,
        KeyState::Retired {
            accept_until: until,
        },
        KeyState::Compromised,
        KeyState::Inactive,
    ]
    .map(|state| state.as_str());
    assert_eq!(names, ["active", "retired", "compromised", "none"]);
}

/// The policy layer refuses a composite key as recovery key by itself.
#[test]
fn a_composite_recovery_signature_is_refused_without_the_suite_class_check() {
    let error = check_signature(&small_key(1), Purpose::IdentityRecovery, b"m", "AAAA");
    assert_eq!(error.unwrap_err().code_str(), "KW-8002");
}

#[test]
fn acceptance_times_of_a_retired_key() {
    let until = |text: &str| KeyState::Retired {
        accept_until: time(text),
    };
    let state = until("2026-01-01T00:00:10Z");
    let t = time("2026-01-01T00:00:10Z").unix_seconds();
    let first = |state: &KeyState, a, b| state.first_acceptance(a, b).map_err(|e| e.code_str());
    use FirstAcceptance::{Accept, Uncertain};
    assert_eq!(first(&state, t - 5, t - 1), Ok(Accept));
    assert_eq!(first(&state, t - 5, t), Ok(Uncertain));
    assert_eq!(first(&state, i64::MIN, i64::MAX), Ok(Uncertain));
    assert_eq!(first(&state, t, t + 5), Err("KW-8009"));
    assert_eq!(first(&until("2026-01-01T00:00:10.5Z"), t, t), Ok(Accept));
    assert_eq!(first(&KeyState::Active, t, t), Ok(Accept));
    assert_eq!(first(&KeyState::Compromised, 0, 0), Err("KW-8009"));
    assert_eq!(first(&KeyState::Inactive, 0, 0), Err("KW-8009"));

    // Two spellings of one instant are equal here.
    let at = |state: &KeyState, text: &str| state.check_signed_at(&time(text)).is_ok();
    assert!(at(&state, "2026-01-01T00:00:10Z"));
    assert!(at(&state, "2026-01-01T00:00:10.000Z"));
    assert!(at(&until("2026-01-01T00:00:10.0Z"), "2026-01-01T00:00:10Z"));
    assert!(!at(&state, "2026-01-01T00:00:10.000000001Z"));
    assert!(!at(&KeyState::Compromised, "2020-01-01T00:00:00Z"));
    assert!(at(&KeyState::Active, "2099-01-01T00:00:00Z"));
}

#[test]
fn accepting_codes_of_an_identity() {
    let code = |status: IdentityStatus| status.check_accepting().err().map(|e| e.code_str());
    assert_eq!(code(IdentityStatus::Active), None);
    assert_eq!(code(IdentityStatus::Conflict), Some("KW-8008"));
    assert_eq!(code(IdentityStatus::Stopped), Some("KW-8010"));
    assert_eq!(code(IdentityStatus::Revoked), Some("KW-8010"));
}

/// An unreadable registry aborts the import and changes nothing.
#[test]
fn a_registry_failure_is_not_a_refusal() {
    let (w, g) = World::new();
    let mut chain = IdentityChain::new(w.all.identity_id.clone());
    let broken = |_: &PublicKey| Err(ContractError::new(ErrorCode::StorageIo, "gone"));
    let values = [w.values[&g].clone()];
    let error = chain
        .import_with(
            &values,
            Some((&Policy::builtin(), Usage::New)),
            &broken,
            accept_all,
        )
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::StorageIo);
    assert!(chain.is_empty() && chain.state().is_none());
}
