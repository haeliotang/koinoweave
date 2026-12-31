// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Every parser of this crate on seeded, structure-aware mutants of valid documents. See
//! `hostile/mutate.rs` for how to run more of them.
//!
//! What is accepted must be, as KW-CJ and including its signatures, one of the originals. For
//! documents that the right key has signed after the mutation, what the parser returns must be
//! all of what the document says.

#[path = "hostile/mutate.rs"]
mod mutate;
#[path = "support/mod.rs"]
mod support;

use kw_contract::*;
use kw_crypto::kdf::KdfParams;
use kw_crypto::{Policy, Purpose, Usage};
use mutate::{LIMITS, Limits, Rng, campaign, check, mutant, mutate_value, repeat_member, respell};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;
use support::{Identity, SMALL, sign_value, time, world};

/// What a document with foreign bytes may be refused with, before local decisions.
const CODES: [&str; 13] = [
    "KW-1001", "KW-1002", "KW-1003", "KW-1004", "KW-1005", "KW-1006", "KW-1011", "KW-1211",
    "KW-8001", "KW-8002", "KW-8003", "KW-8004", "KW-8011",
];

fn value<T: serde::Serialize>(document: &T) -> Value {
    serde_json::to_value(document).unwrap()
}

fn parse<T>(
    input: &[u8],
    limits: &Limits,
    f: impl FnOnce(&[u8]) -> Result<T, ContractError>,
) -> Result<T, &'static str> {
    check(input, limits, ContractError::code_str, f)
}

/// Mutants of `seeds`. `judge` returns the canonical text of what it accepted.
fn only_originals(
    name: &str,
    iterations: u64,
    seeds: &[Value],
    judge: impl Fn(&[u8]) -> Result<String, ContractError>,
) {
    let known: BTreeSet<String> = seeds.iter().map(|s| canonicalize(s).unwrap()).collect();
    for seed in seeds {
        let bytes = seed.to_string().into_bytes();
        let text = parse(&bytes, &LIMITS, &judge).unwrap();
        assert_eq!(text, canonicalize(seed).unwrap());
    }
    let mut accepted = 0;
    campaign(name, iterations, |rng| {
        let index = rng.below(seeds.len());
        if rng.one_in(20) {
            // Another spelling is the same document.
            let text = respell(&seeds[index], rng);
            let got = parse(text.as_bytes(), &LIMITS, &judge).unwrap();
            assert_eq!(got, canonicalize(&seeds[index]).unwrap());
            return;
        }
        let input = mutant(seeds, index, rng);
        match parse(&input, &LIMITS, &judge) {
            Ok(text) => {
                accepted += 1;
                assert!(known.contains(&text), "accepted {}", mutate::shown(&input));
                let read = strict::parse_value(&input).unwrap();
                assert_eq!(canonicalize(&read).unwrap(), text);
            }
            Err(code) => assert!(CODES.contains(&code), "{code}: {}", mutate::shown(&input)),
        }
    });
    println!("  {accepted} mutants were the original");
}

fn capability(bytes: &[u8]) -> Result<String, ContractError> {
    parse_capability(bytes, &world().context()).map(|v| v.canonical_envelope)
}

fn receipt(bytes: &[u8]) -> Result<String, ContractError> {
    let strict = parse_receipt_strict(bytes, &world().context());
    let imported = parse_receipt(bytes, &world().context());
    // The rules differ only in a witness that nobody knows: an import keeps it as unverified.
    match &strict {
        Err(error) if imported.is_ok() => assert_eq!(error.code_str(), "KW-1006"),
        _ => assert_eq!(strict.is_ok(), imported.is_ok()),
    }
    strict.map(|v| v.canonical_envelope)
}

fn checkpoint(bytes: &[u8]) -> Result<String, ContractError> {
    let checkpoint = LedgerCheckpoint::parse(bytes)?;
    checkpoint.verify(&world().context())?;
    checkpoint.to_canonical()
}

fn binding(bytes: &[u8]) -> Result<String, ContractError> {
    let binding = InteropKeyBinding::parse(bytes)?;
    binding.verify(&world().context())?;
    binding.to_canonical()
}

#[test]
fn capabilities() {
    let w = world();
    let mut plain = w.unsigned_capability();
    plain.constraints.minimum_witnesses = None;
    plain.constraints.allow_pending_review = None;
    plain.constraints.time_policy = None;
    plain.authority.issuer_id = w.executor.id().clone();
    plain.signature = SignatureBlock::unsigned(w.executor.signer());
    sign_capability(&mut plain, &w.executor.key, &w.policy).unwrap();
    let seeds = [value(&w.capability()), value(&plain)];
    only_originals("capability", 1200, &seeds, capability);
}

#[test]
fn receipts() {
    let w = world();
    let mut plain = w.draft();
    plain.witnesses.clear();
    plain.privacy = None;
    let seeds = [value(&w.receipt()), value(&w.complete(&plain))];
    only_originals("receipt", 700, &seeds, receipt);
}

#[test]
fn checkpoints_and_bindings() {
    let w = world();
    only_originals("checkpoint", 700, &[value(&w.checkpoint())], checkpoint);
    only_originals("binding", 700, &[value(&w.binding())], binding);
}

type Judge = fn(&[u8]) -> Result<String, ContractError>;

/// The signer itself is hostile: its signature is valid, whatever the document says.
#[test]
fn signed_nonsense() {
    let w = world();
    let cases: [(Value, &Identity, Purpose, Judge); 4] = [
        (
            value(&w.capability()),
            &w.issuer,
            Purpose::CapabilityIssue,
            capability,
        ),
        (
            value(&w.receipt()),
            &w.executor,
            Purpose::ReceiptExecute,
            receipt,
        ),
        (
            value(&w.checkpoint()),
            &w.executor,
            Purpose::LedgerCheckpoint,
            checkpoint,
        ),
        (
            value(&w.binding()),
            &w.executor,
            Purpose::InteropKeyBinding,
            binding,
        ),
    ];
    let mut accepted = 0;
    campaign("signed nonsense", 800, |rng| {
        let (seed, signer, purpose, judge) = rng.pick(&cases);
        let mut document = seed.clone();
        for _ in 0..=rng.below(2) {
            mutate_value(&mut document, std::slice::from_ref(seed), rng);
        }
        let Some(signature) = document.get_mut("signature").and_then(Value::as_object_mut) else {
            return;
        };
        signature.insert("value".to_owned(), json!(""));
        if canonicalize(&document).is_err() {
            return;
        }
        sign_value(&mut document, &signer.key, *purpose);
        let input = respell(&document, rng);
        match parse(input.as_bytes(), &LIMITS, judge) {
            Ok(text) => {
                accepted += 1;
                assert_eq!(text, canonicalize(&document).unwrap());
            }
            Err(code) => assert!(CODES.contains(&code), "{code}: {document}"),
        }
    });
    println!("  {accepted} signed mutants are valid documents");
    assert!(accepted > 0, "the signature never verified");
}

/// Two identities with every kind of record, and a fork.
struct Chains {
    /// Record files that are parent-closed, and one that holds everything.
    files: Vec<(IdentityId, Vec<Value>)>,
}

static CHAINS: LazyLock<Chains> = LazyLock::new(|| {
    let policy = Policy::builtin();
    let purposes = &OPERATIONAL_PURPOSES;
    let mut files = Vec::new();
    for last in ["recover", "revoke"] {
        let identity = Identity::create(SMALL, purposes);
        let mut chain = identity.chain.clone();
        let rotate = |minute: u32| {
            let key = support::new_key(SMALL);
            let at = time(&format!("2026-02-01T00:0{minute}:00Z"));
            let until = time("2026-03-01T00:00:00Z");
            let record = identity
                .chain
                .rotate(&identity.key, &key, purposes, until, at, &policy);
            record.unwrap()
        };
        let (first, second) = (rotate(1), rotate(2));
        let parent = support::add(&mut chain, &first);
        support::add(&mut chain, &second);
        let key = support::new_key(SMALL);
        let at = time("2026-04-01T00:00:00Z");
        let record = if last == "recover" {
            let plan = RecoverPlan {
                parent,
                new_key: &key,
                purposes,
                new_recovery_key: None,
                reason: RecoverReason::KeyCompromise,
                compromised_epochs: &[0],
                issued_at: at,
            };
            chain.recover(&identity.recovery, &plan, &policy)
        } else {
            chain.revoke_final(
                &identity.recovery,
                &parent,
                RevokeReason::Other,
                at,
                &policy,
            )
        };
        support::add(&mut chain, &record.unwrap());
        let records = chain.records();
        let records = records.iter().map(|c| c.record().to_value().unwrap());
        files.push((chain.identity_id().clone(), records.collect()));
    }
    Chains { files }
});

fn records_file(id: &IdentityId, records: &[Value]) -> Value {
    json!({"format": IDENTITY_RECORDS_FORMAT, "identity_id": id, "records": records})
}

#[test]
fn identity_records() {
    let files = &CHAINS.files;
    let seeds: Vec<Value> = files
        .iter()
        .map(|(id, records)| records_file(id, records))
        .collect();
    let known: BTreeSet<String> = files
        .iter()
        .flat_map(|(_, records)| records)
        .map(|record| canonicalize(record).unwrap())
        .collect();
    let codes = ["KW-5007", "KW-8007", "KW-1001", "KW-1006"];
    let mut stored = 0;
    campaign("identity records", 200, |rng| {
        let index = rng.below(seeds.len());
        let input = mutant(&seeds, index, rng);
        let id = &files[index].0;
        let mut registry = IdentityRegistry::new();
        registry.pin(id);
        let result = parse(&input, &LIMITS, |bytes| {
            let file = IdentityRecordsFile::parse(bytes)?;
            registry.import(&file.identity_id, &file.records, &Policy::builtin())
        });
        let report = match result {
            Ok(report) => report,
            Err(code) => {
                assert!(codes.contains(&code), "{code}: {}", mutate::shown(&input));
                assert!(registry.chain(id).is_none_or(|chain| chain.is_empty()));
                return;
            }
        };
        for issue in &report.issues {
            let code = issue.error.code_str();
            assert!(CODES.contains(&code) || codes.contains(&code), "{code}");
        }
        let chain = registry.chain(id).unwrap();
        let mut records = Vec::new();
        for checked in chain.records() {
            let record = checked.record().to_value().unwrap();
            let text = canonicalize(&record).unwrap();
            assert!(known.contains(&text), "stored {text}");
            records.push(record);
        }
        stored += records.len();
        // The state follows from the records alone, in any order.
        records.reverse();
        let again = IdentityChain::load(id.clone(), &records).unwrap();
        assert_eq!(chain.state(), again.state());
    });
    println!("  {stored} records stored, all of them originals");
}

#[test]
fn sidecars() {
    let w = world();
    let records: Vec<_> = w.executor.chain.records();
    let records: Vec<_> = records.iter().map(|c| c.record().clone()).collect();
    let bytes = BindingSidecar::encode(&[w.binding()], &records).unwrap();
    let seed = strict::parse_value(&bytes).unwrap();
    let known: BTreeSet<String> = seed
        .as_array()
        .unwrap()
        .iter()
        .map(|item| canonicalize(item).unwrap())
        .collect();
    let seeds = [seed];
    campaign("sidecar", 600, |rng| {
        let input = mutant(&seeds, 0, rng);
        let result = parse(&input, &LIMITS, BindingSidecar::parse);
        for item in result.iter().flat_map(|sidecar| &sidecar.bindings) {
            let bytes = canonicalize_bytes(item).unwrap();
            if let Ok(text) = parse(&bytes, &LIMITS, binding) {
                assert!(known.contains(&text), "accepted {text}");
            }
        }
        if let Err(code) = result {
            assert!(CODES.contains(&code) || code == "KW-5007", "{code}");
        }
    });
}

/// Most mutants are refused before the key derivation, which is slow on purpose. It may use up to
/// 512 MiB, in memory that the counting allocator sees.
#[test]
fn recovery_files() {
    const PASSPHRASE: &str = "correct horse battery staple";
    let identity = &world().executor;
    let params = KdfParams::new(65536, 3, 4).unwrap();
    let bytes =
        seal_recovery_file(&identity.chain, &identity.recovery, PASSPHRASE, params).unwrap();
    let seeds = [strict::parse_value(&bytes).unwrap()];
    let original = canonicalize(&seeds[0]).unwrap();
    let limits = Limits {
        time: Duration::from_secs(120),
        per_byte: 200,
        fixed: 600 << 20,
    };
    let codes = [
        "KW-1001", "KW-1002", "KW-1005", "KW-4004", "KW-8004", "KW-8006", "KW-8007",
    ];
    campaign("recovery file", 20, |rng| {
        let input = mutant(&seeds, 0, rng);
        match parse(&input, &limits, |bytes| {
            open_recovery_file(bytes, PASSPHRASE)
        }) {
            Ok(opened) => {
                let read = strict::parse_value(&input).unwrap();
                assert_eq!(canonicalize(&read).unwrap(), original);
                assert_eq!(opened.chain.identity_id(), identity.id());
            }
            Err(code) => assert!(codes.contains(&code), "{code}: {}", mutate::shown(&input)),
        }
    });
}

// -- strict JSON against another judge --------------------------------------------------------

/// A value as serde_json reads it, but without repeated members.
struct NoRepeats;

impl<'de> serde::Deserialize<'de> for NoRepeats {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoRepeats)
    }
}

macro_rules! scalars {
    ($($name:ident: $type:ty),*) => {$(
        fn $name<E>(self, _: $type) -> Result<NoRepeats, E> {
            Ok(NoRepeats)
        }
    )*};
}

impl<'de> serde::de::Visitor<'de> for NoRepeats {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }

    scalars!(visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64, visit_str: &str);

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<Self, A::Error> {
        while items.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut members: A) -> Result<Self, A::Error> {
        let mut names = BTreeSet::new();
        while let Some((name, _)) = members.next_entry::<String, Self>()? {
            if !names.insert(name) {
                return Err(serde::de::Error::custom("repeated"));
            }
        }
        Ok(self)
    }
}

/// Section 4 of the design, decided by serde_json and a scan of the tokens.
fn reference(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<NoRepeats>(bytes).ok()?;
    let (mut depth, mut deepest, mut quoted, mut at) = (0, 0, false, 0);
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if quoted => at += 1,
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'{' | b'[' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' => depth -= 1,
            b'-' | b'0'..=b'9' => {
                let number = |b: &u8| b"+-.eE0123456789".contains(b);
                let length = bytes[at..].iter().take_while(|b| number(b)).count();
                let token = std::str::from_utf8(&bytes[at..at + length]).unwrap();
                let exact = token.parse::<i128>().ok()?;
                let plain = exact.to_string() == token;
                if !plain || exact < i128::from(i64::MIN) || exact > i128::from(u64::MAX) {
                    return None;
                }
                at += length - 1;
            }
            _ => {}
        }
        at += 1;
    }
    if deepest > strict::MAX_DEPTH {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

/// A document with everything JSON has.
fn any_document(rng: &mut Rng, depth: usize) -> Value {
    match rng.below(if depth > 4 { 5 } else { 9 }) {
        0 => Value::Null,
        1 => json!(rng.one_in(2)),
        2 => json!(rng.next()),
        3 => json!(rng.next() as i64),
        4 => json!(["", "a", "é\u{10ffff}", "\0\u{7f}\u{2028}", "\\\"/"][rng.below(5)]),
        5 | 6 => (0..rng.below(5))
            .map(|_| any_document(rng, depth + 1))
            .collect(),
        _ => {
            let mut members = serde_json::Map::new();
            for _ in 0..rng.below(5) {
                let name = ["a", "A", "", "é", "a\0", "\u{e000}", "\u{10000}"][rng.below(7)];
                members.insert(name.to_owned(), any_document(rng, depth + 1));
            }
            Value::Object(members)
        }
    }
}

#[test]
fn strict_json_agrees_with_another_judge() {
    let (mut good, mut bad) = (0, 0);
    campaign("strict JSON", 12_000, |rng| {
        let document = json!({"a": any_document(rng, 1), "b": any_document(rng, 1)});
        let input = match rng.below(5) {
            0 => respell(&document, rng).into_bytes(),
            1 => {
                let input = repeat_member(&document, rng).into_bytes();
                let result = parse(&input, &LIMITS, strict::parse_value);
                assert_eq!(result.unwrap_err(), "KW-1001", "{}", mutate::shown(&input));
                input
            }
            2 => mutant(std::slice::from_ref(&document), 0, rng),
            _ => {
                let text = document.to_string().into_bytes();
                mutate::mutate_bytes(&text, &[&text], rng)
            }
        };
        let got = parse(&input, &LIMITS, strict::parse_value);
        let expected = reference(&input);
        match (&got, &expected) {
            (Ok(value), Some(reference)) => {
                good += 1;
                assert_eq!(value, reference);
                // KW-CJ is a fixed point.
                if let Ok(text) = canonicalize_bytes(value) {
                    let again = strict::parse_value(&text).unwrap();
                    assert_eq!(canonicalize_bytes(&again).unwrap(), text);
                    assert_eq!(&again, value);
                }
            }
            (Err("KW-1001"), None) => bad += 1,
            _ => panic!("{got:?}, expected {expected:?}: {}", mutate::shown(&input)),
        }
    });
    assert!(good > 0 && bad > 0);
    println!("  {good} accepted, {bad} refused by both");
}

/// Signature values, whatever their length, and tightened policies: never more than the original.
#[test]
fn signature_values() {
    let w = world();
    let capability = value(&w.capability());
    let original = support::decode(&capability["signature"]["value"]);
    let context = VerifyContext::new(&w.registry, &w.policy, Usage::New);
    campaign("signature value", 1000, |rng| {
        let changed = mutate::mutate_bytes(&original, &[&original], rng);
        if changed == original {
            return;
        }
        let mut document = capability.clone();
        document["signature"]["value"] = support::encode(&changed);
        let input = document.to_string();
        let result = parse(input.as_bytes(), &LIMITS, |bytes| {
            parse_capability(bytes, &context)
        });
        let code = result.map(drop).unwrap_err();
        assert!(["KW-1005", "KW-1001"].contains(&code), "{code}");
    });
}
