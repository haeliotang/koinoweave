// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Writes samples signed by this crate in the layout of `fixtures/contract-0.2/README.md` (without
//! `vectors.json`). All keys are made for the run and thrown away.

use crate::support::*;
use kw_contract::*;
use kw_crypto::kdf::KdfParams;
use kw_crypto::{Purpose, SecretKey};
use serde_json::{Value, json};
use std::io;
use std::path::Path;

struct Writer<'a> {
    directory: &'a Path,
    cases: Vec<Value>,
}

impl Writer<'_> {
    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        std::fs::write(self.directory.join(name), bytes)
    }

    fn json(&self, name: &str, value: &Value) -> io::Result<()> {
        let mut text = serde_json::to_string_pretty(value)?;
        text.push('\n');
        self.write(name, text.as_bytes())
    }

    /// `outcome` has the members from `expected` on.
    fn case(
        &mut self,
        id: &str,
        kind: &str,
        bytes: &[u8],
        identities: &[&str],
        forbid: &[&str],
        outcome: Value,
    ) -> io::Result<()> {
        let file = format!("{id}.json");
        self.write(&file, bytes)?;
        let mut case = json!({
            "id": id, "kind": kind, "file": file,
            "identities": identities, "forbid": forbid, "usage": "New",
        });
        for (name, value) in outcome.as_object().unwrap() {
            case[name] = value.clone();
        }
        self.cases.push(case);
        Ok(())
    }
}

fn valid() -> Value {
    json!({"expected": "VALID"})
}

fn invalid(code: &str) -> Value {
    json!({"expected": "INVALID", "error": code})
}

fn state(chain: &IdentityChain) -> Value {
    let state = chain.state().unwrap();
    json!({
        "expected": "STATE", "state": state.status.as_str(), "head": state.head, "issues": [],
    })
}

pub fn write(w: &World, directory: &Path) -> io::Result<()> {
    std::fs::create_dir_all(directory)?;
    let mut out = Writer {
        directory,
        cases: Vec::new(),
    };
    let all = [
        "issuer.json",
        "executor.json",
        "witness1.json",
        "witness2.json",
    ];
    for (name, identity) in all
        .iter()
        .zip([&w.issuer, &w.executor, &w.witness1, &w.witness2])
    {
        out.write(name, &identity.file())?;
    }

    // Artifacts, by both suites, and one refusal for each step that needs a signature.
    let sign = |document: &mut Value, key: &SecretKey, purpose| {
        sign_value(document, key, purpose);
        serde_json::to_vec_pretty(document).unwrap()
    };
    let capability = serde_json::to_value(w.capability())?;
    let compact = serde_json::to_vec(&capability)?;
    out.case(
        "capability-p384",
        "capability",
        &compact,
        &all,
        &[],
        valid(),
    )?;
    let mut small = capability.clone();
    small["authority"]["issuer_id"] = json!(w.executor.id());
    small["signature"] = serde_json::to_value(SignatureBlock::unsigned(w.executor.signer()))?;
    let bytes = sign(&mut small, &w.executor.key, Purpose::CapabilityIssue);
    out.case(
        "capability-ed25519",
        "capability",
        &bytes,
        &all,
        &[],
        valid(),
    )?;
    let forbid = [SMALL.id()];
    let refused = invalid("KW-8002");
    out.case(
        "capability-forbidden",
        "capability",
        &bytes,
        &all,
        &forbid,
        refused,
    )?;
    let bytes = sign(&mut small, &w.executor.key, Purpose::ReceiptExecute);
    let refused = || invalid("KW-1005");
    out.case(
        "capability-other-purpose",
        "capability",
        &bytes,
        &all,
        &[],
        refused(),
    )?;
    let mut changed = capability.clone();
    changed["capability"]["maximum_quantity"] = json!(11);
    let bytes = serde_json::to_vec(&changed)?;
    out.case(
        "capability-changed",
        "capability",
        &bytes,
        &all,
        &[],
        refused(),
    )?;
    let nobody = invalid("KW-1006");
    out.case(
        "capability-unknown",
        "capability",
        &compact,
        &all[1..],
        &[],
        nobody,
    )?;

    let receipt = w.receipt().clone();
    let bytes = serde_json::to_vec(&receipt)?;
    out.case(
        "receipt-two-witnesses",
        "receipt",
        &bytes,
        &all,
        &[],
        valid(),
    )?;
    let mut alone = w.draft();
    alone.witnesses.clear();
    alone.privacy = None;
    let bytes = serde_json::to_vec(&w.complete(&alone))?;
    out.case("receipt-no-witness", "receipt", &bytes, &all, &[], valid())?;
    let draft = receipt.draft();
    let mut values = w.witness_values(&draft);
    values.swap(0, 1);
    let at = time("2026-11-08T12:03:10Z");
    let swapped = draft
        .complete(&values, at, &w.executor.key, &w.policy)
        .unwrap();
    let bytes = serde_json::to_vec(&swapped)?;
    out.case(
        "receipt-swapped-witnesses",
        "receipt",
        &bytes,
        &all,
        &[],
        refused(),
    )?;

    let bytes = w.checkpoint().to_canonical().unwrap();
    out.case(
        "checkpoint",
        "ledger-checkpoint",
        bytes.as_bytes(),
        &all,
        &[],
        valid(),
    )?;
    let bytes = w.binding().to_canonical().unwrap();
    out.case(
        "binding",
        "interop-key-binding",
        bytes.as_bytes(),
        &all,
        &[],
        valid(),
    )?;
    let mut binding: Value = serde_json::from_str(&bytes)?;
    binding["role"] = json!("issuer");
    let bytes = sign(&mut binding, &w.executor.key, Purpose::InteropKeyBinding);
    out.case(
        "binding-bad-proof",
        "interop-key-binding",
        &bytes,
        &all,
        &[],
        refused(),
    )?;

    // Identity sets.
    let mut key_states = Vec::new();
    let mut identity = |out: &mut Writer, id: &str, chain: &IdentityChain| {
        let file = file_of(chain);
        out.case(id, "identity-records", &file, &[], &[], state(chain))?;
        key_states.push(json!({"id": id, "keys": key_rows(chain.state().as_ref())}));
        io::Result::Ok(())
    };
    let now = || time("2026-06-01T00:00:00Z");
    let until = || time("2026-07-01T00:00:00Z");
    let start = &w.executor;
    let genesis = start.chain.records()[0].digest();
    let rotate = |chain: &IdentityChain, old: &SecretKey, new: &SecretKey| {
        let purposes = &OPERATIONAL_PURPOSES;
        chain
            .rotate(old, new, purposes, until(), now(), &w.policy)
            .unwrap()
    };
    identity(&mut out, "identity-genesis", &start.chain)?;
    let (k1, kx, kc, k2) = (
        new_key(SMALL),
        new_key(LARGE),
        new_key(LARGE),
        new_key(SMALL),
    );
    let mut rotated = start.chain.clone();
    let r1 = add(&mut rotated, &rotate(&start.chain, &start.key, &k1));
    identity(&mut out, "identity-rotate", &rotated)?;
    let mut fork = rotated.clone();
    add(&mut fork, &rotate(&start.chain, &start.key, &kx));
    identity(&mut out, "identity-fork", &fork)?;
    let reason = RevokeReason::DeviceLoss;
    let stop = rotated
        .revoke_operational(&k1, reason, now(), &w.policy)
        .unwrap();
    let mut stopped = rotated.clone();
    add(&mut stopped, &stop);
    identity(&mut out, "identity-stopped", &stopped)?;
    let plan = RecoverPlan {
        parent: r1,
        new_key: &kc,
        purposes: &OPERATIONAL_PURPOSES,
        new_recovery_key: None,
        reason: RecoverReason::AlgorithmFailure,
        compromised_epochs: &[0],
        issued_at: now(),
    };
    let recover = rotated.recover(&start.recovery, &plan, &w.policy).unwrap();
    let mut recovered = fork.clone();
    add(&mut recovered, &recover);
    identity(&mut out, "identity-recovered", &recovered)?;
    let mut straight = rotated.clone();
    add(&mut straight, &recover);
    let bytes = file_of(&straight);
    out.case(
        "identity-vouched",
        "identity-records",
        &bytes,
        &[],
        &forbid,
        state(&straight),
    )?;
    let again = rotate(&recovered, &kc, &k2);
    add(&mut recovered, &again);
    identity(&mut out, "identity-rotate-again", &recovered)?;
    let last = start
        .chain
        .revoke_final(&start.recovery, &genesis, reason, now(), &w.policy)
        .unwrap();
    add(&mut recovered, &last);
    identity(&mut out, "identity-revoked", &recovered)?;

    out.json(
        "manifest.json",
        &json!({"format": "kw-fixture-manifest/2", "fixtures": out.cases}),
    )?;
    let states = json!({"format": "kw-key-state-fixtures/1", "cases": key_states});
    out.json("key-states.json", &states)?;

    let phrase = "test-only passphrase";
    let params = KdfParams::default();
    let bytes = seal_recovery_file(&straight, &start.recovery, phrase, params).unwrap();
    out.write("recovery.json", &bytes)?;
    let good = json!({
        "id": "recovery", "file": "recovery.json", "passphrase": phrase, "expected": "VALID",
        "identity_id": start.id(), "key_id": start.recovery.public_key().key_id(),
    });
    let wrong = json!({
        "id": "recovery-wrong-passphrase", "file": "recovery.json", "passphrase": "another phrase",
        "expected": "INVALID", "error": "KW-4004",
    });
    let cases = json!({"format": "kw-recovery-fixtures/1", "cases": [good, wrong]});
    out.json("recovery-cases.json", &cases)?;

    let records: Vec<_> = start
        .chain
        .records()
        .iter()
        .map(|c| c.record().clone())
        .collect();
    out.write(
        "sidecar.json",
        &BindingSidecar::encode(&[w.binding()], &records).unwrap(),
    )?;
    let case = json!({"id": "sidecar", "file": "sidecar.json", "expected": "VALID", "bindings": 1});
    out.json(
        "sidecar-cases.json",
        &json!({"format": "kw-sidecar-fixtures/1", "cases": [case]}),
    )
}
