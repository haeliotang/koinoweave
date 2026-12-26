// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Shared by the tests and by `examples/write_interop_samples.rs`: identities with real keys,
//! valid artifacts, and signing of arbitrary JSON. All keys are fresh and for tests only.

#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kw_contract::*;
use kw_crypto::weave::WrSecretKey;
use kw_crypto::{Policy, Purpose, SecretKey, Suite, Usage};
use serde_json::{Value, json};
use std::sync::OnceLock;

pub const LARGE: Suite = Suite::MlDsa87EcdsaP384;
pub const SMALL: Suite = Suite::MlDsa65Ed25519;

pub fn time(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap()
}

pub fn new_key(suite: Suite) -> SecretKey {
    SecretKey::generate(suite).unwrap()
}

/// An identity with its secret keys. `recovery` is slow to make: about a second for the key and
/// one for each signature.
pub struct Identity {
    pub chain: IdentityChain,
    pub key: SecretKey,
    pub recovery: SecretKey,
}

impl Identity {
    pub fn create(suite: Suite, purposes: &[Purpose]) -> Self {
        let key = new_key(suite);
        let recovery = new_key(Suite::SlhDsaSha2_192s);
        let genesis = IdentityChain::create_genesis(
            &key,
            &recovery,
            purposes,
            time("2026-01-01T00:00:00Z"),
            &Policy::builtin(),
        )
        .unwrap();
        let mut chain = IdentityChain::new(genesis.identity_id.clone());
        add(&mut chain, &genesis);
        Self {
            chain,
            key,
            recovery,
        }
    }

    pub fn id(&self) -> &IdentityId {
        self.chain.identity_id()
    }

    pub fn signer(&self) -> KeyRef {
        self.chain.current_signer().unwrap()
    }

    pub fn file(&self) -> Vec<u8> {
        file_of(&self.chain)
    }
}

pub fn file_of(chain: &IdentityChain) -> Vec<u8> {
    let records: Vec<_> = chain.records().iter().map(|c| c.record().clone()).collect();
    IdentityRecordsFile::encode(chain.identity_id(), &records).unwrap()
}

/// Import one good record; its digest.
pub fn add(chain: &mut IdentityChain, record: &IdentityRecord) -> Digest {
    let values = [record.to_value().unwrap()];
    let report = chain
        .import(&values, &Policy::builtin(), &no_other_identities)
        .unwrap();
    assert_eq!(report.issues, []);
    record.digest().unwrap()
}

pub struct World {
    /// `id-MLDSA87-ECDSA-P384-SHA512`, every purpose.
    pub issuer: Identity,
    /// `id-MLDSA65-Ed25519-SHA512`, every purpose.
    pub executor: Identity,
    /// Purpose `receipt-witness` only.
    pub witness1: Identity,
    pub witness2: Identity,
    pub wr_key: WrSecretKey,
    pub registry: IdentityRegistry,
    pub policy: Policy,
}

/// Made once for each test program; making recovery signatures takes seconds.
pub fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(World::create)
}

impl World {
    pub fn create() -> Self {
        let witness = [Purpose::IdentityControl, Purpose::ReceiptWitness];
        let (issuer, executor, witness1, witness2) = std::thread::scope(|scope| {
            let issuer = scope.spawn(|| Identity::create(LARGE, &OPERATIONAL_PURPOSES));
            let executor = scope.spawn(|| Identity::create(SMALL, &OPERATIONAL_PURPOSES));
            let witness1 = scope.spawn(|| Identity::create(LARGE, &witness));
            let witness2 = scope.spawn(|| Identity::create(SMALL, &witness));
            (
                issuer.join().unwrap(),
                executor.join().unwrap(),
                witness1.join().unwrap(),
                witness2.join().unwrap(),
            )
        });
        let mut registry = IdentityRegistry::new();
        for identity in [&issuer, &executor, &witness1, &witness2] {
            registry.insert(identity.chain.clone()).unwrap();
        }
        Self {
            issuer,
            executor,
            witness1,
            witness2,
            wr_key: WrSecretKey::generate().unwrap(),
            registry,
            policy: Policy::builtin(),
        }
    }

    pub fn context(&self) -> VerifyContext<'_> {
        VerifyContext::new(&self.registry, &self.policy, Usage::New)
    }

    /// Unsigned, valid in every other respect.
    pub fn unsigned_capability(&self) -> CapabilityEnvelope {
        CapabilityEnvelope {
            protocol: CAPABILITY_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            envelope_id: new_uuid_v4().unwrap(),
            source: CapabilitySource {
                system: SourceSystem::AuthorizedLocalIssuer,
                contract_version: "local/1".to_owned(),
                record_digest: Digest::of_bytes(b"upstream-record"),
                assurance: SourceAssurance::PostQuantum,
            },
            authority: CapabilityAuthority {
                issuer_id: self.issuer.id().clone(),
                policy_digest: Digest::of_bytes(b"policy"),
                authorization_digest: Digest::of_bytes(b"authorization"),
            },
            capability: CapabilityGrant {
                ticket_ref: "AW/2B/ticket-42".to_owned(),
                action: Action::ReleaseResource,
                resource_class: ResourceClass::Food,
                unit: Unit::Ration,
                maximum_quantity: 10,
            },
            constraints: CapabilityConstraints {
                not_before: time("2026-11-07T00:00:00Z"),
                expires_at: time("2026-11-14T00:00:00Z"),
                maximum_offline_uses: 2,
                minimum_witnesses: Some(2),
                allow_pending_review: Some(true),
                time_policy: Some(TimePolicy::Strict),
            },
            signature: SignatureBlock::unsigned(self.issuer.signer()),
        }
    }

    pub fn capability(&self) -> CapabilityEnvelope {
        let mut envelope = self.unsigned_capability();
        sign_capability(&mut envelope, &self.issuer.key, &self.policy).unwrap();
        envelope
    }

    pub fn draft(&self) -> ReceiptDraft {
        ReceiptDraft {
            protocol: RECEIPT_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            receipt_id: new_uuid_v4().unwrap(),
            source_capability_digest: Digest::of_bytes(b"capability"),
            operation_id: new_uuid_v4().unwrap(),
            resource: ReceiptResource {
                resource_class: ResourceClass::Food,
                quantity: 2,
                unit: Unit::Ration,
            },
            execution: ExecutionRecord {
                status: ExecutionStatus::LocallyCompleted,
                evidence_digest: Digest::of_bytes(b"evidence"),
                evidence_kind: EvidenceKind::DeliveryAttestation,
                time_confidence: TimeConfidence::Degraded,
                executed_at: time("2026-11-08T12:00:00Z"),
            },
            privacy: Some(PrivacyRecord {
                disclosure_policy: DisclosurePolicy::Minimal,
                nullifier_scope: None,
                nullifier_hash: None,
            }),
            causality: Causality {
                parent_event_digests: vec![
                    Digest::of_bytes(b"event-1"),
                    Digest::of_bytes(b"event-2"),
                ],
            },
            witnesses: vec![self.witness1.signer(), self.witness2.signer()],
            signature: self.executor.signer(),
        }
    }

    /// The values of the witnesses that `draft` names, in slot order.
    pub fn witness_values(&self, draft: &ReceiptDraft) -> Vec<String> {
        draft
            .witnesses
            .iter()
            .map(|slot| {
                let witness = [&self.witness1, &self.witness2]
                    .into_iter()
                    .find(|w| *w.id() == slot.identity_id)
                    .unwrap();
                draft
                    .sign_witness(witness.id(), &witness.key, &self.policy)
                    .unwrap()
            })
            .collect()
    }

    pub fn complete(&self, draft: &ReceiptDraft) -> ReceiptEnvelope {
        draft
            .complete(
                &self.witness_values(draft),
                time("2026-11-08T12:03:10Z"),
                &self.executor.key,
                &self.policy,
            )
            .unwrap()
    }

    pub fn receipt(&self) -> ReceiptEnvelope {
        self.complete(&self.draft())
    }

    pub fn checkpoint(&self) -> LedgerCheckpoint {
        LedgerCheckpoint::create(
            self.executor.signer(),
            Digest::of_bytes(b"event 1"),
            7,
            Digest::of_bytes(b"event 7"),
            time("2026-11-08T13:00:00Z"),
            &self.executor.key,
            &self.policy,
        )
        .unwrap()
    }

    pub fn binding(&self) -> InteropKeyBinding {
        InteropKeyBinding::create(
            self.executor.signer(),
            BindingRole::Device,
            time("2026-11-08T13:00:00Z"),
            &self.wr_key,
            &self.executor.key,
            &self.policy,
        )
        .unwrap()
    }
}

/// Sign any JSON document at `signature`, valid or not, without using the crate's typed model.
pub fn sign_value(document: &mut Value, key: &SecretKey, purpose: Purpose) {
    let mut message = document.clone();
    message["signature"]
        .as_object_mut()
        .unwrap()
        .remove("value");
    let message = canonicalize_bytes(&message).unwrap();
    let value = kw_crypto::sign(key, purpose, &message, &Policy::builtin()).unwrap();
    document["signature"]["value"] = json!(STANDARD.encode(value));
}

/// Sign an identity record given as JSON, one key for each entry of `signatures`.
pub fn sign_record(record: &mut Value, keys: &[&SecretKey]) {
    let mut message = record.clone();
    message.as_object_mut().unwrap().remove("signatures");
    let message = canonicalize_bytes(&message).unwrap();
    let entries = record["signatures"].as_array_mut().unwrap();
    assert_eq!(entries.len(), keys.len());
    for (entry, key) in entries.iter_mut().zip(keys) {
        let purpose = Purpose::from_name(entry["purpose"].as_str().unwrap()).unwrap();
        let value = kw_crypto::sign(key, purpose, &message, &Policy::builtin()).unwrap();
        entry["value"] = json!(STANDARD.encode(value));
        entry["key_id"] = json!(key.public_key().key_id().as_str());
        entry["suite"] = json!(key.suite().id());
    }
}

pub fn decode(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

pub fn encode(bytes: &[u8]) -> Value {
    json!(STANDARD.encode(bytes))
}

pub fn code_of<T>(result: Result<T, ContractError>) -> &'static str {
    match result {
        Ok(_) => "VALID",
        Err(error) => error.code_str(),
    }
}

/// Rows of `key-states.json`: by (epoch, key id); the same key on two branches is one row, `compromised` first.
pub fn key_rows(state: Option<&IdentityState>) -> Vec<Value> {
    let Some(state) = state else {
        return Vec::new();
    };
    let mut rows: Vec<_> = state
        .keys
        .iter()
        .map(|key| {
            let (name, until) = match &key.state {
                KeyState::Active => ("active", None),
                KeyState::Retired { accept_until } => ("retired", Some(accept_until)),
                KeyState::Compromised => ("compromised", None),
                KeyState::Inactive => ("none", None),
            };
            let row = json!({
                "epoch": key.epoch,
                "key_id": key.key_id,
                "state": name,
                "accept_until": until,
            });
            ((key.epoch, key.key_id.clone()), row)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(|a, b| a.0 == b.0);
    rows.into_iter().map(|(_, row)| row).collect()
}
