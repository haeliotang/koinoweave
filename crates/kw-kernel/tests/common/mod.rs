// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared by the kernel tests: identities with real keys, devices and signed artifacts.
//!
//! Making an identity takes seconds because of its recovery key. So identities are made once
//! for each test program, and a device is a copy of one of a few device directories.

#![allow(dead_code)]

use ::time::OffsetDateTime;
use kw_contract::*;
use kw_crypto::{Policy, SecretKey, Suite};
use kw_kernel::{
    AdmissionOutcome, DeliveryProposalView, DeliveryRequest, Device, DeviceOptions, FixedClock,
    IssuerTerms, KernelError, PeerRole, ReceiptView, RecoverOptions, RecoverySink, RotateOptions,
};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use tempfile::TempDir;

pub const NOW: i64 = 1_800_000_000;
pub const DAY: i64 = 86_400;
/// The smaller suite, because it is faster.
pub const SUITE: Suite = Suite::MlDsa65Ed25519;

pub fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

pub fn policy_digest() -> Digest {
    Digest::of_bytes(b"test-policy")
}

pub fn new_key() -> SecretKey {
    SecretKey::generate(SUITE).unwrap()
}

/// An identity outside any device: an issuer, a witness or a foreign executor.
pub struct Identity {
    pub chain: IdentityChain,
    pub key: SecretKey,
    pub recovery: SecretKey,
}

impl Identity {
    fn create() -> Self {
        let key = new_key();
        let recovery = SecretKey::generate(Suite::SlhDsaSha2_192s).unwrap();
        let genesis = IdentityChain::create_genesis(
            &key,
            &recovery,
            &OPERATIONAL_PURPOSES,
            ts(NOW - DAY),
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

    pub fn id(&self) -> &str {
        self.chain.identity_id().as_str()
    }

    pub fn signer(&self) -> KeyRef {
        self.chain.current_signer().unwrap()
    }

    pub fn file(&self) -> Vec<u8> {
        records_file(&self.chain)
    }

    /// The chain after a rotation, and the new key.
    pub fn rotated(&self, accept_until: i64) -> (IdentityChain, SecretKey) {
        let key = new_key();
        let record = self
            .chain
            .rotate(
                &self.key,
                &key,
                &OPERATIONAL_PURPOSES,
                ts(accept_until),
                ts(NOW),
                &Policy::builtin(),
            )
            .unwrap();
        (with(&self.chain, &record), key)
    }

    /// The chain after a recovery that declares the first key compromised.
    pub fn recovered(&self) -> (IdentityChain, SecretKey) {
        recover(&self.chain, &self.recovery, &[])
    }

    /// The chain after the recovery key revoked the identity for ever.
    pub fn revoked(&self) -> IdentityChain {
        let head = self.chain.state().unwrap().head.unwrap();
        let record = self
            .chain
            .revoke_final(
                &self.recovery,
                &head,
                RevokeReason::KeyCompromise,
                ts(NOW),
                &Policy::builtin(),
            )
            .unwrap();
        with(&self.chain, &record)
    }

    /// The chain after its operational key stopped the identity.
    pub fn stopped(&self) -> IdentityChain {
        let record = self
            .chain
            .revoke_operational(
                &self.key,
                RevokeReason::KeyCompromise,
                ts(NOW),
                &Policy::builtin(),
            )
            .unwrap();
        with(&self.chain, &record)
    }
}

/// The key in force becomes compromised, and those of the earlier `compromised_epochs`.
pub fn recover(
    chain: &IdentityChain,
    recovery: &SecretKey,
    compromised_epochs: &[u32],
) -> (IdentityChain, SecretKey) {
    let key = new_key();
    let record = chain
        .recover(
            recovery,
            &RecoverPlan {
                parent: chain.state().unwrap().head.unwrap(),
                new_key: &key,
                purposes: &OPERATIONAL_PURPOSES,
                new_recovery_key: None,
                reason: RecoverReason::KeyCompromise,
                compromised_epochs,
                issued_at: ts(NOW),
            },
            &Policy::builtin(),
        )
        .unwrap();
    (with(chain, &record), key)
}

pub fn add(chain: &mut IdentityChain, record: &IdentityRecord) {
    let report = chain
        .import(
            &[record.to_value().unwrap()],
            &Policy::builtin(),
            &no_other_identities,
        )
        .unwrap();
    assert_eq!(report.issues, []);
}

pub fn with(chain: &IdentityChain, record: &IdentityRecord) -> IdentityChain {
    let mut chain = chain.clone();
    add(&mut chain, record);
    chain
}

pub fn records_file(chain: &IdentityChain) -> Vec<u8> {
    let records: Vec<_> = chain.records().iter().map(|c| c.record().clone()).collect();
    IdentityRecordsFile::encode(chain.identity_id(), &records).unwrap()
}

macro_rules! identities {
    ($($name:ident),*) => {$(
        pub fn $name() -> &'static Identity {
            static IDENTITY: LazyLock<Identity> = LazyLock::new(Identity::create);
            &IDENTITY
        }
    )*};
}
identities!(issuer, witness1, witness2, peer);

/// Keeps the recovery key in memory.
#[derive(Default)]
pub struct MemoryRecovery(pub Mutex<Option<(IdentityChain, Vec<u8>)>>);

impl RecoverySink for MemoryRecovery {
    fn check(&self, _: &Path) -> Result<(), KernelError> {
        Ok(())
    }

    fn store(&self, chain: &IdentityChain, key: &SecretKey) -> Result<(), KernelError> {
        *self.0.lock().unwrap() = Some((chain.clone(), key.to_secret_bytes().to_vec()));
        Ok(())
    }
}

impl MemoryRecovery {
    /// What was stored last, as from an opened recovery file.
    pub fn opened(&self) -> OpenedRecovery {
        let stored = self.0.lock().unwrap();
        let (chain, secret) = stored.as_ref().unwrap();
        // As in the real file: records after the last recovery-signed one are not kept.
        let base = chain.recovery_base().unwrap();
        let records: Vec<_> = chain
            .path_to(&base)
            .iter()
            .map(|checked| checked.record().to_value().unwrap())
            .collect();
        OpenedRecovery {
            recovery_key: SecretKey::from_secret_bytes(Suite::SlhDsaSha2_192s, secret).unwrap(),
            chain: IdentityChain::load(chain.identity_id().clone(), &records).unwrap(),
        }
    }
}

/// The recovery file made with device `n`.
pub fn recovery_file(n: usize) -> OpenedRecovery {
    let template = template(n);
    let secret = template.recovery.to_secret_bytes();
    OpenedRecovery {
        recovery_key: SecretKey::from_secret_bytes(Suite::SlhDsaSha2_192s, &secret).unwrap(),
        chain: template.chain.clone(),
    }
}

pub fn rotation() -> RotateOptions {
    RotateOptions {
        suite: None,
        accept_until_unix: NOW + DAY,
        newer_records: vec![],
    }
}

pub fn recovery(reason: RecoverReason) -> RecoverOptions {
    RecoverOptions {
        reason,
        suite: None,
        compromised_epochs: vec![],
        new_recovery_key: false,
        newer_records: vec![],
    }
}

pub fn options() -> DeviceOptions {
    DeviceOptions {
        name: "test".to_owned(),
        suite: SUITE,
    }
}

pub struct Template {
    dir: TempDir,
    pub chain: IdentityChain,
    pub recovery: SecretKey,
}

/// The device directory number `n` before any operation. Different numbers are different
/// identities.
pub fn template(n: usize) -> &'static Template {
    static TEMPLATES: [OnceLock<Template>; 3] = [const { OnceLock::new() }; 3];
    TEMPLATES[n].get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let sink = MemoryRecovery::default();
        let clock = Arc::new(FixedClock::new(NOW - DAY));
        drop(Device::create(dir.path().join("device"), &sink, clock, &options()).unwrap());
        let (chain, secret) = sink.0.into_inner().unwrap().unwrap();
        Template {
            dir,
            chain,
            recovery: SecretKey::from_secret_bytes(Suite::SlhDsaSha2_192s, &secret).unwrap(),
        }
    })
}

/// A new directory with a copy of device `n`.
pub fn device_dir(n: usize) -> TempDir {
    copy_dir(&template(n).dir.path().join("device"))
}

/// A copy of the directory of a device that is not open.
pub fn copy_dir(from: &Path) -> TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let copy = tempfile::tempdir().unwrap();
    std::fs::set_permissions(copy.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
    }
    copy
}

pub fn bare_device(n: usize, clock: &FixedClock) -> (TempDir, Device) {
    let dir = device_dir(n);
    let device = open(&dir, clock);
    (dir, device)
}

pub fn open(dir: &TempDir, clock: &FixedClock) -> Device {
    Device::open_with_clock(dir.path(), Arc::new(clock.clone())).unwrap()
}

pub fn terms() -> IssuerTerms {
    IssuerTerms {
        label: "issuer".to_owned(),
        accepted_policy_digests: vec![policy_digest().to_prefixed_hex()],
        // The test capabilities come from the source system `test`.
        accept_unestablished_provenance: true,
        ..IssuerTerms::default()
    }
}

pub fn trust_issuer(device: &mut Device) {
    device
        .add_trusted_issuer(issuer().id(), &issuer().file(), terms())
        .unwrap();
}

pub fn add_witness(device: &mut Device, witness: &Identity) {
    device
        .add_peer(
            witness.id(),
            &witness.file(),
            "witness",
            &[PeerRole::Witness],
        )
        .unwrap();
}

/// Pin another device as an executor, as an operator does.
pub fn add_station(device: &mut Device, station: &Device) {
    let files = station.export_own_identity().unwrap();
    device
        .add_peer(
            station.identity_id(),
            &files[0],
            "station",
            &[PeerRole::Executor],
        )
        .unwrap();
}

/// A device that trusts [`issuer`] and has a fresh time anchor.
pub fn ready_device(n: usize, clock: &FixedClock) -> (TempDir, Device) {
    let (dir, mut device) = bare_device(n, clock);
    trust_issuer(&mut device);
    device.record_time_anchor("test-anchor", NOW, 0).unwrap();
    (dir, device)
}

/// [`ready_device`] with stock `food-1` and both witnesses.
pub fn station(n: usize, clock: &FixedClock) -> (TempDir, Device) {
    let (dir, mut device) = ready_device(n, clock);
    add_witness(&mut device, witness1());
    add_witness(&mut device, witness2());
    device
        .register_stock("food-1", "FOOD", "RATION", 20)
        .unwrap();
    (dir, device)
}

/// A capability of [`issuer`]: 10 rations, 2 uses, valid for a week.
pub fn capability(edit: impl FnOnce(&mut CapabilityEnvelope)) -> CapabilityEnvelope {
    capability_by(issuer().signer(), &issuer().key, edit)
}

pub fn capability_by(
    signer: KeyRef,
    key: &SecretKey,
    edit: impl FnOnce(&mut CapabilityEnvelope),
) -> CapabilityEnvelope {
    let mut envelope = CapabilityEnvelope {
        protocol: CAPABILITY_PROTOCOL.to_owned(),
        version: PROTOCOL_VERSION.to_owned(),
        envelope_id: new_uuid_v4().unwrap(),
        source: CapabilitySource {
            system: SourceSystem::Test,
            contract_version: "aw001-test".to_owned(),
            record_digest: Digest::of_bytes(b"upstream-record"),
            assurance: SourceAssurance::NotEstablished,
        },
        authority: CapabilityAuthority {
            issuer_id: signer.identity_id.clone(),
            policy_digest: policy_digest(),
            authorization_digest: Digest::of_bytes(b"authorization"),
        },
        capability: CapabilityGrant {
            ticket_ref: "AW/TEST/ticket-1".to_owned(),
            action: Action::ReleaseResource,
            resource_class: ResourceClass::Food,
            unit: Unit::Ration,
            maximum_quantity: 10,
        },
        constraints: CapabilityConstraints {
            not_before: ts(NOW - 3600),
            expires_at: ts(NOW + 604_800),
            maximum_offline_uses: 2,
            minimum_witnesses: None,
            allow_pending_review: Some(true),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: SignatureBlock::unsigned(signer),
    };
    edit(&mut envelope);
    sign_capability(&mut envelope, key, &Policy::builtin()).unwrap();
    envelope
}

pub fn json<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

pub fn admit(device: &mut Device, envelope: &CapabilityEnvelope) -> String {
    let report = device.import_capability(&json(envelope)).unwrap();
    assert_eq!(
        report.outcome,
        AdmissionOutcome::Admitted,
        "{}",
        report.note
    );
    report.capability.content_digest
}

pub fn request(digest: &str, quantity: u64, witnesses: &[&Identity]) -> DeliveryRequest {
    DeliveryRequest {
        capability_digest: digest.to_owned(),
        item_id: "food-1".to_owned(),
        quantity,
        evidence_digest: Digest::of_bytes(b"evidence-photo"),
        evidence_kind: EvidenceKind::DeliveryAttestation,
        witness_identity_ids: witnesses.iter().map(|w| w.id().to_owned()).collect(),
    }
}

pub fn draft(proposal: &DeliveryProposalView) -> ReceiptDraft {
    ReceiptDraft::parse(&json(&proposal.receipt_draft)).unwrap()
}

pub fn sign_as_witness(draft: &ReceiptDraft, id: &str, key: &SecretKey) -> SignatureBlock {
    let id = IdentityId::parse(id).unwrap();
    let slot = draft.witnesses.iter().find(|w| w.identity_id == id);
    SignatureBlock {
        signer: slot.unwrap().clone(),
        value: draft.sign_witness(&id, key, &Policy::builtin()).unwrap(),
    }
}

/// Prepare and commit with the signatures of `witnesses`.
pub fn deliver(
    device: &mut Device,
    digest: &str,
    quantity: u64,
    witnesses: &[&Identity],
) -> ReceiptView {
    let proposal = device
        .prepare_delivery(request(digest, quantity, witnesses))
        .unwrap();
    let draft = draft(&proposal);
    let blocks = witnesses
        .iter()
        .map(|w| sign_as_witness(&draft, w.id(), &w.key))
        .collect();
    device
        .commit_delivery(&proposal.proposal_id, blocks)
        .unwrap()
}

/// A receipt that no device made: `executor` with any `witnesses`.
pub fn foreign_receipt(
    executor: &KeyRef,
    key: &SecretKey,
    capability: &Digest,
    witnesses: &[&Identity],
    signed_at: i64,
    edit: impl FnOnce(&mut ReceiptDraft),
) -> ReceiptEnvelope {
    let mut draft = ReceiptDraft {
        protocol: RECEIPT_PROTOCOL.to_owned(),
        version: PROTOCOL_VERSION.to_owned(),
        receipt_id: new_uuid_v4().unwrap(),
        source_capability_digest: *capability,
        operation_id: new_uuid_v4().unwrap(),
        resource: ReceiptResource {
            resource_class: ResourceClass::Food,
            quantity: 1,
            unit: Unit::Ration,
        },
        execution: ExecutionRecord {
            status: ExecutionStatus::LocallyCompleted,
            evidence_digest: Digest::of_bytes(b"e"),
            evidence_kind: EvidenceKind::DeliveryAttestation,
            time_confidence: TimeConfidence::TrustedAnchor,
            executed_at: ts(NOW),
        },
        privacy: None,
        causality: Causality {
            parent_event_digests: vec![],
        },
        witnesses: witnesses.iter().map(|w| w.signer()).collect(),
        signature: executor.clone(),
    };
    edit(&mut draft);
    let policy = Policy::builtin();
    let values: Vec<_> = witnesses
        .iter()
        .map(|w| draft.sign_witness(w.chain.identity_id(), &w.key, &policy))
        .collect::<Result<_, _>>()
        .unwrap();
    draft
        .complete(&values, ts(signed_at), key, &policy)
        .unwrap()
}

pub fn bundle(
    records: &[&IdentityChain],
    capabilities: &[&CapabilityEnvelope],
    receipts: &[&ReceiptEnvelope],
) -> Vec<u8> {
    let records: Vec<_> = records
        .iter()
        .flat_map(|chain| chain.export_records())
        .map(|checked| checked.record().to_value().unwrap())
        .collect();
    json(&serde_json::json!({
        "format": kw_kernel::BUNDLE_FORMAT,
        "bundle_id": new_uuid_v4().unwrap(),
        "created_at_unix": NOW,
        "origin_identity_id": peer().id(),
        "identity_records": records,
        "capabilities": capabilities,
        "receipts": receipts,
    }))
}

pub fn exported(device: &Device) -> String {
    let export = device.export_receipt_bundle(None).unwrap();
    assert!(export.identity_files.is_empty());
    export.bundle_json
}

pub fn assert_replays(device: &Device) {
    let report = device.verify_replay().unwrap();
    assert!(report.chain_ok);
    assert!(
        report.projections_match,
        "mismatches: {:?}",
        report.mismatches
    );
    assert_eq!(report.digest_live, report.digest_replayed);
}

/// Payloads of all events of a kind.
pub fn events(device: &Device, kind: &str) -> Vec<serde_json::Value> {
    kw_storage::list_events(device.storage().connection())
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .map(|event| serde_json::from_str(&event.payload_json).unwrap())
        .collect()
}

pub fn event_count(device: &Device) -> u64 {
    device.status().unwrap().event_count
}

pub fn authority(device: &Device, digest: &str) -> String {
    let view = device.get_capability(digest).unwrap().unwrap();
    view.authority_state
}

pub fn code<T: std::fmt::Debug>(result: Result<T, KernelError>) -> &'static str {
    result.unwrap_err().code()
}

/// Change the database behind the kernel's back.
pub fn sql(device: &Device, statement: &str) {
    let changed = device
        .storage()
        .connection()
        .execute(statement, [])
        .unwrap();
    assert!(changed > 0, "the tampering must change something");
}
