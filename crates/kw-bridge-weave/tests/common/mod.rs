// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A device with one delivery. Making an identity takes seconds because of its recovery key, so
//! each test program makes the device once and every test works on a copy of its directory.

#![allow(dead_code)]

use ::time::OffsetDateTime;
use kw_contract::*;
use kw_crypto::{Policy, SecretKey, Suite};
use kw_kernel::{
    DeliveryRequest, Device, DeviceOptions, FixedClock, IssuerTerms, KernelError, RecoverySink,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::TempDir;

pub const NOW: i64 = 1_800_000_000;
pub const SUITE: Suite = Suite::MlDsa65Ed25519;

pub fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

/// Keeps the recovery key in memory.
#[derive(Default)]
pub struct MemoryRecovery(Mutex<Option<(IdentityChain, Vec<u8>)>>);

impl RecoverySink for MemoryRecovery {
    fn check(&self, _: &Path) -> Result<(), KernelError> {
        Ok(())
    }
    fn store(&self, chain: &IdentityChain, key: &SecretKey) -> Result<(), KernelError> {
        *self.0.lock().unwrap() = Some((chain.clone(), key.to_secret_bytes().to_vec()));
        Ok(())
    }
}

/// An issuer outside any device.
pub struct Issuer {
    pub chain: IdentityChain,
    pub key: SecretKey,
}

impl Issuer {
    pub fn create() -> Self {
        let change = kw_kernel::new_identity(
            BindingRole::Issuer,
            SUITE,
            None,
            NOW - 86_400,
            &Policy::builtin(),
        )
        .unwrap();
        Self {
            chain: change.chain,
            key: change.signing,
        }
    }

    pub fn file(&self) -> Vec<u8> {
        let records: Vec<_> = self
            .chain
            .records()
            .iter()
            .map(|checked| checked.record().clone())
            .collect();
        IdentityRecordsFile::encode(self.chain.identity_id(), &records).unwrap()
    }
}

struct Template {
    dir: TempDir,
    recovery: MemoryRecovery,
}

static TEMPLATE: LazyLock<Template> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let recovery = MemoryRecovery::default();
    let options = DeviceOptions {
        name: "j1".to_owned(),
        suite: SUITE,
    };
    let clock = Arc::new(FixedClock::new(NOW));
    let mut device = Device::create(dir.path().join("device"), &recovery, clock, &options).unwrap();
    fill(&mut device);
    Template { dir, recovery }
});

/// The recovery file of the device.
pub fn opened_recovery() -> OpenedRecovery {
    let stored = TEMPLATE.recovery.0.lock().unwrap();
    let (chain, secret) = stored.as_ref().unwrap();
    OpenedRecovery {
        recovery_key: SecretKey::from_secret_bytes(Suite::SlhDsaSha2_192s, secret).unwrap(),
        chain: chain.clone(),
    }
}

pub fn copy_dir(from: &Path, to: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::create_dir_all(to).unwrap();
    fs::set_permissions(to, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

pub fn open(path: &Path) -> Device {
    Device::open_with_clock(path, Arc::new(FixedClock::new(NOW))).unwrap()
}

/// A new device at `path`: one delivery, and one capability that no receipt references.
pub fn setup_device(path: &Path) -> Device {
    copy_dir(&TEMPLATE.dir.path().join("device"), path);
    open(path)
}

pub fn trust(device: &mut Device, issuer: &Issuer) {
    let terms = IssuerTerms {
        label: "j1-issuer".to_owned(),
        accepted_policy_digests: vec![Digest::of_bytes(b"j1-policy").to_prefixed_hex()],
        accept_unestablished_provenance: true,
        ..IssuerTerms::default()
    };
    let id = issuer.chain.identity_id().as_str();
    device
        .add_trusted_issuer(id, &issuer.file(), terms)
        .unwrap();
}

fn fill(device: &mut Device) {
    let issuer = Issuer::create();
    trust(device, &issuer);
    device.record_time_anchor("j1", NOW, 0).unwrap();
    device
        .register_stock("food-1", "FOOD", "RATION", 10)
        .unwrap();
    let capability = make_capability(&issuer, "AW/TEST/j1", 10);
    device
        .import_capability(&serde_json::to_vec(&capability).unwrap())
        .unwrap();
    let digest = capability.content_digest().unwrap().to_prefixed_hex();
    let proposal = device
        .prepare_delivery(DeliveryRequest {
            capability_digest: digest,
            item_id: "food-1".into(),
            quantity: 2,
            evidence_digest: Digest::of_bytes(b"evidence"),
            evidence_kind: EvidenceKind::DeliveryAttestation,
            witness_identity_ids: vec![],
        })
        .unwrap();
    device
        .commit_delivery(&proposal.proposal_id, vec![])
        .unwrap();
    // J4/L9 fixture: a capability that no receipt references.
    let extra = make_capability(&issuer, "AW/TEST/j1-unreferenced", 5);
    device
        .import_capability(&serde_json::to_vec(&extra).unwrap())
        .unwrap();
}

pub fn make_capability(issuer: &Issuer, ticket: &str, maximum: u64) -> CapabilityEnvelope {
    let signer = issuer.chain.current_signer().unwrap();
    let mut capability = CapabilityEnvelope {
        protocol: CAPABILITY_PROTOCOL.into(),
        version: PROTOCOL_VERSION.into(),
        envelope_id: new_uuid_v4().unwrap(),
        source: CapabilitySource {
            system: SourceSystem::Test,
            contract_version: "test".into(),
            record_digest: Digest::of_bytes(b"r"),
            assurance: SourceAssurance::NotEstablished,
        },
        authority: CapabilityAuthority {
            issuer_id: signer.identity_id.clone(),
            policy_digest: Digest::of_bytes(b"j1-policy"),
            authorization_digest: Digest::of_bytes(b"a"),
        },
        capability: CapabilityGrant {
            ticket_ref: ticket.into(),
            action: Action::ReleaseResource,
            resource_class: ResourceClass::Food,
            unit: Unit::Ration,
            maximum_quantity: maximum,
        },
        constraints: CapabilityConstraints {
            not_before: ts(NOW - 3600),
            expires_at: ts(NOW + 86_400),
            maximum_offline_uses: 2,
            minimum_witnesses: None,
            allow_pending_review: Some(true),
            time_policy: Some(TimePolicy::Strict),
        },
        signature: SignatureBlock::unsigned(signer),
    };
    sign_capability(&mut capability, &issuer.key, &Policy::builtin()).unwrap();
    capability
}

pub fn cosign(
    device: &Device,
    owner: &Path,
    replace: bool,
) -> Result<(), kw_bridge_weave::WeaveError> {
    let now = kw_bridge_weave::wr::now_ts().unwrap();
    kw_bridge_weave::owner::cosign_device(owner, device.data_dir(), device, &now, replace).map(drop)
}

/// An owner key in `root/owner` that has co-signed the device.
pub fn setup_owner(device: &Device, root: &Path) -> PathBuf {
    let owner = root.join("owner");
    let keyset = root.join("owner.keyset");
    let now = kw_bridge_weave::wr::now_ts().unwrap();
    let init = kw_bridge_weave::owner::init_owner(&owner, &keyset, &now).unwrap();
    assert_eq!(init.owner_key_id, {
        let bytes = fs::read(&init.owner_key_path).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&bytes.try_into().unwrap());
        key_id(&key.verifying_key().to_bytes())
    });
    cosign(device, &owner, false).unwrap();
    owner
}

/// `weave-record/1` 2.5, written again here to check the library with it.
pub fn key_id(public: &[u8; 32]) -> String {
    use sha2::Digest as _;
    let digest: String = sha2::Sha256::digest(public)[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("ed25519:{digest}")
}
