// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prints JSON with the time of whole device operations, artifact sizes and the growth of both
//! with the length of the ledger.
//!
//! Usage:
//! `cargo run --release -p kw-kernel --example measure -- operations [REPEATS]`
//! `cargo run --release -p kw-kernel --example measure -- growth SIZE...`
//! `cargo run --release -p kw-kernel --example measure -- refused [ITEMS]`
//!
//! Each suite runs in its own process, because the peak resident set size and the CPU time are
//! properties of a whole process. In a growing ledger every delivery has a capability of its
//! own, which is the most expensive case.

use kw_contract::*;
use kw_crypto::{Policy, SecretKey, Suite, rng};
use kw_kernel::{
    AdmissionOutcome, DeliveryRequest, Device, DeviceOptions, FixedClock, IssuerTerms, PeerRole,
    RecoverOptions, RecoveryFile, RotateOptions,
};
use serde_json::{Map, Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use zeroize::Zeroizing;

const NOW: i64 = 1_800_000_000;
const SUITES: [Suite; 2] = [Suite::MlDsa87EcdsaP384, Suite::MlDsa65Ed25519];
/// Operations measured at each ledger length.
const SAMPLES: usize = 15;
const RECEIPTS_PER_BUNDLE: usize = 15;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--child", suite, "operations", repeats] => {
            let suite = Suite::from_id(suite).expect("suite id");
            println!("{}", operations(suite, number(repeats)));
        }
        ["--child", suite, "growth", sizes @ ..] => {
            let suite = Suite::from_id(suite).expect("suite id");
            let sizes: Vec<usize> = sizes.iter().map(|size| number(size)).collect();
            println!("{}", growth(suite, &sizes));
        }
        ["--child", suite, "refused", items] => {
            let suite = Suite::from_id(suite).expect("suite id");
            println!("{}", refused(suite, number(items)));
        }
        ["refused"] => parent(&["refused", "4095"]),
        ["refused", _] => parent(&words),
        ["operations"] => parent(&["operations", "10"]),
        ["operations", _] => parent(&words),
        ["growth", _, ..] => parent(&words),
        _ => panic!("usage: measure operations [REPEATS] | growth SIZE... | refused [ITEMS]"),
    }
}

fn number(text: &str) -> usize {
    text.parse().expect("a number")
}

fn parent(arguments: &[&str]) {
    let program = std::env::current_exe().expect("own path");
    let run = |suite: Suite| -> Value {
        let output = std::process::Command::new(&program)
            .args(["--child", suite.id()])
            .args(arguments)
            .stderr(std::process::Stdio::inherit())
            .output()
            .expect("child process");
        assert!(output.status.success(), "the child failed");
        serde_json::from_slice(&output.stdout).expect("child output")
    };
    let report = json!({
        "format": "kw-kernel-measure/1",
        "arguments": arguments,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "debug_assertions": cfg!(debug_assertions),
        "suites": SUITES.map(run),
    });
    println!("{}", serde_json::to_string_pretty(&report).expect("json"));
}

/// Milliseconds by the name of the operation, in the order of the first use: elapsed, and CPU
/// time of the process. On a machine that does other work too, the CPU time is the steadier one;
/// it does not contain waiting for the disk.
#[derive(Default)]
struct Times(Vec<(&'static str, [Vec<f64>; 2])>);

impl Times {
    fn time<T>(&mut self, name: &'static str, f: impl FnOnce() -> T) -> T {
        let (start, (cpu, _)) = (Instant::now(), cpu_and_memory());
        let value = f();
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        let used = (cpu_and_memory().0 - cpu) * 1000.0;
        if !self.0.iter().any(|(known, _)| *known == name) {
            self.0.push((name, Default::default()));
        }
        let entry = self.0.iter_mut().find(|(known, _)| *known == name);
        let (_, [all_elapsed, all_used]) = entry.unwrap();
        all_elapsed.push(elapsed);
        all_used.push(used);
        value
    }

    /// Nearest-rank percentiles.
    fn report(self) -> Value {
        let entries = self.0.into_iter().map(|(name, times)| {
            let [elapsed, used] = times.map(|mut times| {
                times.sort_by(f64::total_cmp);
                [50, 95].map(|percent| {
                    let at = times[(times.len() * percent).div_ceil(100).max(1) - 1];
                    (at * 100.0).round() / 100.0
                })
            });
            let entry = json!({
                "median": elapsed[0],
                "p95": elapsed[1],
                "cpu_median": used[0],
            });
            (name.to_owned(), entry)
        });
        Value::Object(entries.collect::<Map<_, _>>())
    }
}

/// An identity outside any device.
struct Party {
    chain: IdentityChain,
    key: SecretKey,
}

impl Party {
    fn new(suite: Suite) -> Self {
        let policy = Policy::builtin();
        let key = SecretKey::generate(suite).unwrap();
        let recovery = SecretKey::generate(Suite::SlhDsaSha2_192s).unwrap();
        let genesis = IdentityChain::create_genesis(
            &key,
            &recovery,
            &OPERATIONAL_PURPOSES,
            ts(NOW - 86_400),
            &policy,
        )
        .unwrap();
        let records = [genesis.to_value().unwrap()];
        let chain = IdentityChain::load(genesis.identity_id, &records).unwrap();
        Self { chain, key }
    }

    fn id(&self) -> &str {
        self.chain.identity_id().as_str()
    }

    fn file(&self) -> Vec<u8> {
        kw_kernel::identity_files(&self.chain).unwrap().remove(0)
    }

    /// A capability for one delivery of one ration.
    fn capability(&self) -> Vec<u8> {
        let signer = self.chain.current_signer().unwrap();
        let mut envelope = CapabilityEnvelope {
            protocol: CAPABILITY_PROTOCOL.to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            envelope_id: rng::uuid_v4().unwrap(),
            source: CapabilitySource {
                system: SourceSystem::Test,
                contract_version: "aw001-test".to_owned(),
                record_digest: Digest::of_bytes(b"record"),
                assurance: SourceAssurance::NotEstablished,
            },
            authority: CapabilityAuthority {
                issuer_id: signer.identity_id.clone(),
                policy_digest: Digest::of_bytes(b"policy"),
                authorization_digest: Digest::of_bytes(b"authorization"),
            },
            capability: CapabilityGrant {
                ticket_ref: "AW/TEST/ticket-1".to_owned(),
                action: Action::ReleaseResource,
                resource_class: ResourceClass::Food,
                unit: Unit::Ration,
                maximum_quantity: 1,
            },
            constraints: CapabilityConstraints {
                not_before: ts(NOW - 3600),
                expires_at: ts(NOW + 604_800),
                maximum_offline_uses: 1,
                minimum_witnesses: None,
                allow_pending_review: Some(true),
                time_policy: Some(TimePolicy::Strict),
            },
            signature: SignatureBlock::unsigned(signer),
        };
        sign_capability(&mut envelope, &self.key, &Policy::builtin()).unwrap();
        canonicalize_bytes(&serde_json::to_value(&envelope).unwrap()).unwrap()
    }
}

fn ts(unix: i64) -> Timestamp {
    Timestamp::from_datetime_utc(::time::OffsetDateTime::from_unix_timestamp(unix).unwrap())
}

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::new(NOW))
}

fn recovery_file(path: &Path) -> RecoveryFile {
    let passphrase = "measurement passphrase".to_owned();
    RecoveryFile::new(path, Zeroizing::new(passphrase))
}

fn create(root: &Path, suite: Suite) -> Device {
    let options = DeviceOptions {
        name: "measure".to_owned(),
        suite,
    };
    let file = recovery_file(&root.join("recovery.json"));
    Device::create(root.join("device"), &file, clock(), &options).unwrap()
}

fn open(root: &Path) -> Device {
    Device::open_with_clock(root.join("device"), clock()).unwrap()
}

fn terms() -> IssuerTerms {
    IssuerTerms {
        label: "issuer".to_owned(),
        accepted_policy_digests: vec![Digest::of_bytes(b"policy").to_prefixed_hex()],
        accept_unestablished_provenance: true,
        ..IssuerTerms::default()
    }
}

/// Trust, time and stock for any number of deliveries.
fn prepare_device(device: &mut Device, issuer: &Party, witnesses: &[&Party]) {
    device
        .add_trusted_issuer(issuer.id(), &issuer.file(), terms())
        .unwrap();
    for witness in witnesses {
        let roles = [PeerRole::Witness];
        device
            .add_peer(witness.id(), &witness.file(), "witness", &roles)
            .unwrap();
    }
    device.record_time_anchor("measure", NOW, 0).unwrap();
    device
        .register_stock("food", "FOOD", "RATION", 1_000_000)
        .unwrap();
}

fn add_station(receiver: &mut Device, station: &Device) {
    let file = station.export_own_identity().unwrap().remove(0);
    receiver
        .add_peer(
            station.identity_id(),
            &file,
            "station",
            &[PeerRole::Executor],
        )
        .unwrap();
}

fn request(digest: &str, witnesses: &[&Party]) -> DeliveryRequest {
    DeliveryRequest {
        capability_digest: digest.to_owned(),
        item_id: "food".to_owned(),
        quantity: 1,
        evidence_digest: Digest::of_bytes(b"evidence"),
        evidence_kind: EvidenceKind::DeliveryAttestation,
        witness_identity_ids: witnesses.iter().map(|w| w.id().to_owned()).collect(),
    }
}

/// Names of the three steps of a delivery.
type Names = [&'static str; 3];
const SINGLE: Names = ["import_capability", "prepare", "commit"];
const WITNESSED: Names = [
    "import_capability",
    "prepare_2_witnesses",
    "commit_2_witnesses",
];

/// One whole delivery. Returns the digest of the receipt.
fn deliver(
    device: &mut Device,
    issuer: &Party,
    witnesses: &[&Party],
    times: &mut Times,
    names: Names,
) -> String {
    let capability = issuer.capability();
    let report = times.time(names[0], || device.import_capability(&capability).unwrap());
    assert_eq!(report.outcome, AdmissionOutcome::Admitted);
    let request = request(&report.capability.content_digest, witnesses);
    let proposal = times.time(names[1], || device.prepare_delivery(request).unwrap());
    let draft = serde_json::to_vec(&proposal.receipt_draft).unwrap();
    let draft = ReceiptDraft::parse(&draft).unwrap();
    let mut blocks = Vec::new();
    for witness in witnesses {
        let id = witness.chain.identity_id();
        let value = draft
            .sign_witness(id, &witness.key, &Policy::builtin())
            .unwrap();
        blocks.push(SignatureBlock {
            signer: witness.chain.current_signer().unwrap(),
            value,
        });
    }
    let receipt = times.time(names[2], || {
        device
            .commit_delivery(&proposal.proposal_id, blocks)
            .unwrap()
    });
    receipt.receipt_digest
}

fn operations(suite: Suite, repeats: usize) -> Value {
    let started = cpu_and_memory();
    let mut times = Times::default();
    let mut sizes = Map::new();
    let issuer = Party::new(suite);
    let witnesses = [Party::new(suite), Party::new(suite)];
    let witnesses: Vec<&Party> = witnesses.iter().collect();
    sizes.insert("identity_file".to_owned(), issuer.file().len().into());
    sizes.insert("capability".to_owned(), issuer.capability().len().into());

    for round in 0..repeats {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let mut device = times.time("init", || create(root, suite));
        prepare_device(&mut device, &issuer, &witnesses);
        let plain = deliver(&mut device, &issuer, &[], &mut times, SINGLE);
        let witnessed = deliver(&mut device, &issuer, &witnesses, &mut times, WITNESSED);

        let bundle = times.time("export_bundle", || {
            let receipts = [plain.clone()];
            device.export_receipt_bundle(Some(&receipts)).unwrap()
        });
        let bundle = bundle.bundle_json.into_bytes();
        let other = tempfile::tempdir().unwrap();
        let mut receiver = create(other.path(), suite);
        prepare_device(&mut receiver, &issuer, &witnesses);
        add_station(&mut receiver, &device);
        let report = times.time("import_bundle_1_receipt", || {
            receiver.import_receipt_bundle(&bundle).unwrap()
        });
        assert_eq!((report.receipts_imported, report.issues.len()), (1, 0));

        let checkpoint = times.time("checkpoint", || device.create_checkpoint().unwrap());
        times.time("reconcile", || receiver.reconcile().unwrap());
        if round == 0 {
            let receipts = kw_storage::list_receipts(device.storage().connection()).unwrap();
            let length = |digest: &str| {
                let row = receipts.iter().find(|row| row.receipt_digest == digest);
                Value::from(row.unwrap().canonical_json.len())
            };
            sizes.insert("receipt".to_owned(), length(&plain));
            sizes.insert("receipt_2_witnesses".to_owned(), length(&witnessed));
            sizes.insert("bundle_1_receipt".to_owned(), bundle.len().into());
            sizes.insert("checkpoint".to_owned(), checkpoint.len().into());
            let binding = device.interop_bindings(device.identity_id()).unwrap();
            sizes.insert("interop_binding".to_owned(), binding[0].len().into());
            let file = root.join("recovery.json").metadata().unwrap().len();
            sizes.insert("recovery_file".to_owned(), file.into());
            sizes.insert("database_files".to_owned(), database_bytes(root).into());
        }
        times.time("rotate", || {
            let options = RotateOptions {
                suite: None,
                accept_until_unix: NOW + 86_400,
                newer_records: vec![],
            };
            device.rotate_identity(&options, &[]).unwrap()
        });
        let opened = times.time("open_recovery_file", || {
            recovery_file(&root.join("recovery.json")).open().unwrap()
        });
        times.time("recover", || {
            let options = RecoverOptions {
                reason: RecoverReason::DeviceLoss,
                suite: None,
                compromised_epochs: vec![],
                new_recovery_key: false,
                newer_records: device.export_own_identity().unwrap(),
            };
            let sink = recovery_file(&root.join("next.json"));
            device
                .recover_identity(&opened, &options, &sink, &[])
                .unwrap()
        });
        let report = times.time("replay", || device.verify_replay().unwrap());
        assert!(report.chain_ok && report.projections_match);
        drop(device);
        times.time("open", || open(root));
        times.time("open_read_only", || {
            Device::open_existing_readonly(root.join("device")).unwrap()
        });
    }
    json!({
        "suite": suite,
        "milliseconds": times.report(),
        "bytes": sizes,
        "process": used_since(started),
    })
}

fn growth(suite: Suite, sizes: &[usize]) -> Value {
    let started = cpu_and_memory();
    let issuer = Party::new(suite);
    let (root, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (root, other) = (root.path(), other.path());
    let mut device = create(root, suite);
    prepare_device(&mut device, &issuer, &[]);
    let mut receiver = create(other, suite);
    prepare_device(&mut receiver, &issuer, &[]);
    add_station(&mut receiver, &device);

    let mut rows = Vec::new();
    let mut made = 0;
    let mut waiting = Vec::new();
    for &size in sizes {
        let mut times = Times::default();
        while made < size {
            let mut unused = Times::default();
            let measured = size - made <= SAMPLES;
            let times = if measured { &mut times } else { &mut unused };
            waiting.push(deliver(&mut device, &issuer, &[], times, SINGLE));
            made += 1;
            if waiting.len() == RECEIPTS_PER_BUNDLE || made == size {
                let export = times.time("export_bundle", || {
                    device.export_receipt_bundle(Some(&waiting)).unwrap()
                });
                let report = times.time("import_bundle", || {
                    let bundle = export.bundle_json.as_bytes();
                    receiver.import_receipt_bundle(bundle).unwrap()
                });
                assert_eq!(report.receipts_imported as usize, waiting.len());
                assert_eq!(report.issues.len(), 0);
                waiting.clear();
            }
        }
        times.time("status", || device.status().unwrap());
        times.time("time_anchor", || {
            device.record_time_anchor("measure", NOW, 0).unwrap()
        });
        times.time("checkpoint", || device.create_checkpoint().unwrap());
        times.time("reconcile_receiver", || receiver.reconcile().unwrap());
        let report = times.time("replay", || device.verify_replay().unwrap());
        assert!(report.chain_ok && report.projections_match);
        let report = times.time("replay_receiver", || receiver.verify_replay().unwrap());
        assert!(report.chain_ok && report.projections_match);
        drop(device);
        device = times.time("open", || open(root));
        eprintln!("{suite}: {size} deliveries");
        rows.push(json!({
            "deliveries": size,
            "events": device.status().unwrap().event_count,
            "database_bytes": database_bytes(root),
            "receiver_database_bytes": database_bytes(other),
            "receipts_per_bundle": RECEIPTS_PER_BUNDLE,
            "milliseconds": times.report(),
        }));
    }
    json!({"suite": suite, "sizes": rows, "process": used_since(started)})
}

/// What a file full of items that nobody can verify costs: time and growth of the ledger.
fn refused(suite: Suite, items: usize) -> Value {
    let started = cpu_and_memory();
    let (issuer, stranger) = (Party::new(suite), Party::new(suite));
    let root = tempfile::tempdir().unwrap();
    let mut device = create(root.path(), suite);
    prepare_device(&mut device, &issuer, &[]);
    let junk = vec![json!({"protocol": "kw-junk"}); items];
    // Well-formed, from a pinned identity, and with a signature that is not over this content.
    let signed = |by: &Party| serde_json::from_slice::<Value>(&by.capability()).unwrap();
    let mut broken = signed(&issuer);
    broken["capability"]["maximum_quantity"] = 7.into();
    let unknown = signed(&stranger);
    let many = |item: &Value| vec![item.clone(); 1_000_000 / item.to_string().len()];
    let none = Vec::new();
    let mut rows = Map::new();
    for (name, capabilities, receipts) in [
        ("junk_receipts", &none, &junk),
        ("junk_capabilities", &junk, &none),
        ("bad_signatures", &many(&broken), &none),
        ("unknown_signers", &many(&unknown), &none),
    ] {
        let bundle = json!({
            "format": kw_kernel::BUNDLE_FORMAT,
            "bundle_id": new_uuid_v4().unwrap(),
            "created_at_unix": NOW,
            "origin_identity_id": issuer.id(),
            "identity_records": [],
            "capabilities": capabilities,
            "receipts": receipts,
        })
        .to_string();
        let events = device.status().unwrap().event_count;
        let start = Instant::now();
        let report = device.import_receipt_bundle(bundle.as_bytes()).unwrap();
        let seconds = start.elapsed().as_secs_f64();
        assert_eq!(report.issues.len(), capabilities.len() + receipts.len());
        let row = json!({
            "items": report.issues.len(),
            "bundle_bytes": bundle.len(),
            "seconds": (seconds * 1000.0).round() / 1000.0,
            "events": device.status().unwrap().event_count - events,
        });
        rows.insert(name.to_owned(), row);
    }
    json!({"suite": suite, "imports": rows, "process": used_since(started)})
}

/// The database with its journal.
fn database_bytes(root: &Path) -> u64 {
    ["kw.db", "kw.db-wal"]
        .iter()
        .filter_map(|name| root.join("device").join(name).metadata().ok())
        .map(|metadata| metadata.len())
        .sum()
}

/// CPU seconds and peak resident bytes of this process.
fn cpu_and_memory() -> (f64, u64) {
    // SAFETY: getrusage writes one rusage structure; all-zero is a valid value for it.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        usage
    };
    let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
    // Apple systems report bytes, the others KiB.
    let unit = if cfg!(target_vendor = "apple") {
        1
    } else {
        1024
    };
    (
        seconds(usage.ru_utime) + seconds(usage.ru_stime),
        usage.ru_maxrss as u64 * unit,
    )
}

fn used_since((cpu, _): (f64, u64)) -> Value {
    let (now, peak) = cpu_and_memory();
    json!({
        "cpu_seconds": ((now - cpu) * 100.0).round() / 100.0,
        "peak_rss_bytes": peak,
    })
}
