// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw` — Koinoweave offline edge CLI.
//!
//! A thin operator surface over [`kw_kernel::Device`]. Every command is offline
//! and local; bundles/frames/QR lines are the only cross-device path in v0.1.
//! `kw dev ...` commands are test/demo tooling (key generation, capability
//! issuance, witness signing) and are not part of the deployed protocol.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use getrandom::SysRng;
use kw_contract::{
    Action, CapabilityAuthority, CapabilityConstraints, CapabilityEnvelope, CapabilityGrant,
    CapabilitySignature, CapabilitySource, Digest, EvidenceKind, SourceSystem, TimeConfidence,
    TimePolicy, Timestamp, WitnessSignature, public_key_hex, sign_capability, sign_receipt_witness,
};
use kw_kernel::{
    CapabilityStatus, DeliveryRequest, Device, KernelError, parse_resource_class, parse_unit,
};
use rand_core::UnwrapErr;
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "kw",
    version,
    about = "Koinoweave offline edge CLI (capabilities, deliveries, receipts, replay)"
)]
struct Cli {
    /// Device data directory (created if absent).
    #[arg(
        long,
        global = true,
        env = "KW_DATA_DIR",
        default_value = "./kw-device"
    )]
    data_dir: PathBuf,
    /// Machine-readable JSON output where supported.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Open or create the device directory and print identity material.
    Init {
        #[arg(long, default_value = "koinod")]
        name: String,
    },
    /// Device status summary.
    Status,
    /// Print this device's public key material.
    Pubkey,
    /// Capability issuer trust material.
    Trust {
        #[command(subcommand)]
        cmd: TrustCmd,
    },
    /// Peer device / witness public keys.
    Peer {
        #[command(subcommand)]
        cmd: PeerCmd,
    },
    /// Local time anchors for offline validity-window decisions.
    Time {
        #[command(subcommand)]
        cmd: TimeCmd,
    },
    /// Physical stock registration.
    Stock {
        #[command(subcommand)]
        cmd: StockCmd,
    },
    /// KW-001 capability envelopes.
    Capability {
        #[command(subcommand)]
        cmd: CapabilityCmd,
    },
    /// Two-phase offline delivery (prepare -> witnesses sign -> commit).
    Delivery {
        #[command(subcommand)]
        cmd: DeliveryCmd,
    },
    /// KW-002 execution receipts.
    Receipt {
        #[command(subcommand)]
        cmd: ReceiptCmd,
    },
    /// Offline bundle framing and QR/text exchange (KW-003).
    Bundle {
        #[command(subcommand)]
        cmd: BundleCmd,
    },
    /// Reconcile observed receipts against known capabilities (provisional).
    Reconcile,
    /// Deterministic replay and projection verification.
    Replay,
    /// Opt-in minimal audit export (Traceweave-style carrier).
    Audit {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// `weave-record/1` export and owner/device key declarations (J1a).
    Weave {
        #[command(subcommand)]
        cmd: WeaveCmd,
    },
    /// Test/demo tooling; not part of the deployed protocol.
    Dev {
        #[command(subcommand)]
        cmd: DevCmd,
    },
}

#[derive(Subcommand)]
enum WeaveCmd {
    /// Export the current device state as an L0 weave-record/1 container.
    Export {
        /// Directory or .zip path to create.
        #[arg(long)]
        out: PathBuf,
        /// Record scope: `ledger` (default) or `receipts`.
        #[arg(long, default_value = "ledger")]
        scope: String,
        /// Explicitly start a new manifest chain despite existing history.
        #[arg(long)]
        new_chain: bool,
        /// Test/limit hook: split into chained containers at this record count.
        #[arg(long, hide = true)]
        max_records: Option<usize>,
    },
    /// Operator owner-key operations. Owner keys stay outside the database.
    Owner {
        #[command(subcommand)]
        cmd: OwnerCmd,
    },
}

#[derive(Subcommand)]
enum OwnerCmd {
    /// Create an organization owner key and its self-signed declaration.
    Init {
        /// Private owner-key directory to create (owner.key is 0600).
        #[arg(long)]
        out: PathBuf,
        /// Public keyset directory to give to the receiver (default: <out>.keyset).
        #[arg(long)]
        keyset_out: Option<PathBuf>,
    },
    /// Add the owner co-signature to the device key declaration.
    Cosign {
        /// Private owner-key directory created by `weave owner init`.
        #[arg(long)]
        owner_dir: PathBuf,
        /// Replace an existing device declaration with a new declaration id.
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Subcommand)]
enum TrustCmd {
    Add {
        #[arg(long)]
        issuer_id: String,
        #[arg(long)]
        key_id: String,
        /// Ed25519 public key hex (64 hex characters).
        #[arg(long)]
        public_key: String,
        /// Accepted policy digest, repeatable (`sha256:<64 hex>`).
        #[arg(long = "policy-digest", required = true)]
        policy_digest: Vec<String>,
        #[arg(long)]
        valid_from: Option<String>,
        #[arg(long)]
        valid_until: Option<String>,
    },
    List,
}

#[derive(Subcommand)]
enum PeerCmd {
    Add {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        public_key: String,
        #[arg(long, default_value = "")]
        label: String,
    },
    List,
}

#[derive(Subcommand)]
enum TimeCmd {
    /// Record a trusted time anchor (operator-supplied in v0.1).
    Anchor {
        /// RFC 3339 UTC instant, e.g. 2026-11-08T12:00:00Z.
        #[arg(long)]
        at: String,
        /// Uncertainty bound in seconds.
        #[arg(long, default_value_t = 0)]
        uncertainty: i64,
        #[arg(long, default_value = "operator")]
        source: String,
    },
    Show,
}

#[derive(Subcommand)]
enum StockCmd {
    Add {
        #[arg(long)]
        item_id: String,
        #[arg(long = "class")]
        resource_class: String,
        #[arg(long)]
        unit: String,
        #[arg(long)]
        quantity: u64,
    },
    List,
}

#[derive(Subcommand)]
enum CapabilityCmd {
    Import {
        #[arg(long)]
        file: PathBuf,
    },
    List,
    /// Re-evaluate quarantined capabilities after a time anchor update.
    Recheck,
}

#[derive(Subcommand)]
enum DeliveryCmd {
    /// Reserve stock and produce an unsigned receipt draft for witnesses.
    Prepare {
        /// `sha256:` capability digest.
        #[arg(long)]
        capability: String,
        #[arg(long)]
        item: String,
        #[arg(long)]
        quantity: u64,
        /// `sha256:` digest of the delivery evidence (photo/log hash).
        #[arg(long)]
        evidence_digest: String,
        #[arg(long, default_value = "delivery-attestation")]
        evidence_kind: String,
        /// Declared witness key id, repeatable.
        #[arg(long = "witness-key-id")]
        witness_key_id: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify witness signatures, sign as executor, consume the reservation.
    Commit {
        #[arg(long)]
        proposal: PathBuf,
        /// Witness signature JSON file produced by `kw dev witness-sign`.
        #[arg(long = "witness-sig")]
        witness_sig: Vec<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Cancel {
        #[arg(long)]
        proposal: PathBuf,
    },
    List,
}

#[derive(Subcommand)]
enum ReceiptCmd {
    List,
    /// Export local receipts plus referenced capabilities as an offline bundle.
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Import an offline bundle from another device.
    Import {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum BundleCmd {
    /// Fragment a bundle file into KW-003 frames (JSON array of hex frames).
    Frames {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 220)]
        frame_payload: usize,
    },
    /// Reassemble KW-003 frames into the original bundle file.
    Reassemble {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Encode a file as KWQ1 text lines (QR/NFC/sneakernet carrier).
    Qr {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 600)]
        chunk_size: usize,
    },
    /// Decode KWQ1 text lines back into a file.
    FromQr {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum DevCmd {
    /// Generate a test-only Ed25519 seed file (`0600`, hex).
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Issue a test KW-001 capability envelope with a seed file.
    IssueCapability {
        #[arg(long)]
        issuer_key_file: PathBuf,
        #[arg(long)]
        issuer_id: String,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        policy_digest: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "AW/TEST/ticket-1")]
        ticket_ref: String,
        #[arg(long, default_value_t = 10)]
        max_quantity: u64,
        #[arg(long, default_value_t = 1)]
        max_offline_uses: u32,
        #[arg(long, default_value_t = 0)]
        min_witnesses: u32,
        #[arg(long, default_value = "FOOD")]
        resource_class: String,
        #[arg(long, default_value = "RATION")]
        unit: String,
        /// RFC 3339 UTC. Default: now - 1h.
        #[arg(long)]
        not_before: Option<String>,
        /// RFC 3339 UTC. Default: now + 7 days.
        #[arg(long)]
        expires_at: Option<String>,
    },
    /// Sign a prepared receipt draft as one witness.
    WitnessSign {
        /// Proposal JSON (`kw delivery prepare` output) or a receipt draft JSON.
        #[arg(long)]
        proposal: PathBuf,
        #[arg(long, default_value_t = 0)]
        witness_index: usize,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("kw error: {error}");
        std::process::exit(1);
    }
}

trait KernelResultExt<T> {
    fn kw(self) -> Result<T>;
}

impl<T> KernelResultExt<T> for Result<T, KernelError> {
    fn kw(self) -> Result<T> {
        self.map_err(|error| anyhow!("[{}] {}", error.code(), error.detail()))
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Command::Init { name } => {
            let device = Device::open(&cli.data_dir).kw()?;
            let _ = name;
            println!("device_id: {}", device.device_id());
            println!("device_key_id: {}", device.device_key_id());
            println!("public_key_hex: {}", device.device_public_key_hex());
            println!("data_dir: {}", device.data_dir().display());
        }
        Command::Status => {
            let device = open(&cli.data_dir)?;
            let status = device.status().kw()?;
            if cli.json {
                print_json(&status)?;
            } else {
                println!("device:      {} ({})", status.device_name, status.device_id);
                println!("key_id:      {}", status.device_key_id);
                println!("public_key:  {}", status.device_public_key_hex);
                println!("data_dir:    {}", status.data_dir);
                println!(
                    "events:      {} (last seq {:?})",
                    status.event_count, status.last_event_seq
                );
                println!(
                    "time:        {} interval=[{}, {}] anchor={:?}",
                    status.time.confidence,
                    status.time.earliest_unix,
                    status.time.latest_unix,
                    status.time.anchor_source
                );
                println!("outbox:      {} pending", status.pending_outbox);
                println!("capabilities: {:?}", status.capability_status_counts);
            }
        }
        Command::Pubkey => {
            let device = open(&cli.data_dir)?;
            println!("key_id: {}", device.device_key_id());
            println!("public_key_hex: {}", device.device_public_key_hex());
        }
        Command::Trust { cmd } => match cmd {
            TrustCmd::Add {
                issuer_id,
                key_id,
                public_key,
                policy_digest,
                valid_from,
                valid_until,
            } => {
                let mut device = open(&cli.data_dir)?;
                let valid_from = valid_from.as_deref().map(parse_ts).transpose()?;
                let valid_until = valid_until.as_deref().map(parse_ts).transpose()?;
                device
                    .add_trusted_issuer(
                        issuer_id,
                        key_id,
                        public_key,
                        policy_digest.clone(),
                        valid_from.map(|ts| ts.unix_seconds()),
                        valid_until.map(|ts| ts.unix_seconds()),
                    )
                    .kw()?;
                println!("trusted issuer `{issuer_id}` key `{key_id}`");
            }
            TrustCmd::List => {
                let device = open(&cli.data_dir)?;
                for row in device.list_trusted_issuers().kw()? {
                    println!(
                        "{} key={} policies={:?} revoked={:?}",
                        row.issuer_id, row.key_id, row.accepted_policy_digests, row.revoked_at_unix
                    );
                }
            }
        },
        Command::Peer { cmd } => match cmd {
            PeerCmd::Add {
                key_id,
                public_key,
                label,
            } => {
                let mut device = open(&cli.data_dir)?;
                device.add_peer_key(key_id, public_key, label).kw()?;
                println!("added peer key `{key_id}`");
            }
            PeerCmd::List => {
                let device = open(&cli.data_dir)?;
                for row in device.list_peer_keys().kw()? {
                    println!("{} {} ({})", row.key_id, row.public_key_hex, row.label);
                }
            }
        },
        Command::Time { cmd } => match cmd {
            TimeCmd::Anchor {
                at,
                uncertainty,
                source,
            } => {
                let mut device = open(&cli.data_dir)?;
                let timestamp = parse_ts(at)?;
                let assessment = device
                    .record_time_anchor(source, timestamp.unix_seconds(), *uncertainty)
                    .kw()?;
                if cli.json {
                    print_json(&assessment)?;
                } else {
                    println!(
                        "anchor recorded: confidence={} interval=[{}, {}] uncertainty={}s",
                        assessment.confidence,
                        assessment.earliest_unix,
                        assessment.latest_unix,
                        assessment.uncertainty_seconds
                    );
                }
            }
            TimeCmd::Show => {
                let device = open(&cli.data_dir)?;
                let assessment = device.time_assessment().kw()?;
                if cli.json {
                    print_json(&assessment)?;
                } else {
                    println!("confidence: {}", assessment.confidence);
                    println!("earliest:   {}", assessment.earliest_unix);
                    println!("latest:     {}", assessment.latest_unix);
                    println!("uncertainty:{}s", assessment.uncertainty_seconds);
                    println!("anchor:     {:?}", assessment.anchor_source);
                }
            }
        },
        Command::Stock { cmd } => match cmd {
            StockCmd::Add {
                item_id,
                resource_class,
                unit,
                quantity,
            } => {
                let mut device = open(&cli.data_dir)?;
                let stock = device
                    .register_stock(item_id, resource_class, unit, *quantity)
                    .kw()?;
                if cli.json {
                    print_json(&stock)?;
                } else {
                    println!(
                        "stock `{}` {} {} total={} available={}",
                        stock.item_id,
                        stock.resource_class,
                        stock.unit,
                        stock.total,
                        stock.available
                    );
                }
            }
            StockCmd::List => {
                let device = open(&cli.data_dir)?;
                let stock = device.list_stock().kw()?;
                if cli.json {
                    print_json(&stock)?;
                } else {
                    for item in stock {
                        println!(
                            "{} {} {} total={} reserved={} delivered={} available={}",
                            item.item_id,
                            item.resource_class,
                            item.unit,
                            item.total,
                            item.reserved,
                            item.delivered,
                            item.available
                        );
                    }
                }
            }
        },
        Command::Capability { cmd } => match cmd {
            CapabilityCmd::Import { file } => {
                let mut device = open(&cli.data_dir)?;
                let bytes =
                    std::fs::read(file).with_context(|| format!("read {}", file.display()))?;
                let report = device.import_capability(&bytes).kw()?;
                if cli.json {
                    print_json(&report)?;
                } else {
                    println!(
                        "capability {} -> {} ({})",
                        report.capability.canonical_digest, report.outcome, report.note
                    );
                    if report.capability.status == CapabilityStatus::Quarantined {
                        println!(
                            "quarantined; record a time anchor then run `kw capability recheck`"
                        );
                    }
                }
            }
            CapabilityCmd::List => {
                let device = open(&cli.data_dir)?;
                let capabilities = device.list_capabilities().kw()?;
                if cli.json {
                    print_json(&capabilities)?;
                } else {
                    for cap in capabilities {
                        println!(
                            "{} {} {} {:?} max={} uses={}/{} status={}",
                            cap.envelope_id,
                            cap.resource_class,
                            cap.unit,
                            cap.canonical_digest,
                            cap.maximum_quantity,
                            cap.local_uses,
                            cap.maximum_offline_uses,
                            cap.status
                        );
                    }
                }
            }
            CapabilityCmd::Recheck => {
                let mut device = open(&cli.data_dir)?;
                let reports = device.reevaluate_quarantined().kw()?;
                if cli.json {
                    print_json(&reports)?;
                } else if reports.is_empty() {
                    println!("no quarantined capability became admissible");
                } else {
                    for report in reports {
                        println!(
                            "admitted {} ({})",
                            report.capability.canonical_digest, report.note
                        );
                    }
                }
            }
        },
        Command::Delivery { cmd } => match cmd {
            DeliveryCmd::Prepare {
                capability,
                item,
                quantity,
                evidence_digest,
                evidence_kind,
                witness_key_id,
                out,
            } => {
                let mut device = open(&cli.data_dir)?;
                let request = DeliveryRequest {
                    capability_digest: capability.clone(),
                    item_id: item.clone(),
                    quantity: *quantity,
                    evidence_digest: parse_digest(evidence_digest)?,
                    evidence_kind: parse_evidence_kind(evidence_kind)?,
                    witness_key_ids: witness_key_id.clone(),
                };
                let proposal = device.prepare_delivery(request).kw()?;
                write_json(out, &proposal)?;
                if cli.json {
                    print_json(&proposal)?;
                } else {
                    println!("proposal:  {}", proposal.proposal_id);
                    println!("receipt:   {}", proposal.receipt_id);
                    println!("quantity:  {} (reserved)", proposal.quantity);
                    println!("draft:     {}", out.display());
                    if !proposal.receipt_draft["witnesses"]
                        .as_array()
                        .map(|witnesses| witnesses.is_empty())
                        .unwrap_or(true)
                    {
                        println!("next: hand the draft to witnesses, then `kw delivery commit`");
                    } else {
                        println!("next: `kw delivery commit --proposal {}`", out.display());
                    }
                }
            }
            DeliveryCmd::Commit {
                proposal,
                witness_sig,
                out,
            } => {
                let mut device = open(&cli.data_dir)?;
                let proposal_bytes = std::fs::read(proposal)
                    .with_context(|| format!("read {}", proposal.display()))?;
                let proposal: Value = serde_json::from_slice(&proposal_bytes)?;
                let proposal_id = proposal["proposal_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("proposal file has no proposal_id"))?
                    .to_owned();
                let mut signatures = Vec::new();
                for path in witness_sig {
                    let bytes =
                        std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
                    let signature: WitnessSignature = serde_json::from_slice(&bytes)?;
                    signatures.push(signature);
                }
                let receipt = device.commit_delivery(&proposal_id, signatures).kw()?;
                if let Some(out) = out {
                    write_json(out, &receipt)?;
                }
                if cli.json {
                    print_json(&receipt)?;
                } else {
                    println!("receipt:   {}", receipt.receipt_id);
                    println!("digest:    {}", receipt.receipt_digest);
                    println!("status:    {}", receipt.execution_status);
                    println!("quantity:  {}", receipt.quantity);
                    println!(
                        "witnesses: {}/{} verified",
                        receipt.verified_witness_count, receipt.witness_count
                    );
                }
            }
            DeliveryCmd::Cancel { proposal } => {
                let mut device = open(&cli.data_dir)?;
                let bytes = std::fs::read(proposal)
                    .with_context(|| format!("read {}", proposal.display()))?;
                let proposal: Value = serde_json::from_slice(&bytes)?;
                let proposal_id = proposal["proposal_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("proposal file has no proposal_id"))?;
                device.cancel_delivery(proposal_id).kw()?;
                println!("cancelled proposal `{proposal_id}`; reservation released");
            }
            DeliveryCmd::List => {
                let device = open(&cli.data_dir)?;
                let proposals = device.list_proposals().kw()?;
                if cli.json {
                    print_json(&proposals)?;
                } else {
                    for proposal in proposals {
                        println!(
                            "{} status={} capability={} quantity={} receipt={}",
                            proposal.proposal_id,
                            proposal.status,
                            proposal.capability_digest,
                            proposal.quantity,
                            proposal.receipt_id
                        );
                    }
                }
            }
        },
        Command::Receipt { cmd } => match cmd {
            ReceiptCmd::List => {
                let device = open(&cli.data_dir)?;
                let receipts = device.list_receipts().kw()?;
                if cli.json {
                    print_json(&receipts)?;
                } else {
                    for receipt in receipts {
                        println!(
                            "{} {} qty={} origin={} witnesses={}/{} status={}",
                            receipt.receipt_id,
                            receipt.receipt_digest,
                            receipt.quantity,
                            receipt.origin,
                            receipt.verified_witness_count,
                            receipt.witness_count,
                            receipt.execution_status
                        );
                    }
                }
            }
            ReceiptCmd::Export { out } => {
                let device = open(&cli.data_dir)?;
                let json = device.export_receipt_bundle_json().kw()?;
                std::fs::write(out, json.as_bytes())
                    .with_context(|| format!("write {}", out.display()))?;
                println!("bundle written to {}", out.display());
            }
            ReceiptCmd::Import { file } => {
                let mut device = open(&cli.data_dir)?;
                let bytes =
                    std::fs::read(file).with_context(|| format!("read {}", file.display()))?;
                let report = device.import_receipt_bundle(&bytes).kw()?;
                if cli.json {
                    print_json(&report)?;
                } else {
                    println!(
                        "bundle {}: receipts imported={} duplicate={} rejected={}; capabilities admitted={} quarantined={}",
                        report.bundle_id,
                        report.receipts_imported,
                        report.receipts_duplicate,
                        report.receipts_rejected,
                        report.capabilities_imported,
                        report.capabilities_quarantined
                    );
                    for issue in &report.issues {
                        println!("issue [{}] {}: {}", issue.code, issue.item, issue.detail);
                    }
                }
            }
        },
        Command::Bundle { cmd } => match cmd {
            BundleCmd::Frames {
                input,
                out,
                frame_payload,
            } => {
                let bytes =
                    std::fs::read(input).with_context(|| format!("read {}", input.display()))?;
                let frames = kw_transport::fragment(
                    &bytes,
                    *frame_payload,
                    kw_transport::DEFAULT_MAX_MESSAGE_BYTES,
                )
                .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
                let message_id = frames
                    .first()
                    .map(|frame| frame.message_id)
                    .ok_or_else(|| anyhow!("[KW-5008] empty input"))?;
                let mut encoded = Vec::with_capacity(frames.len());
                for frame in &frames {
                    let encoded_frame = kw_transport::encode_frame(frame)
                        .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
                    encoded.push(hex::encode(encoded_frame));
                }
                write_json(out, &encoded)?;
                println!(
                    "{} frames written to {} (message_id={})",
                    encoded.len(),
                    out.display(),
                    hex::encode(message_id)
                );
            }
            BundleCmd::Reassemble { input, out } => {
                let bytes =
                    std::fs::read(input).with_context(|| format!("read {}", input.display()))?;
                let frames: Vec<String> = serde_json::from_slice(&bytes)?;
                let mut reassembler =
                    kw_transport::Reassembler::new(kw_transport::DEFAULT_MAX_MESSAGE_BYTES, 16);
                let mut body = None;
                for encoded in frames {
                    let frame_bytes = hex::decode(encoded.trim())?;
                    let frame = kw_transport::decode_frame(
                        &frame_bytes,
                        kw_transport::DEFAULT_MAX_MESSAGE_BYTES,
                    )
                    .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
                    if let Some(reassembled) = reassembler
                        .push(frame)
                        .map_err(|e| anyhow!("[{}] {}", e.code(), e))?
                    {
                        body = Some(reassembled);
                    }
                }
                let body = body.ok_or_else(|| anyhow!("[KW-5004] reassembly incomplete"))?;
                std::fs::write(out, &body).with_context(|| format!("write {}", out.display()))?;
                println!("reassembled {} bytes into {}", body.len(), out.display());
            }
            BundleCmd::Qr { input, chunk_size } => {
                let bytes =
                    std::fs::read(input).with_context(|| format!("read {}", input.display()))?;
                let lines = kw_transport::encode_text_bundle(&bytes, *chunk_size)
                    .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
                for line in lines {
                    println!("{line}");
                }
            }
            BundleCmd::FromQr { input, out } => {
                let text = std::fs::read_to_string(input)
                    .with_context(|| format!("read {}", input.display()))?;
                let lines: Vec<String> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect();
                let body = kw_transport::decode_text_bundle(
                    &lines,
                    kw_transport::DEFAULT_MAX_MESSAGE_BYTES,
                )
                .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
                std::fs::write(out, &body).with_context(|| format!("write {}", out.display()))?;
                println!("decoded {} bytes into {}", body.len(), out.display());
            }
        },
        Command::Reconcile => {
            let mut device = open(&cli.data_dir)?;
            let summary = device.reconcile().kw()?;
            if cli.json {
                print_json(&summary)?;
            } else {
                println!("receipts observed: {}", summary.report.receipts_observed);
                println!("conflicts total:   {}", summary.report.conflicts_total);
                println!("report digest:     {}", summary.report.digest);
                for capability in &summary.report.capabilities {
                    println!(
                        "capability {} observed={} quantity={} status={}",
                        capability.capability_digest,
                        capability.receipts_observed,
                        capability.total_quantity,
                        capability.status.as_str()
                    );
                    for conflict in &capability.conflicts {
                        println!(
                            "  [{}] {} observed={} limit={} severity={} receipts={:?}",
                            conflict.conflict_id,
                            conflict.kind.as_str(),
                            conflict.observed,
                            conflict.limit,
                            match conflict.severity {
                                kw_kernel::Severity::Info => "INFO",
                                kw_kernel::Severity::Warning => "WARNING",
                                kw_kernel::Severity::Critical => "CRITICAL",
                            },
                            conflict.receipt_ids
                        );
                    }
                }
                if summary.report.conflicts_total == 0 {
                    println!(
                        "note: no conflict detected in the observed set; this is NOT final settlement"
                    );
                }
            }
        }
        Command::Replay => {
            let device = open(&cli.data_dir)?;
            let report = device.verify_replay().kw()?;
            if cli.json {
                print_json(&report)?;
            } else {
                println!("chain_ok:          {}", report.chain_ok);
                println!("events:            {}", report.events);
                println!("artifacts_verified:{}", report.artifacts_verified);
                println!("digest_live:       {}", report.digest_live);
                println!("digest_replayed:   {}", report.digest_replayed);
                println!("projections_match: {}", report.projections_match);
                for mismatch in &report.mismatches {
                    println!("mismatch: {mismatch}");
                }
            }
            if !report.projections_match {
                bail!("[KW-4006] replay verification failed");
            }
        }
        Command::Audit { out } => {
            let device = open(&cli.data_dir)?;
            let snapshot = device.audit_snapshot().kw()?;
            let json = kw_bridge_trace::export_json(&snapshot)
                .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
            match out {
                Some(path) => {
                    std::fs::write(path, json.as_bytes())
                        .with_context(|| format!("write {}", path.display()))?;
                    println!("audit export written to {}", path.display());
                }
                None => println!("{json}"),
            }
        }
        Command::Weave { cmd } => match cmd {
            WeaveCmd::Export {
                out,
                scope,
                new_chain,
                max_records,
            } => {
                let mut device = open(&cli.data_dir)?;
                let scope = match scope.as_str() {
                    "ledger" => kw_bridge_weave::export::ExportScope::Ledger,
                    "receipts" => kw_bridge_weave::export::ExportScope::Receipts,
                    other => {
                        anyhow::bail!("unknown --scope `{other}` (expected ledger or receipts)")
                    }
                };
                let summary = kw_bridge_weave::export_container(
                    &mut device,
                    out,
                    &kw_bridge_weave::ExportOptions {
                        scope,
                        new_chain: *new_chain,
                        max_records_per_container: max_records.unwrap_or(5000),
                        carry_received: Vec::new(),
                        #[cfg(feature = "test-hooks")]
                        test_local_only: false,
                    },
                )
                .map_err(|e| anyhow::anyhow!("weave export: {e}"))?;
                println!(
                    "exported {} records to {} ({} container(s))",
                    summary.records,
                    summary.path.display(),
                    summary.containers.len()
                );
                if let Some(last) = summary.containers.last()
                    && summary.containers.len() > 1
                {
                    println!("split chain last container: {}", last.display());
                }
                println!("manifest: {}", summary.manifest_digest);
                if let Some(previous) = summary.previous_manifest_digest {
                    println!("previous manifest: {previous}");
                }
                if summary.new_chain {
                    match summary.previous_chain_tip {
                        Some(tip) => {
                            println!("new manifest chain started; previous chain tip: {tip}")
                        }
                        None => println!("new manifest chain started (no previous chain)"),
                    }
                }
            }
            WeaveCmd::Owner { cmd } => match cmd {
                OwnerCmd::Init { out, keyset_out } => {
                    let keyset_out = keyset_out
                        .clone()
                        .unwrap_or_else(|| out.with_extension("keyset"));
                    let now = kw_bridge_weave::wr::now_ts()
                        .map_err(|e| anyhow::anyhow!("timestamp: {e}"))?;
                    let init = kw_bridge_weave::owner::init_owner(out, &keyset_out, &now)
                        .map_err(|e| anyhow::anyhow!("weave owner init: {e}"))?;
                    println!("owner key id: {}", init.owner_key_id);
                    println!(
                        "private owner key (0600): {}",
                        init.owner_key_path.display()
                    );
                    println!("owner declaration: {}", init.declaration_path.display());
                    println!(
                        "keyset to hand to the receiver: {}",
                        init.keyset_path.display()
                    );
                    println!(
                        "Move the owner key off this machine; give only the keyset directory to the receiver."
                    );
                }
                OwnerCmd::Cosign { owner_dir, replace } => {
                    let device = open(&cli.data_dir)?;
                    let now = kw_bridge_weave::wr::now_ts()
                        .map_err(|e| anyhow::anyhow!("timestamp: {e}"))?;
                    let result = kw_bridge_weave::owner::cosign_device(
                        owner_dir,
                        device.data_dir(),
                        &device,
                        &now,
                        *replace,
                    )
                    .map_err(|e| anyhow::anyhow!("weave owner cosign: {e}"))?;
                    println!("owner key id: {}", result.owner_key_id);
                    println!("device key id: {}", result.device_key_id);
                    println!("device declaration: {}", result.declaration_path.display());
                }
            },
        },
        Command::Dev { cmd } => match cmd {
            DevCmd::Keygen { out } => {
                let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
                let seed = signing_key.to_bytes();
                write_secret(out, &hex::encode(seed))?;
                println!("TEST-ONLY key written to {}", out.display());
                println!("public_key_hex: {}", public_key_hex(&signing_key));
            }
            DevCmd::IssueCapability {
                issuer_key_file,
                issuer_id,
                key_id,
                policy_digest,
                out,
                ticket_ref,
                max_quantity,
                max_offline_uses,
                min_witnesses,
                resource_class,
                unit,
                not_before,
                expires_at,
            } => {
                let issuer = read_secret_key(issuer_key_file)?;
                let now = OffsetDateTime::now_utc();
                let not_before = match not_before {
                    Some(value) => parse_ts(value)?,
                    None => Timestamp::from_datetime_utc(now - time::Duration::hours(1)),
                };
                let expires_at = match expires_at {
                    Some(value) => parse_ts(value)?,
                    None => Timestamp::from_datetime_utc(now + time::Duration::days(7)),
                };
                let resource_class = parse_resource_class(resource_class).kw()?;
                let unit = parse_unit(unit).kw()?;
                let mut envelope = CapabilityEnvelope {
                    protocol: "kw-capability".to_owned(),
                    version: "0.1.0".to_owned(),
                    envelope_id: Uuid::new_v4().to_string(),
                    source: CapabilitySource {
                        system: SourceSystem::Test,
                        contract_version: "aw001-test".to_owned(),
                        record_digest: Digest::of_bytes(ticket_ref.as_bytes()),
                    },
                    authority: CapabilityAuthority {
                        issuer_id: issuer_id.clone(),
                        key_id: key_id.clone(),
                        policy_digest: parse_digest(policy_digest)?,
                        authorization_digest: Digest::of_bytes(
                            format!("{issuer_id}:{ticket_ref}").as_bytes(),
                        ),
                    },
                    capability: CapabilityGrant {
                        ticket_ref: ticket_ref.clone(),
                        action: Action::ReleaseResource,
                        resource_class,
                        unit,
                        maximum_quantity: *max_quantity,
                    },
                    constraints: CapabilityConstraints {
                        not_before,
                        expires_at,
                        maximum_offline_uses: *max_offline_uses,
                        minimum_witnesses: (*min_witnesses > 0).then_some(*min_witnesses),
                        allow_pending_review: Some(true),
                        time_policy: Some(TimePolicy::Strict),
                    },
                    signature: CapabilitySignature {
                        algorithm: String::new(),
                        value: String::new(),
                    },
                };
                sign_capability(&mut envelope, &issuer).context("sign capability")?;
                let digest = envelope.digest().context("capability digest")?;
                write_json(out, &envelope)?;
                println!("TEST-ONLY capability written to {}", out.display());
                println!("digest: {}", digest);
                println!("issuer public_key_hex: {}", public_key_hex(&issuer));
            }
            DevCmd::WitnessSign {
                proposal,
                witness_index,
                key_file,
                out,
            } => {
                let witness = read_secret_key(key_file)?;
                let bytes = std::fs::read(proposal)
                    .with_context(|| format!("read {}", proposal.display()))?;
                let value: Value = serde_json::from_slice(&bytes)?;
                let receipt_value = if value.get("receipt_draft").is_some() {
                    value["receipt_draft"].clone()
                } else {
                    value
                };
                let mut receipt: kw_contract::ReceiptEnvelope =
                    serde_json::from_value(receipt_value)
                        .context("proposal does not contain a receipt draft")?;
                sign_receipt_witness(&mut receipt, *witness_index, &witness)
                    .map_err(|e| anyhow!("[{}] {}", e.code(), e.detail()))?;
                let signature = receipt
                    .witnesses
                    .get(*witness_index)
                    .ok_or_else(|| anyhow!("witness index {witness_index} out of range"))?
                    .clone();
                write_json(out, &signature)?;
                println!(
                    "TEST-ONLY witness signature written to {} (key_id={})",
                    out.display(),
                    signature.key_id
                );
            }
        },
    }
    Ok(())
}

fn open(data_dir: &Path) -> Result<Device> {
    Device::open(data_dir).kw()
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    std::fs::write(path, json).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn write_secret(path: &Path, hex_seed: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("write {}", path.display()))?;
    file.write_all(hex_seed.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

fn read_secret_key(path: &Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let seed = hex::decode(text.trim()).context("seed file must contain 32-byte hex")?;
    if seed.len() != 32 {
        bail!("seed file must contain 32 bytes of hex (64 characters)");
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&seed);
    Ok(SigningKey::from_bytes(&bytes))
}

fn parse_ts(value: &str) -> Result<Timestamp> {
    Timestamp::parse(value).map_err(|e| anyhow!("invalid RFC 3339 UTC timestamp `{value}`: {e}"))
}

fn parse_digest(value: &str) -> Result<Digest> {
    Digest::parse_prefixed(value).map_err(|e| anyhow!("invalid digest `{value}`: {e}"))
}

fn parse_evidence_kind(value: &str) -> Result<EvidenceKind> {
    match value.replace('-', "_").to_ascii_uppercase().as_str() {
        "DELIVERY_ATTESTATION" => Ok(EvidenceKind::DeliveryAttestation),
        "SERVICE_ATTESTATION" => Ok(EvidenceKind::ServiceAttestation),
        "DEVICE_DECLARATION" => Ok(EvidenceKind::DeviceDeclaration),
        other => bail!("unknown evidence kind `{other}`"),
    }
}

#[allow(dead_code)]
fn evidence_time_confidence(value: TimeConfidence) -> &'static str {
    value.as_str()
}
