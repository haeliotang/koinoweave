// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `kw` — Koinoweave offline edge CLI.
//!
//! A thin operator surface over [`kw_kernel::Device`]. Every command is offline
//! and local; bundles/frames/QR lines are the only cross-device path.
//! `kw dev ...` commands are test/demo tooling (open keys, capability
//! issuance, witness signing) and are not part of the deployed protocol.
//!
//! Exit codes: 0 success, 1 error (`kw error: [CODE] ...`), 2 wrong usage, 3 weave import
//! waiting for trust, 4 weave import accepted as a fork. An import of several records that
//! refused one of them ends with 1, although the others are stored.

// Text from others reaches the terminal only through `say!` and `complain!`.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod args;
mod dev;
mod identity;
mod io;
mod weave;
mod weave2;

use anyhow::{Result, anyhow, bail};
use args::*;
use clap::Parser;
use io::*;
use kw_contract::{EvidenceKind, MAX_ARTIFACT_BYTES, MAX_CARRIER_BYTES, SignatureBlock};
use kw_kernel::{CapabilityStatus, DeliveryRequest};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The largest message as frames in a pretty JSON array of hex, cut into the most frames there
/// can be: each has its header, and quotes, comma, newline and indentation around it.
const MAX_FRAMES_FILE: usize = 2 * kw_transport::DEFAULT_MAX_MESSAGE_BYTES
    + MAX_FRAMES * (2 * kw_transport::FRAME_HEADER_LEN + 8)
    + 8;
/// The frame count is a 16-bit field.
const MAX_FRAMES: usize = u16::MAX as usize;
/// The same for text lines (`bundle qr`), whose headers are longer.
const MAX_TEXT_FILE: usize = 2 * kw_transport::DEFAULT_MAX_MESSAGE_BYTES + MAX_FRAMES * 128;

fn main() {
    finish(match run() {
        Ok(()) => 0,
        Err(error) => {
            complain!("kw error: {error}");
            1
        }
    });
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Command::Init {
            recovery,
            passphrase_file,
            name,
            suite,
        } => identity::init(&cli, recovery, passphrase_file.as_deref(), name, suite)?,
        Command::Status => {
            let device = open(&cli.data_dir)?;
            let status = device.status().kw()?;
            if cli.json {
                print_json(&status)?;
            } else {
                say!("device:      {}", status.device_name);
                say!(
                    "identity:    {} ({})",
                    status.identity_id,
                    status.identity_state
                );
                say!(
                    "key_id:      {} (epoch {})",
                    status.key_id,
                    status.key_epoch
                );
                say!("suite:       {}", status.suite);
                say!("wr_key_id:   {}", status.wr_key_id);
                say!("data_dir:    {}", status.data_dir);
                say!(
                    "events:      {} (last seq {:?})",
                    status.event_count,
                    status.last_event_seq
                );
                say!(
                    "time:        {} interval=[{}, {}] anchor={:?}",
                    status.time.confidence,
                    status.time.earliest_unix,
                    status.time.latest_unix,
                    status.time.anchor_source
                );
                say!("outbox:      {} pending", status.pending_outbox);
                say!("capabilities: {:?}", status.capability_status_counts);
                say_unaccepted(&status.unaccepted_receipts);
                identity::warn_unusable(&status);
            }
        }
        Command::Identity { cmd } => identity::identity(&cli, cmd)?,
        Command::Keystore { cmd } => identity::keystore(&cli, cmd)?,
        Command::CryptoPolicy { cmd } => identity::crypto_policy(&cli, cmd)?,
        Command::Ledger {
            cmd: LedgerCmd::Checkpoint { cmd },
        } => identity::checkpoint(&cli, cmd)?,
        Command::Trust { cmd } => identity::trust(&cli, cmd)?,
        Command::Peer { cmd } => identity::peer(&cli, cmd)?,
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
                    say!(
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
                    say!("confidence: {}", assessment.confidence);
                    say!("earliest:   {}", assessment.earliest_unix);
                    say!("latest:     {}", assessment.latest_unix);
                    say!("uncertainty:{}s", assessment.uncertainty_seconds);
                    say!("anchor:     {:?}", assessment.anchor_source);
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
                    say!(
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
                        say!(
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
                let bytes = read(file, MAX_ARTIFACT_BYTES)?;
                let report = device.import_capability(&bytes).kw()?;
                if cli.json {
                    print_json(&report)?;
                } else {
                    say!(
                        "capability {} -> {} ({})",
                        report.capability.content_digest,
                        report.outcome,
                        report.note
                    );
                    if report.capability.status == CapabilityStatus::Quarantined {
                        say!("quarantined; record a time anchor then run `kw capability recheck`");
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
                        say!(
                            "{} {} {} {:?} max={} uses={}/{} status={} authority={} issuer={}",
                            cap.envelope_id,
                            cap.resource_class,
                            cap.unit,
                            cap.content_digest,
                            cap.maximum_quantity,
                            cap.local_uses,
                            cap.maximum_offline_uses,
                            cap.status,
                            cap.authority_state,
                            cap.issuer_id
                        );
                    }
                }
            }
            CapabilityCmd::Recheck => {
                let mut device = open(&cli.data_dir)?;
                let admitted = device.reevaluate_quarantined().kw()?;
                let changed = device.recheck_capabilities().kw()?;
                if cli.json {
                    print_json(&serde_json::json!({
                        "admitted": admitted,
                        "authority_changed": changed,
                    }))?;
                } else {
                    if admitted.is_empty() {
                        say!("no quarantined capability became admissible");
                    }
                    for report in admitted {
                        say!(
                            "admitted {} ({})",
                            report.capability.content_digest,
                            report.note
                        );
                    }
                    for cap in changed {
                        say!(
                            "authority of {} is now {}",
                            cap.content_digest,
                            cap.authority_state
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
                witnesses,
                out,
            } => {
                let mut device = open(&cli.data_dir)?;
                let request = DeliveryRequest {
                    capability_digest: capability.clone(),
                    item_id: item.clone(),
                    quantity: *quantity,
                    evidence_digest: parse_digest(evidence_digest)?,
                    evidence_kind: parse_evidence_kind(evidence_kind)?,
                    witness_identity_ids: witnesses.clone(),
                };
                check_outputs(&[], &[out])?;
                let proposal = device.prepare_delivery(request).kw()?;
                write_json(out, &proposal).map_err(|e| {
                    anyhow!(
                        "{e}; the stock is reserved: `kw delivery cancel --proposal-id {}` \
                         releases it",
                        proposal.proposal_id
                    )
                })?;
                if cli.json {
                    print_json(&proposal)?;
                } else {
                    say!("proposal:  {}", proposal.proposal_id);
                    say!("receipt:   {}", proposal.receipt_id);
                    say!("quantity:  {} (reserved)", proposal.quantity);
                    say!("draft:     {}", out.display());
                    if !proposal.receipt_draft["witnesses"]
                        .as_array()
                        .map(|witnesses| witnesses.is_empty())
                        .unwrap_or(true)
                    {
                        say!("next: hand the draft to witnesses, then `kw delivery commit`");
                    } else {
                        say!("next: `kw delivery commit --proposal {}`", out.display());
                    }
                }
            }
            DeliveryCmd::Commit {
                proposal,
                witness_sig,
                out,
            } => {
                let mut inputs = vec![proposal.as_path()];
                inputs.extend(witness_sig.iter().map(PathBuf::as_path));
                let outputs: Vec<&Path> = out.iter().map(PathBuf::as_path).collect();
                check_outputs(&inputs, &outputs)?;
                let proposal_id = proposal_id(proposal)?;
                let mut signatures: Vec<SignatureBlock> = Vec::new();
                for path in witness_sig {
                    signatures.push(serde_json::from_slice(&read(path, MAX_ARTIFACT_BYTES)?)?);
                }
                let mut device = open(&cli.data_dir)?;
                let receipt = device.commit_delivery(&proposal_id, signatures).kw()?;
                if let Some(out) = out {
                    write_json(out, &receipt).map_err(|e| {
                        anyhow!(
                            "{e}; the delivery is done, receipt {}: get it with \
                             `kw receipt list --json` or `kw receipt export`",
                            receipt.receipt_digest
                        )
                    })?;
                }
                if cli.json {
                    print_json(&receipt)?;
                } else {
                    say!("receipt:   {}", receipt.receipt_id);
                    say!("digest:    {}", receipt.receipt_digest);
                    say!("status:    {}", receipt.execution_status);
                    say!("quantity:  {}", receipt.quantity);
                    say!(
                        "witnesses: {}/{} verified",
                        receipt.verified_witness_count,
                        receipt.witness_count
                    );
                }
            }
            DeliveryCmd::Cancel {
                proposal,
                proposal_id: given,
            } => {
                let proposal_id = match (given, proposal) {
                    (Some(id), _) => id.clone(),
                    (None, Some(file)) => proposal_id(file)?,
                    (None, None) => bail!("--proposal or --proposal-id is required"),
                };
                let mut device = open(&cli.data_dir)?;
                device.cancel_delivery(&proposal_id).kw()?;
                say!("cancelled proposal `{proposal_id}`; reservation released");
            }
            DeliveryCmd::List => {
                let device = open(&cli.data_dir)?;
                let proposals = device.list_proposals().kw()?;
                if cli.json {
                    print_json(&proposals)?;
                } else {
                    for proposal in proposals {
                        say!(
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
                        say!(
                            "{} {} qty={} origin={} witnesses={}/{} status={} executor={}",
                            receipt.receipt_id,
                            receipt.receipt_digest,
                            receipt.quantity,
                            receipt.origin,
                            receipt.verified_witness_count,
                            receipt.witness_count,
                            receipt.execution_status,
                            receipt.executor_identity_id
                        );
                    }
                }
            }
            ReceiptCmd::Export { out, receipts } => {
                let device = open(&cli.data_dir)?;
                let selected = (!receipts.is_empty()).then_some(receipts.as_slice());
                let exported = device.export_receipt_bundle(selected).kw()?;
                write(out, exported.bundle_json.as_bytes())?;
                say!("bundle written to {}", out.display());
                identity::warn_compromised_receipts(&exported.compromised_receipts);
                // Records that did not fit into the bundle. Import them first.
                if !exported.identity_files.is_empty() {
                    let mut beside = out.as_os_str().to_owned();
                    beside.push(".identities.json");
                    for path in write_records(Path::new(&beside), &exported.identity_files)? {
                        say!(
                            "identity records written to {}; import them before the bundle",
                            path.display()
                        );
                    }
                }
            }
            ReceiptCmd::Import { file } => {
                let mut device = open(&cli.data_dir)?;
                let bytes = read(file, MAX_CARRIER_BYTES)?;
                let report = device.import_receipt_bundle(&bytes).kw()?;
                if cli.json {
                    print_json(&report)?;
                } else {
                    say!(
                        "bundle {}: receipts imported={} duplicate={} rejected={}; capabilities admitted={} quarantined={}; identity records={}",
                        report.bundle_id,
                        report.receipts_imported,
                        report.receipts_duplicate,
                        report.receipts_rejected,
                        report.capabilities_imported,
                        report.capabilities_quarantined,
                        report.identity_records_imported
                    );
                    for issue in &report.issues {
                        say!(
                            "issue [{}] {} {} at position {}: {}",
                            issue.code,
                            issue.kind,
                            issue.item.as_deref().unwrap_or("without an id"),
                            issue.position,
                            issue.detail
                        );
                    }
                }
                // Records of identities that are not pinned here come with most bundles and are
                // not meant for this device.
                let refused = report
                    .issues
                    .iter()
                    .filter(|issue| !(issue.kind == "identity_record" && issue.code == "KW-1006"));
                if let Some(first) = refused.clone().next() {
                    bail!(
                        "[{}] {} item(s) of the bundle were refused, the first is a {}: {}",
                        first.code,
                        refused.count(),
                        first.kind,
                        first.detail
                    );
                }
            }
        },
        Command::Bundle { cmd } => match cmd {
            BundleCmd::Frames {
                input,
                out,
                frame_payload,
            } => {
                check_outputs(&[input], &[out])?;
                let bytes = read(input, kw_transport::DEFAULT_MAX_MESSAGE_BYTES)?;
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
                say!(
                    "{} frames written to {} (message_id={})",
                    encoded.len(),
                    out.display(),
                    hex::encode(message_id)
                );
            }
            BundleCmd::Reassemble { input, out } => {
                check_outputs(&[input], &[out])?;
                let bytes = read(input, MAX_FRAMES_FILE)?;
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
                write(out, &body)?;
                say!("reassembled {} bytes into {}", body.len(), out.display());
            }
            BundleCmd::Qr { input, chunk_size } => {
                let bytes = read(input, kw_transport::DEFAULT_MAX_MESSAGE_BYTES)?;
                if bytes.len() > MAX_FRAMES.saturating_mul(*chunk_size) {
                    bail!("more than {MAX_FRAMES} lines; use a larger --chunk-size");
                }
                let lines = kw_transport::encode_text_bundle(&bytes, *chunk_size)
                    .map_err(|e| anyhow!("[{}] {}", e.code(), e))?;
                for line in lines {
                    say!("{line}");
                }
            }
            BundleCmd::FromQr { input, out } => {
                check_outputs(&[input], &[out])?;
                let text = String::from_utf8(read(input, MAX_TEXT_FILE)?)?;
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
                write(out, &body)?;
                say!("decoded {} bytes into {}", body.len(), out.display());
            }
        },
        Command::Reconcile => {
            let mut device = open(&cli.data_dir)?;
            let summary = device.reconcile().kw()?;
            if cli.json {
                print_json(&summary)?;
            } else {
                say!("receipts observed: {}", summary.report.receipts_observed);
                say!("conflicts total:   {}", summary.report.conflicts_total);
                say!("report digest:     {}", summary.report.digest);
                for capability in &summary.report.capabilities {
                    say!(
                        "capability {} observed={} quantity={} status={}",
                        capability.capability_digest,
                        capability.receipts_observed,
                        capability.total_quantity,
                        capability.status.as_str()
                    );
                    for conflict in &capability.conflicts {
                        say!(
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
                            conflict.receipt_digests
                        );
                    }
                }
                say_unaccepted(&summary.unaccepted_receipts);
                if summary.report.conflicts_total == 0 {
                    say!(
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
                say!("chain_ok:          {}", report.chain_ok);
                say!("events:            {}", report.events);
                say!("artifacts_verified:{}", report.artifacts_verified);
                say!("digest_live:       {}", report.digest_live);
                say!("digest_replayed:   {}", report.digest_replayed);
                say!("projections_match: {}", report.projections_match);
                for mismatch in &report.mismatches {
                    say!("mismatch: {mismatch}");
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
                    write(path, json.as_bytes())?;
                    say!("audit export written to {}", path.display());
                }
                None => print_document(&json),
            }
        }
        Command::Weave { cmd } => weave::run(&cli, cmd)?,
        Command::Weave2 { cmd } => weave2::run(&cli, cmd)?,
        Command::Dev { cmd } => dev::run(cmd)?,
    }
    Ok(())
}

fn say_unaccepted(receipts: &[kw_kernel::UnacceptedReceipt]) {
    if receipts.is_empty() {
        return;
    }
    say!(
        "unaccepted receipts: {} (needs review: signed by a known identity, but not accepted and \
         not counted)",
        receipts.len()
    );
    for receipt in receipts {
        say!(
            "  {} capability={} executor={} quantity={} codes={}",
            receipt.receipt_digest,
            receipt.capability_digest,
            receipt.executor_identity_id,
            receipt.quantity,
            receipt.codes.join(",")
        );
    }
}

/// The id in a proposal file written by `kw delivery prepare`.
fn proposal_id(path: &Path) -> Result<String> {
    let proposal: Value = serde_json::from_slice(&read(path, MAX_ARTIFACT_BYTES)?)?;
    proposal["proposal_id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("proposal file has no proposal_id"))
}

fn parse_evidence_kind(value: &str) -> Result<EvidenceKind> {
    match value.replace('-', "_").to_ascii_uppercase().as_str() {
        "DELIVERY_ATTESTATION" => Ok(EvidenceKind::DeliveryAttestation),
        "SERVICE_ATTESTATION" => Ok(EvidenceKind::ServiceAttestation),
        "DEVICE_DECLARATION" => Ok(EvidenceKind::DeviceDeclaration),
        other => bail!("unknown evidence kind `{other}`"),
    }
}
