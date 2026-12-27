// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Keys and identities: `init`, `identity`, `keystore`, `crypto-policy`, `ledger`, `trust` and
//! `peer`.

use crate::args::*;
use crate::io::*;
use anyhow::{Result, anyhow, bail};
use kw_contract::{MAX_ARTIFACT_BYTES, MAX_CARRIER_BYTES};
use kw_crypto::{Policy, Purpose, Status, Suite, Tightening, Usage};
use kw_kernel::{
    COMPROMISED_RECEIPTS_WARNING, Device, DeviceOptions, DeviceStatus, IssuerTerms,
    KeyChangeReport, OUTDATED_RECOVERY_WARNING, PeerRole, RecoverOptions, RecoveryFile,
    RotateOptions, revoke_identity,
};
use kw_weave_intake::issuer;
use serde_json::json;
use std::path::{Path, PathBuf};

const RECOVERY_PROMPT: &str = "passphrase of the recovery file";

pub fn init(
    cli: &Cli,
    recovery: &NewRecovery,
    passphrase_file: Option<&Path>,
    name: &str,
    suite: &str,
) -> Result<()> {
    let options = DeviceOptions {
        name: name.to_owned(),
        suite: parse_suite(suite)?,
    };
    let passphrase = passphrase(
        passphrase_file,
        "passphrase for the new recovery file",
        true,
    )?;
    let sink = RecoveryFile::new(&recovery.recovery_out, passphrase);
    let device = Device::create(&cli.data_dir, &sink, clock()?.0, &options).kw()?;
    if !cli.json {
        say!("recovery file: {}", recovery.recovery_out.display());
        say!(
            "Keep the recovery file and its passphrase away from this device. Without them a lost \
             or stolen key cannot be replaced."
        );
    }
    show(cli, &device)
}

fn show(cli: &Cli, device: &Device) -> Result<()> {
    let status = device.status().kw()?;
    if cli.json {
        return print_json(&json!({
            "identity_id": status.identity_id,
            "key_epoch": status.key_epoch,
            "key_id": status.key_id,
            "suite": status.suite,
            "public_key": status.public_key,
            "wr_key_id": status.wr_key_id,
            "identity_state": status.identity_state,
            "identity_diverged": status.identity_diverged,
            "signing_purposes": status.signing_purposes,
            "device_name": status.device_name,
            "data_dir": status.data_dir,
        }));
    }
    say!("identity_id: {}", status.identity_id);
    say!("state: {}", status.identity_state);
    say!("key_id: {}", status.key_id);
    say!("key_epoch: {}", status.key_epoch);
    say!("suite: {}", status.suite);
    say!("wr_key_id: {}", status.wr_key_id);
    say!("data_dir: {}", status.data_dir);
    warn_unusable(&status);
    Ok(())
}

pub fn warn_unusable(status: &DeviceStatus) {
    if status.identity_state != "ACTIVE" {
        warn(&format!(
            "the identity is {}; it cannot sign",
            status.identity_state
        ));
    } else if status.identity_diverged {
        warn(
            "the key on this device is not the key in force of its identity; it cannot sign. \
             Run `kw identity recover` if the other key is not yours.",
        );
    } else {
        let can = |purpose: &Purpose| status.signing_purposes.iter().any(|p| p == purpose.name());
        let cannot: Vec<_> = OWN_PURPOSES.into_iter().filter(|p| !can(p)).collect();
        if !cannot.is_empty() {
            warn_forbidden(&status.suite, &cannot);
        }
    }
}

/// What the key of a device signs. The recovery key signs the remaining purpose.
const OWN_PURPOSES: [Purpose; 7] = [
    Purpose::CapabilityIssue,
    Purpose::ReceiptExecute,
    Purpose::ReceiptWitness,
    Purpose::IdentityControl,
    Purpose::IdentityProofOfPossession,
    Purpose::LedgerCheckpoint,
    Purpose::InteropKeyBinding,
];

fn warn_forbidden(suite: &str, purposes: &[Purpose]) {
    let names: Vec<_> = purposes.iter().map(|purpose| purpose.name()).collect();
    warn(&format!(
        "the policy of this device forbids what its own key ({suite}) signs: {}. Move it to \
         another suite with `kw identity recover --reason algorithm-failure --suite ...`.",
        names.join(", ")
    ));
}

/// Can an identity still be recovered under this policy? A recovery is signed by the recovery
/// key, and the new key signs its own proof, a checkpoint and the binding of the weave key.
fn can_recover(policy: &Policy) -> bool {
    let signs = |suite, purpose| policy.check_sign(suite, purpose).is_ok();
    signs(Suite::SlhDsaSha2_192s, Purpose::IdentityRecovery)
        && Suite::ALL.into_iter().any(|suite| {
            signs(suite, Purpose::IdentityProofOfPossession)
                && signs(suite, Purpose::LedgerCheckpoint)
                && signs(suite, Purpose::InteropKeyBinding)
        })
}

/// Is there a suite whose checkpoints verify under `before` and not under `after`?
fn checkpoints_go_stale(before: &Policy, after: &Policy) -> bool {
    let verifies = |policy: &Policy, suite| {
        policy
            .check_verify(suite, Purpose::LedgerCheckpoint, Usage::New)
            .is_ok()
    };
    Suite::ALL
        .into_iter()
        .any(|suite| verifies(before, suite) && !verifies(after, suite))
}

pub fn identity(cli: &Cli, cmd: &IdentityCmd) -> Result<()> {
    match cmd {
        IdentityCmd::Show => show(cli, &open(&cli.data_dir)?),
        IdentityCmd::Export { out, identity_id } => {
            let device = open(&cli.data_dir)?;
            let files = match identity_id {
                Some(id) => device.export_identity(id).kw()?,
                None => device.export_own_identity().kw()?,
            };
            let id = identity_id.as_deref().unwrap_or(device.identity_id());
            say!("identity_id: {id}");
            print_paths(&write_records(out, &files)?);
            Ok(())
        }
        IdentityCmd::Import { records } => import(cli, records),
        IdentityCmd::Rotate {
            accept_until,
            change,
            checkpoints,
        } => rotate(cli, accept_until, change, checkpoints),
        IdentityCmd::Recover { .. } => recover(cli, cmd),
        IdentityCmd::Revoke { .. } => revoke(cli, cmd),
    }
}

fn print_paths(paths: &[PathBuf]) {
    for path in paths {
        say!("identity records: {}", path.display());
    }
}

fn import(cli: &Cli, records: &[PathBuf]) -> Result<()> {
    let files = read_all(records, MAX_CARRIER_BYTES)?;
    let mut device = open(&cli.data_dir)?;
    let mut reports = Vec::new();
    for file in &files {
        reports.push(device.import_identity_records(file).kw()?);
    }
    if cli.json {
        print_json(&reports)?;
    } else {
        for report in &reports {
            say!(
                "identity {}: {} ({} new, {} known)",
                report.identity_id,
                report.state,
                report.records_added,
                report.records_known
            );
        }
    }
    if let Some(issue) = reports.iter().flat_map(|report| &report.issues).next() {
        let count: usize = reports.iter().map(|report| report.issues.len()).sum();
        bail!(
            "[{}] {count} record(s) refused, the first at position {}: {}",
            issue.code,
            issue.position,
            issue.detail
        );
    }
    Ok(())
}

fn rotate(
    cli: &Cli,
    accept_until: &str,
    change: &KeyChangeArgs,
    checkpoints: &[PathBuf],
) -> Result<()> {
    let options = RotateOptions {
        suite: change.suite.as_deref().map(parse_suite).transpose()?,
        accept_until_unix: parse_ts(accept_until)?.unix_seconds(),
        newer_records: read_all(&change.records, MAX_CARRIER_BYTES)?,
    };
    check_change_outputs(change, checkpoints, &[])?;
    let checkpoints = read_all(checkpoints, MAX_ARTIFACT_BYTES)?;
    let (mut device, now) = open_now(&cli.data_dir)?;
    if let Some(dir) = &change.issuer_dir {
        let report = issuer::rotate(&mut device, dir, &options, now).map_err(|e| anyhow!("{e}"))?;
        crate::weave::print_issuer(&report);
        crate::weave::print_issuer_change(&report);
        return Ok(());
    }
    let report = device.rotate_identity(&options, &checkpoints).kw()?;
    print_change(cli, &report, change.checkpoint_out.as_deref())
}

/// The outputs of a key change, checked before it. `others` are its remaining files.
fn check_change_outputs(
    change: &KeyChangeArgs,
    checkpoints: &[PathBuf],
    others: &[&Path],
) -> Result<()> {
    let mut others = others.to_vec();
    others.extend(
        change
            .records
            .iter()
            .chain(checkpoints)
            .map(PathBuf::as_path),
    );
    let outputs: Vec<&Path> = change.checkpoint_out.iter().map(PathBuf::as_path).collect();
    check_outputs(&others, &outputs)
}

fn recover(cli: &Cli, cmd: &IdentityCmd) -> Result<()> {
    let IdentityCmd::Recover {
        opened,
        recovery,
        new_passphrase_file,
        reason,
        compromised_epochs,
        new_recovery_key,
        change,
        checkpoints,
        new_device,
        name,
        declaration_out,
        confirm: _,
    } = cmd
    else {
        unreachable!("called for recover only")
    };
    let options = RecoverOptions {
        reason: parse_name("reason", reason)?,
        suite: change.suite.as_deref().map(parse_suite).transpose()?,
        compromised_epochs: compromised_epochs.clone(),
        new_recovery_key: *new_recovery_key,
        newer_records: read_all(&change.records, MAX_CARRIER_BYTES)?,
    };
    let mut others = vec![
        opened.recovery_file.as_path(),
        recovery.recovery_out.as_path(),
    ];
    others.extend(opened.passphrase_file.as_deref());
    others.extend(new_passphrase_file.as_deref());
    check_change_outputs(change, checkpoints, &others)?;
    if let Some(path) = declaration_out {
        check_outputs(&others, &[path])?;
    }
    let checkpoints = read_all(checkpoints, MAX_ARTIFACT_BYTES)?;
    // Opened before the passphrase and its slow key derivation.
    let mut held = if *new_device {
        None
    } else {
        Some(open_now(&cli.data_dir)?)
    };
    warn(OUTDATED_RECOVERY_WARNING);
    let old = passphrase(opened.passphrase_file.as_deref(), RECOVERY_PROMPT, false)?;
    let new = match new_passphrase_file {
        Some(file) => passphrase(Some(file), "", true)?,
        None => old.clone(),
    };
    let opened = RecoveryFile::new(&opened.recovery_file, old).open().kw()?;
    let sink = RecoveryFile::new(&recovery.recovery_out, new);
    let report = match (&mut held, &change.issuer_dir) {
        (Some((device, now)), Some(dir)) => {
            let report = issuer::recover(
                device,
                dir,
                &opened,
                &options,
                &sink,
                declaration_out.as_deref(),
                *now,
            )
            .map_err(|e| anyhow!("{e}"))?;
            crate::weave::print_issuer(&report);
            crate::weave::print_issuer_change(&report);
            if !report.finished_interrupted {
                say!("new recovery file: {}", recovery.recovery_out.display());
                say!("Destroy the old recovery file.");
                if options.new_recovery_key {
                    warn(OLD_RECOVERY_KEY_WARNING);
                }
            }
            return Ok(());
        }
        (Some((device, _)), None) => device
            .recover_identity(&opened, &options, &sink, &checkpoints)
            .kw()?,
        (None, _) => {
            Device::recover_new(&cli.data_dir, &opened, &options, &sink, clock()?.0, name)
                .kw()?
                .1
        }
    };
    if !cli.json {
        say!("new recovery file: {}", recovery.recovery_out.display());
        say!("Destroy the old recovery file.");
    }
    if options.new_recovery_key {
        warn(OLD_RECOVERY_KEY_WARNING);
    }
    if *new_device {
        warn(POLICY_NOT_CARRIED_WARNING);
    }
    print_change(cli, &report, change.checkpoint_out.as_deref())
}

pub fn warn_compromised_receipts(digests: &[String]) {
    if !digests.is_empty() {
        warn(&format!(
            "{} receipt(s) are {COMPROMISED_RECEIPTS_WARNING}: {}",
            digests.len(),
            digests.join(", ")
        ));
    }
}

/// What a new recovery key does not do.
const OLD_RECOVERY_KEY_WARNING: &str = "the replaced recovery key keeps some of its power: with it \
     anyone can still put the identity into CONFLICT or revoke it for ever. If somebody else may \
     have it, create a new identity instead";

const POLICY_NOT_CARRIED_WARNING: &str = "the new device starts with the built-in crypto policy. \
     Restrictions of the old device are not carried over: set them again with `kw crypto-policy \
     forbid`";

fn print_change(cli: &Cli, report: &KeyChangeReport, checkpoint_out: Option<&Path>) -> Result<()> {
    if cli.json {
        print_json(report)?;
    } else {
        say!("identity_id: {}", report.identity_id);
        say!("key_id: {}", report.key_id);
        say!("key_epoch: {}", report.key_epoch);
        say!("suite: {}", report.suite);
        say!("wr_key_id: {}", report.wr_key_id);
        for key_id in &report.compromised_key_ids {
            say!("compromised: {key_id}");
        }
        say!("next: `kw identity export`, and import the records on every other device");
        if report.wr_key_changed {
            say!("next: `kw weave owner cosign --replace`, before the next weave export");
        }
    }
    if !report.old_secret_erased {
        warn(
            "another process has the database open, so the old key could not be erased from its \
             log; stop that process and run any writing command",
        );
    }
    if let Some(warning) = &report.warning {
        warn(warning);
    }
    warn_compromised_receipts(&report.compromised_receipts);
    if let Some(path) = checkpoint_out {
        write(path, report.checkpoint.as_bytes()).map_err(|e| {
            anyhow!("{e}; the key was changed, and `kw ledger checkpoint list` has the checkpoint")
        })?;
        if !cli.json {
            say!("checkpoint: {}", path.display());
        }
    }
    Ok(())
}

fn revoke(cli: &Cli, cmd: &IdentityCmd) -> Result<()> {
    let IdentityCmd::Revoke {
        authority,
        reason,
        out,
        recovery_file,
        passphrase_file,
        confirm: _,
    } = cmd
    else {
        unreachable!("called for revoke only")
    };
    let reason = parse_name("reason", reason)?;
    let inputs: Vec<&Path> = [recovery_file, passphrase_file]
        .into_iter()
        .flatten()
        .map(PathBuf::as_path)
        .collect();
    check_outputs(&inputs, &[out])?;
    if authority == "operational" {
        if recovery_file.is_some() {
            bail!("--recovery-file needs --authority recovery");
        }
        let mut device = open(&cli.data_dir)?;
        device.stop_identity(reason).kw()?;
        say!("identity {} is STOPPED", device.identity_id());
        say!("only `kw identity recover` can resume it");
        let files = device.export_own_identity().kw()?;
        print_paths(&write_records(out, &files).map_err(|e| {
            anyhow!(
                "{e}; the identity is STOPPED all the same: `kw identity export` writes the records"
            )
        })?);
        return Ok(());
    }
    let recovery_file = recovery_file
        .as_deref()
        .ok_or_else(|| anyhow!("--authority recovery needs --recovery-file"))?;
    // The identity may belong to a lost device or an issuer, so a device here is optional.
    let mut device = if cli.data_dir.join("kw.db").exists() {
        Some(open(&cli.data_dir)?)
    } else {
        None
    };
    let policy = match &device {
        Some(device) => device.crypto_policy().kw()?,
        None => Policy::builtin(),
    };
    let passphrase = passphrase(passphrase_file.as_deref(), RECOVERY_PROMPT, false)?;
    let opened = RecoveryFile::new(recovery_file, passphrase).open().kw()?;
    let now = clock()?.1.div_euclid(1000);
    let files = revoke_identity(&opened, reason, now, &policy).kw()?;
    let id = opened.chain.identity_id().as_str();
    say!("identity {id} is revoked for ever by these records:");
    print_paths(&write_records(out, &files)?);
    match &mut device {
        Some(device) if device.export_identity(id).is_ok() => {
            for file in &files {
                let report = device.import_identity_records(file).kw()?;
                if let Some(issue) = report.issues.first() {
                    bail!("[{}] import here: {}", issue.code, issue.detail);
                }
            }
            say!("imported on this device");
        }
        _ => say!("not imported: the identity is not known on this device"),
    }
    say!("next: import the records on every device that knows the identity");
    Ok(())
}

pub fn keystore(cli: &Cli, cmd: &KeystoreCmd) -> Result<()> {
    match cmd {
        KeystoreCmd::RotateKek => {
            open(&cli.data_dir)?.rotate_kek().kw()?;
            say!("the key-encryption key was replaced");
            Ok(())
        }
    }
}

pub fn crypto_policy(cli: &Cli, cmd: &CryptoPolicyCmd) -> Result<()> {
    match cmd {
        CryptoPolicyCmd::Show => {
            say!("{}", open(&cli.data_dir)?.crypto_policy().kw()?.to_json());
        }
        CryptoPolicyCmd::Forbid {
            suite,
            purpose,
            history_only,
            give_up_recovery,
            confirm: _,
        } => {
            let purpose = purpose
                .as_deref()
                .map(|name| {
                    Purpose::from_name(name).ok_or_else(|| {
                        let known: Vec<_> = Purpose::ALL.into_iter().map(Purpose::name).collect();
                        anyhow!("unknown purpose `{name}` (known: {})", known.join(", "))
                    })
                })
                .transpose()?;
            let tightening = Tightening {
                suite: parse_suite(suite)?,
                purpose,
                status: if *history_only {
                    Status::HistoryOnly
                } else {
                    Status::Forbidden
                },
            };
            let mut device = open(&cli.data_dir)?;
            let before = device.crypto_policy().kw()?;
            let mut after = before.clone();
            after.tighten(&tightening);
            if can_recover(&before) && !can_recover(&after) && !give_up_recovery {
                bail!(
                    "with this no key of this device could ever be replaced again: a recovery \
                     needs {} for identity-recovery and one suite for the new key. Nothing was \
                     changed. Repeat it with --give-up-recovery if that is what you want",
                    Suite::SlhDsaSha2_192s.id()
                );
            }
            if device.tighten_crypto_policy(&tightening).kw()? {
                say!("the policy is tighter now");
            } else {
                say!("the policy is that tight already; nothing changed");
            }
            if checkpoints_go_stale(&before, &after) {
                warn(
                    "checkpoints signed under this suite cannot be judged here any more \
                     (NOT_VERIFIABLE, KW-8002), also those that match the ledger. Export a fresh one with `kw \
                     ledger checkpoint create`, if the key of this device can still sign",
                );
            }
            if !can_recover(&after) {
                warn("the identity of this device cannot be recovered any more");
            }
            let suite = device.key_ref().suite().kw()?;
            let cannot: Vec<_> = OWN_PURPOSES
                .into_iter()
                .filter(|purpose| after.check_sign(suite, *purpose).is_err())
                .collect();
            if suite == tightening.suite && !cannot.is_empty() {
                warn_forbidden(suite.id(), &cannot);
            }
        }
    }
    Ok(())
}

pub fn checkpoint(cli: &Cli, cmd: &CheckpointCmd) -> Result<()> {
    match cmd {
        CheckpointCmd::Create { out } => {
            check_outputs(&[], &[out])?;
            let checkpoint = open(&cli.data_dir)?.create_checkpoint().kw()?;
            write(out, checkpoint.as_bytes())
                .map_err(|e| anyhow!("{e}; `kw ledger checkpoint list` has the checkpoint"))?;
            say!("checkpoint: {}", out.display());
            say!("Keep it somewhere else than on this device.");
        }
        CheckpointCmd::Verify { file } => {
            let bytes = read(file, MAX_ARTIFACT_BYTES)?;
            let report = open(&cli.data_dir)?.check_checkpoint(&bytes).kw()?;
            if cli.json {
                print_json(&report)?;
            } else {
                say!("outcome: {}", report.outcome);
                say!("detail: {}", report.detail);
                say!("identity_id: {}", report.identity_id);
                say!(
                    "key: epoch {} {} ({} now)",
                    report.key_epoch,
                    report.key_id,
                    report.key_state
                );
                say!(
                    "{} events up to {} of {}",
                    if report.outcome == "NOT_VERIFIABLE" {
                        "unverified claim to cover"
                    } else {
                        "covers"
                    },
                    report.seq,
                    report.local_events
                );
            }
            if report.outcome != "MATCH" {
                match &report.code {
                    Some(code) => {
                        bail!("[{code}] checkpoint {}: {}", report.outcome, report.detail)
                    }
                    None => bail!("checkpoint {}: {}", report.outcome, report.detail),
                }
            }
        }
        CheckpointCmd::List => {
            for checkpoint in open(&cli.data_dir)?.list_checkpoints().kw()? {
                say!("{checkpoint}");
            }
        }
    }
    Ok(())
}

fn terms(args: &IssuerTermsArgs) -> Result<IssuerTerms> {
    Ok(IssuerTerms {
        label: args.label.clone(),
        accepted_policy_digests: args.policy_digest.clone(),
        accept_classical_provenance: args.accept_classical_provenance,
        accept_unestablished_provenance: args.accept_unestablished_provenance,
        valid_from_unix: parse_unix(args.valid_from.as_deref())?,
        valid_until_unix: parse_unix(args.valid_until.as_deref())?,
    })
}

/// `key` and `state` columns: an identity that is not ACTIVE has no key in force.
fn key_text(epoch: Option<u32>, key_id: Option<&str>) -> String {
    match (epoch, key_id) {
        (Some(epoch), Some(key_id)) => format!("{key_id} (epoch {epoch})"),
        _ => "-".to_owned(),
    }
}

pub fn trust(cli: &Cli, cmd: &TrustCmd) -> Result<()> {
    match cmd {
        TrustCmd::Add {
            identity_id,
            records,
            terms: args,
        } => {
            let terms = terms(args)?;
            let records = read(records, MAX_CARRIER_BYTES)?;
            open(&cli.data_dir)?
                .add_trusted_issuer(identity_id, &records, terms)
                .kw()?;
            say!("trusted issuer {identity_id}");
        }
        TrustCmd::AddSelf { terms: args } => {
            let terms = terms(args)?;
            let mut device = open(&cli.data_dir)?;
            device.trust_own_identity_as_issuer(terms).kw()?;
            say!("trusted issuer {} (this device)", device.identity_id());
        }
        TrustCmd::Revoke {
            identity_id,
            reason,
        } => {
            open(&cli.data_dir)?
                .revoke_trusted_issuer(identity_id, reason)
                .kw()?;
            say!("issuer {identity_id} is not trusted any more");
        }
        TrustCmd::List => {
            let rows = open(&cli.data_dir)?.list_trusted_issuers().kw()?;
            if cli.json {
                return print_json(&rows);
            }
            for row in rows {
                say!(
                    "{} label={:?} state={} key={} policies={:?} assurance={:?} revoked={:?}",
                    row.identity_id,
                    row.label,
                    row.state,
                    key_text(row.key_epoch, row.key_id.as_deref()),
                    row.accepted_policy_digests,
                    row.accepted_assurance,
                    row.revoked_at_unix
                );
            }
        }
    }
    Ok(())
}

fn role(name: &str) -> Result<PeerRole> {
    PeerRole::parse(name).ok_or_else(|| anyhow!("unknown role `{name}` (executor or witness)"))
}

pub fn peer(cli: &Cli, cmd: &PeerCmd) -> Result<()> {
    match cmd {
        PeerCmd::Add {
            identity_id,
            records,
            roles,
            label,
        } => {
            let roles = roles
                .iter()
                .map(|name| role(name))
                .collect::<Result<Vec<_>>>()?;
            let records = read(records, MAX_CARRIER_BYTES)?;
            open(&cli.data_dir)?
                .add_peer(identity_id, &records, label, &roles)
                .kw()?;
            say!("added peer {identity_id}");
        }
        PeerCmd::Revoke {
            identity_id,
            role: name,
            reason,
        } => {
            let role = name.as_deref().map(role).transpose()?;
            open(&cli.data_dir)?
                .revoke_peer(identity_id, role, reason)
                .kw()?;
            say!(
                "revoked {} of peer {identity_id}",
                name.as_deref().unwrap_or("every role")
            );
        }
        PeerCmd::List => {
            let rows = open(&cli.data_dir)?.list_peers().kw()?;
            if cli.json {
                return print_json(&rows);
            }
            for row in rows {
                say!(
                    "{} label={:?} state={} key={} roles={} revoked={:?}",
                    row.identity_id,
                    row.label,
                    row.state,
                    key_text(row.key_epoch, row.key_id.as_deref()),
                    row.roles.join(","),
                    row.revoked_at_unix
                );
            }
        }
    }
    Ok(())
}
